"""Report export and the report destination setting."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import make_url
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_app_settings,
    get_assessment_service,
    get_db_session,
    get_engagement_service,
    get_target_service,
    require_api_token,
)
from app.api.v1.endpoints.results import get_results_service
from app.core.config import Settings
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.services.assessment_service import AssessmentService
from app.services.audit_service import AuditService
from app.services.engagement_service import EngagementService
from app.services.report_export_service import ReportDestination, ReportExportService
from app.services.results_service import ResultsService
from app.services.target_service import TargetService

router = APIRouter(tags=["reports"], dependencies=[Depends(require_api_token)])


class ReportDestinationRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    configured_directory: str | None
    effective_directory: str | None
    source: str
    updated_at: datetime | None = None


class ReportDestinationUpdate(BaseModel):
    """`directory = null` clears the choice and returns to the operating system's Desktop."""

    model_config = ConfigDict(extra="forbid")

    directory: str | None = Field(default=None, max_length=4096)


class ReportExportRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    filename: str
    directory: str
    sha256: str
    size_bytes: int
    exported_at: datetime
    schema_version: str


def _read(value: ReportDestination) -> ReportDestinationRead:
    return ReportDestinationRead(
        configured_directory=value.configured,
        effective_directory=value.effective,
        source=value.source,
        updated_at=value.updated_at,
    )


def get_report_export_service(
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_app_settings),
    results: ResultsService = Depends(get_results_service),
) -> ReportExportService:
    protected = [settings.work_dir]
    database = make_url(settings.database_url).database
    if database:
        protected.append(Path(database).resolve().parent)
    return ReportExportService(
        session=session,
        results=results,
        audit=AuditService(SQLAlchemyAuditRepository(session)),
        protected=tuple(protected),
    )


@router.get(
    "/settings/report-destination",
    response_model=ReportDestinationRead,
    summary="Where exported reports are saved",
)
async def get_report_destination(
    service: ReportExportService = Depends(get_report_export_service),
) -> ReportDestinationRead:
    return _read(await service.get_destination())


@router.put(
    "/settings/report-destination",
    response_model=ReportDestinationRead,
    summary="Choose where exported reports are saved (null restores the Desktop default)",
)
async def put_report_destination(
    payload: ReportDestinationUpdate,
    service: ReportExportService = Depends(get_report_export_service),
) -> ReportDestinationRead:
    return _read(await service.set_destination(payload.directory))


@router.post(
    "/assessments/{assessment_id}/report/export",
    response_model=ReportExportRead,
    status_code=201,
    summary="Save the assessment report as a new immutable JSON file",
)
async def export_assessment_report(
    assessment_id: UUID,
    assessments: AssessmentService = Depends(get_assessment_service),
    engagements: EngagementService = Depends(get_engagement_service),
    targets: TargetService = Depends(get_target_service),
    service: ReportExportService = Depends(get_report_export_service),
) -> ReportExportRead:
    assessment = await assessments.get_assessment_by_id(str(assessment_id))
    engagement = await engagements.get_engagement(assessment.engagement_id)
    target = await targets.get_target(assessment.engagement_id, assessment.target_id)
    exported = await service.export(assessment=assessment, engagement=engagement, target=target)
    return ReportExportRead(
        filename=exported.filename,
        directory=exported.directory,
        sha256=exported.sha256,
        size_bytes=exported.size_bytes,
        exported_at=exported.exported_at,
        schema_version=exported.schema_version,
    )
