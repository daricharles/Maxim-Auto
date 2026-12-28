"""Authenticated, read-only endpoints for execution results, logs, integrity and reports.

All data is served from persisted records and hash-verified evidence. No endpoint here can
start, alter or authorise execution.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_app_settings,
    get_assessment_service,
    get_db_session,
    get_engagement_service,
    get_evidence_repository,
    get_execution_repository,
    get_finding_repository,
    get_target_service,
    require_api_token,
)
from app.core.config import Settings
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.finding_repository import (
    SQLAlchemyEvidenceRepository,
    SQLAlchemyFindingRepository,
)
from app.schemas.executions import ExecutionRead, FindingListResponse, FindingRead
from app.services.assessment_service import AssessmentService
from app.services.engagement_service import EngagementService
from app.services.evidence_store import LocalEvidenceStore
from app.services.report_export_service import lookup_hostname_scope_basis, lookup_llm_providers
from app.services.results_service import ResultsService
from app.services.target_service import TargetService

router = APIRouter(tags=["results"], dependencies=[Depends(require_api_token)])


def get_results_service(
    settings: Settings = Depends(get_app_settings),
    exec_repo: SQLAlchemyExecutionRepository = Depends(get_execution_repository),
    finding_repo: SQLAlchemyFindingRepository = Depends(get_finding_repository),
    evidence_repo: SQLAlchemyEvidenceRepository = Depends(get_evidence_repository),
    session: AsyncSession = Depends(get_db_session),
) -> ResultsService:
    return ResultsService(
        execution_repository=exec_repo,
        finding_repository=finding_repo,
        evidence_repository=evidence_repo,
        evidence_store=LocalEvidenceStore(settings.work_dir / "evidence"),
        llm_lookup=lambda ids: lookup_llm_providers(session, ids),
        scope_lookup=lambda ids: lookup_hostname_scope_basis(session, ids),
    )


class ExecutionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: list[ExecutionRead]
    total: int
    limit: int
    offset: int


class LogStreamRead(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str
    evidence_id: str
    size_bytes: int
    sha256_digest: str
    integrity_verified: bool
    truncated: bool
    content: str | None


class ExecutionLogsRead(BaseModel):
    model_config = ConfigDict(extra="forbid")
    execution_id: str
    streams: list[LogStreamRead]


class EvidenceIntegrityRead(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_id: str
    execution_id: str
    sha256_digest: str
    size_bytes: int
    verified: bool
    detail: str


class AssessmentReportRead(BaseModel):
    model_config = ConfigDict(extra="forbid")
    report: dict[str, Any]


@router.get(
    "/assessments/{assessment_id}/executions",
    response_model=ExecutionListResponse,
    summary="List execution attempts for an assessment (newest first)",
)
async def list_assessment_executions(
    assessment_id: UUID,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    assessments: AssessmentService = Depends(get_assessment_service),
    repo: SQLAlchemyExecutionRepository = Depends(get_execution_repository),
) -> ExecutionListResponse:
    await assessments.get_assessment_by_id(str(assessment_id))
    items, total = await repo.list_by_assessment(str(assessment_id), limit=limit, offset=offset)
    return ExecutionListResponse(
        items=[ExecutionRead.from_domain(i) for i in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/assessments/{assessment_id}/findings",
    response_model=FindingListResponse,
    summary="List persisted findings across all executions of an assessment",
)
async def list_assessment_findings(
    assessment_id: UUID,
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    assessments: AssessmentService = Depends(get_assessment_service),
    repo: SQLAlchemyFindingRepository = Depends(get_finding_repository),
) -> FindingListResponse:
    await assessments.get_assessment_by_id(str(assessment_id))
    items, total = await repo.list_by_assessment(str(assessment_id), limit=limit, offset=offset)
    return FindingListResponse(
        items=[FindingRead.from_domain(i) for i in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/executions/{execution_id}/logs",
    response_model=ExecutionLogsRead,
    summary="Hash-verified captured stdout/stderr of an execution",
)
async def get_execution_logs(
    execution_id: UUID,
    service: ResultsService = Depends(get_results_service),
) -> ExecutionLogsRead:
    logs = await service.get_logs(str(execution_id))
    return ExecutionLogsRead(
        execution_id=logs.execution_id,
        streams=[
            LogStreamRead(
                kind=s.kind,
                evidence_id=s.evidence_id,
                size_bytes=s.size_bytes,
                sha256_digest=s.sha256_digest,
                integrity_verified=s.integrity_verified,
                truncated=s.truncated,
                content=s.content,
            )
            for s in logs.streams
        ],
    )


@router.get(
    "/executions/{execution_id}/evidence/{evidence_id}/verify",
    response_model=EvidenceIntegrityRead,
    summary="Recompute the SHA-256 of stored evidence and compare with the recorded digest",
)
async def verify_execution_evidence(
    execution_id: UUID,
    evidence_id: UUID,
    service: ResultsService = Depends(get_results_service),
) -> EvidenceIntegrityRead:
    result = await service.verify_evidence(str(execution_id), str(evidence_id))
    return EvidenceIntegrityRead(
        evidence_id=result.evidence_id,
        execution_id=result.execution_id,
        sha256_digest=result.sha256_digest,
        size_bytes=result.size_bytes,
        verified=result.verified,
        detail=result.detail,
    )


@router.get(
    "/assessments/{assessment_id}/report",
    response_model=AssessmentReportRead,
    summary="Structured report built from persisted assessment results",
)
async def get_assessment_report(
    assessment_id: UUID,
    assessments: AssessmentService = Depends(get_assessment_service),
    engagements: EngagementService = Depends(get_engagement_service),
    targets: TargetService = Depends(get_target_service),
    service: ResultsService = Depends(get_results_service),
) -> AssessmentReportRead:
    assessment = await assessments.get_assessment_by_id(str(assessment_id))
    engagement = await engagements.get_engagement(assessment.engagement_id)
    target = await targets.get_target(assessment.engagement_id, assessment.target_id)
    report = await service.build_report(assessment=assessment, engagement=engagement, target=target)
    return AssessmentReportRead(report=report)
