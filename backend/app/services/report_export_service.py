"""Export an assessment report to a local directory (immutable, atomic, validated).

The report is rebuilt from persisted records, validated against the versioned
`ReportDocument`, and written as a new file. An existing file is never overwritten and a run
never touches an earlier export, so reruns keep every previous report and its evidence.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import AppError, ValidationAppError
from app.db.models.environment import LLMProviderModel
from app.db.models.report_settings import SINGLETON_REPORT_SETTINGS_ID, ReportSettingsModel
from app.domain.audit import AuditOutcome
from app.domain.report_destination import (
    destination_required,
    report_filename,
    resolve_desktop_directory,
    validate_report_directory,
    write_new_file,
)
from app.schemas.report import ReportDocument
from app.services.audit_service import AuditService
from app.services.results_service import ResultsService


async def lookup_llm_providers(
    session: AsyncSession, ids: Sequence[str]
) -> dict[str, dict[str, Any]]:
    """Name, kind, locality and default model of providers. Never URLs or credentials."""
    if not ids:
        return {}
    rows = (
        await session.execute(select(LLMProviderModel).where(LLMProviderModel.id.in_(list(ids))))
    ).scalars()
    return {
        r.id: {
            "name": r.name,
            "kind": r.provider_kind,
            "locality": r.locality,
            "default_model": r.default_model,
        }
        for r in rows
    }


async def lookup_hostname_scope_basis(
    session: AsyncSession, execution_ids: Sequence[str]
) -> dict[str, str]:
    """The recorded hostname-scope basis of each execution that has a launch decision."""
    from app.db.models.launch_decision import ExecutionLaunchDecisionModel as Decision

    if not execution_ids:
        return {}
    rows = await session.execute(
        select(Decision.execution_id, Decision.hostname_scope_basis).where(
            Decision.execution_id.in_(list(execution_ids))
        )
    )
    return {execution_id: basis for execution_id, basis in rows}


class ReportWriteError(AppError):
    status_code = 500
    code = "report_write_failed"


@dataclass(frozen=True, slots=True)
class ReportDestination:
    configured: str | None
    effective: str | None
    source: str  # "configured" | "desktop_default" | "unavailable"
    updated_at: datetime | None


@dataclass(frozen=True, slots=True)
class ExportedReport:
    filename: str
    directory: str
    sha256: str
    size_bytes: int
    exported_at: datetime
    schema_version: str


class ReportExportService:
    def __init__(
        self,
        *,
        session: AsyncSession,
        results: ResultsService,
        audit: AuditService,
        environ: Mapping[str, str] | None = None,
        home: Path | None = None,
        protected: Sequence[Path] = (),
        now_fn: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._session = session
        self._results = results
        self._audit = audit
        self._environ = dict(os.environ) if environ is None else environ
        self._home = home or Path.home()
        self._protected = tuple(protected)
        self._now = now_fn

    async def _row(self) -> ReportSettingsModel | None:
        return (
            await self._session.execute(
                select(ReportSettingsModel).where(
                    ReportSettingsModel.id == SINGLETON_REPORT_SETTINGS_ID
                )
            )
        ).scalar_one_or_none()

    async def get_destination(self) -> ReportDestination:
        row = await self._row()
        configured = row.report_directory if row is not None else None
        updated_at = row.updated_at if row is not None else None
        if configured:
            try:
                effective = validate_report_directory(
                    configured, home=self._home, protected=self._protected
                )
                return ReportDestination(configured, str(effective), "configured", updated_at)
            except ValidationAppError:
                # A chosen directory that has since disappeared must not silently fall back.
                return ReportDestination(configured, None, "unavailable", updated_at)
        desktop = resolve_desktop_directory(environ=self._environ, home=self._home)
        if desktop is not None:
            return ReportDestination(None, str(desktop), "desktop_default", updated_at)
        return ReportDestination(None, None, "unavailable", updated_at)

    async def set_destination(
        self, directory: str | None, *, actor: str = "local_user", source: str = "desktop_api"
    ) -> ReportDestination:
        resolved: str | None = None
        if directory is not None:
            resolved = str(
                validate_report_directory(directory, home=self._home, protected=self._protected)
            )
        now = self._now().astimezone(UTC)
        try:
            row = await self._row()
            previous = row.report_directory if row is not None else None
            if row is None:
                self._session.add(
                    ReportSettingsModel(
                        id=SINGLETON_REPORT_SETTINGS_ID, report_directory=resolved, updated_at=now
                    )
                )
            else:
                row.report_directory = resolved
                row.updated_at = now
            await self._audit.record_event(
                event_type="report_settings.destination_updated",
                actor=actor,
                source=source,
                outcome=AuditOutcome.SUCCESS,
                resource_type="report_settings",
                resource_id="default",
                metadata={"previous": previous, "directory": resolved},
                commit=False,
            )
            await self._session.commit()
        except Exception:
            await self._session.rollback()
            raise
        return await self.get_destination()

    async def export(
        self,
        *,
        assessment: Any,
        engagement: Any,
        target: Any,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> ExportedReport:
        destination = await self.get_destination()
        if destination.effective is None:
            raise destination_required()
        report = await self._results.build_report(
            assessment=assessment, engagement=engagement, target=target
        )
        try:
            document = ReportDocument.model_validate(report)
        except ValidationError as exc:
            raise ReportWriteError(
                "The report did not match its schema and was not saved.",
                details={"errors": [e["loc"] for e in exc.errors()][:20]},
            ) from exc
        data = (
            json.dumps(document.model_dump(mode="json"), indent=2, ensure_ascii=True) + "\n"
        ).encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        exported_at = self._now().astimezone(UTC)
        llm_names = [
            str(item.get("name") or item.get("provider_id") or "") for item in report["llm"]
        ]
        filename = report_filename(
            tools=[t["tool_id"] for t in report["tools"]],
            llms=[n for n in llm_names if n],
            target=str(report["target_and_scope"]["target_name"]),
            stamp=exported_at.strftime("%Y%m%dT%H%M%SZ"),
            unique=uuid4().hex[:8],
        )
        try:
            path = await asyncio.to_thread(
                write_new_file, Path(destination.effective), filename, data
            )
        except OSError as exc:
            await self._audit_failure(assessment.id, filename, exc, actor, source)
            raise ReportWriteError(
                "The report could not be written to the report directory.",
                details={"reason": type(exc).__name__},
            ) from exc
        await self._audit.record_event(
            event_type="report.exported",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="assessment",
            resource_id=assessment.id,
            metadata={
                "assessment_id": assessment.id,
                "engagement_id": engagement.id,
                "filename": path.name,
                "directory": destination.effective,
                "sha256": digest,
                "size_bytes": len(data),
                "schema_version": document.schema_version,
            },
        )
        return ExportedReport(
            filename=path.name,
            directory=destination.effective,
            sha256=digest,
            size_bytes=len(data),
            exported_at=exported_at,
            schema_version=document.schema_version,
        )

    async def _audit_failure(
        self, assessment_id: str, filename: str, exc: OSError, actor: str, source: str
    ) -> None:
        await self._audit.record_event(
            event_type="report.export_failed",
            actor=actor,
            source=source,
            outcome=AuditOutcome.FAILURE,
            resource_type="assessment",
            resource_id=assessment_id,
            metadata={"filename": filename, "reason": type(exc).__name__},
        )
