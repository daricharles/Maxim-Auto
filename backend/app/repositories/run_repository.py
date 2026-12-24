"""Append-oriented SQLAlchemy repository for multi-tool AssessmentRuns (ADR-013)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from functools import cache
from types import MappingProxyType
from typing import Any, cast

from sqlalchemy import CursorResult, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.db.models.assessment import AssessmentModel
from app.db.models.run import AssessmentRunModel
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.domain.execution_classification import ExecutionClass, classify_homogeneous
from app.domain.runs import (
    ACTIVE_RUN_STATUSES,
    AssessmentRunRecord,
    RunExecutionMode,
    RunPreparationState,
    RunStatus,
)


@cache
def _default_registry() -> ExecutionAdapterRegistry:
    """Closed registry used only to *classify* runs; classification is not enablement."""
    return ExecutionAdapterRegistry.default()


_ACTIVE_RUN_VALUES: tuple[str, ...] = tuple(s.value for s in ACTIVE_RUN_STATUSES)


def _normalize_utc(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC)


def _to_domain(model: AssessmentRunModel) -> AssessmentRunRecord:
    return AssessmentRunRecord(
        id=model.id,
        assessment_id=model.assessment_id,
        engagement_id=model.engagement_id,
        target_id=model.target_id,
        execution_mode=RunExecutionMode(model.execution_mode),
        max_concurrency=model.max_concurrency,
        status=RunStatus(model.status),
        selected_tools=tuple(MappingProxyType(dict(item)) for item in model.selected_tools_json),
        total_children=model.total_children,
        completed_children=model.completed_children,
        failed_children=model.failed_children,
        cancelled_children=model.cancelled_children,
        blocked_children=model.blocked_children,
        cancellation_requested_at=(
            _normalize_utc(model.cancellation_requested_at)
            if model.cancellation_requested_at is not None
            else None
        ),
        cancellation_reason=model.cancellation_reason,
        started_at=_normalize_utc(model.started_at) if model.started_at is not None else None,
        finished_at=_normalize_utc(model.finished_at) if model.finished_at is not None else None,
        created_at=_normalize_utc(model.created_at),
        updated_at=_normalize_utc(model.updated_at),
        preparation_state=RunPreparationState(model.preparation_state),
        execution_class=ExecutionClass(model.execution_class),
    )


class SQLAlchemyAssessmentRunRepository:
    """Persistence repository for parent AssessmentRun orchestration records."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    @property
    def session(self) -> AsyncSession:
        """The session this repository writes through (read-only access for eligibility)."""
        return self._session

    async def create(
        self,
        *,
        run_id: str,
        assessment_id: str,
        engagement_id: str,
        target_id: str,
        execution_mode: RunExecutionMode,
        max_concurrency: int,
        selected_tools: Sequence[Mapping[str, Any]],
        status: RunStatus,
        now: datetime,
        preparation_state: RunPreparationState = RunPreparationState.READY,
        commit: bool = True,
    ) -> AssessmentRunRecord:
        ts = _normalize_utc(now)
        # The run's class is derived from its tools in the closed registry (never supplied by
        # the caller) and must be homogeneous. Unregistered tools raise (fail closed).
        registry = _default_registry()
        run_class = classify_homogeneous(
            registry.classify(tool_id=str(item["tool_id"]), tool_version=str(item["tool_version"]))
            for item in selected_tools
        )
        model = AssessmentRunModel(
            id=run_id,
            assessment_id=assessment_id,
            engagement_id=engagement_id,
            target_id=target_id,
            execution_mode=execution_mode.value,
            max_concurrency=max_concurrency,
            status=status.value,
            preparation_state=preparation_state.value,
            execution_class=run_class.value,
            selected_tools_json=[dict(item) for item in selected_tools],
            total_children=len(selected_tools),
            completed_children=0,
            failed_children=0,
            cancelled_children=0,
            blocked_children=0,
            created_at=ts,
            updated_at=ts,
        )
        self._session.add(model)
        try:
            await self._session.flush()
            if commit:
                await self._session.commit()
        except IntegrityError as exc:
            if commit:
                await self._session.rollback()
            if "deleted assessment" in str(exc).lower():
                raise ConflictError(
                    "Assessment has been deleted and cannot start a new multi-tool run."
                ) from exc
            raise ConflictError(
                "An active multi-tool assessment run already exists for this assessment."
            ) from exc
        return _to_domain(model)

    async def get_by_id(self, run_id: str) -> AssessmentRunRecord | None:
        model = await self._session.get(AssessmentRunModel, run_id)
        return _to_domain(model) if model is not None else None

    async def get_visible_by_id(self, run_id: str) -> AssessmentRunRecord | None:
        """Return a run only if its parent assessment exists and is not soft-deleted."""
        stmt = (
            select(AssessmentRunModel)
            .join(AssessmentModel, AssessmentModel.id == AssessmentRunModel.assessment_id)
            .where(
                AssessmentRunModel.id == run_id,
                AssessmentModel.deleted_at.is_(None),
            )
        )
        model = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(model) if model is not None else None

    async def list_preparing_ids(
        self,
        *,
        exclude_ids: set[str] | None = None,
        limit: int = 100,
    ) -> list[str]:
        stmt = select(AssessmentRunModel.id).where(
            AssessmentRunModel.preparation_state == RunPreparationState.PREPARING.value
        )
        if exclude_ids:
            stmt = stmt.where(AssessmentRunModel.id.not_in(exclude_ids))
        stmt = stmt.limit(limit)
        return [str(row) for row in (await self._session.execute(stmt)).scalars().all()]

    async def get_active_for_assessment(self, assessment_id: str) -> AssessmentRunRecord | None:
        stmt = (
            select(AssessmentRunModel)
            .where(
                AssessmentRunModel.assessment_id == assessment_id,
                or_(
                    AssessmentRunModel.status.in_(_ACTIVE_RUN_VALUES),
                    AssessmentRunModel.preparation_state == RunPreparationState.PREPARING.value,
                ),
            )
            .limit(1)
        )
        result = await self._session.execute(stmt)
        model = result.scalar_one_or_none()
        return _to_domain(model) if model is not None else None

    async def list_by_assessment(
        self,
        assessment_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AssessmentRunRecord], int]:
        total_stmt = (
            select(func.count())
            .select_from(AssessmentRunModel)
            .where(AssessmentRunModel.assessment_id == assessment_id)
        )
        total = int((await self._session.execute(total_stmt)).scalar_one())
        stmt = (
            select(AssessmentRunModel)
            .where(AssessmentRunModel.assessment_id == assessment_id)
            .order_by(AssessmentRunModel.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_to_domain(row) for row in rows], total

    async def update_aggregate(
        self,
        *,
        run_id: str,
        status: RunStatus,
        completed_children: int,
        failed_children: int,
        cancelled_children: int,
        blocked_children: int,
        now: datetime,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
        cancellation_requested_at: datetime | None = None,
        cancellation_reason: str | None = None,
        preparation_state: RunPreparationState | None = None,
        expected_statuses: Sequence[RunStatus] | None = None,
        expected_preparation_state: RunPreparationState | None = None,
        require_not_cancelled: bool = False,
        commit: bool = True,
    ) -> AssessmentRunRecord | None:
        ts = _normalize_utc(now)
        values: dict[str, Any] = {
            "status": status.value,
            "completed_children": completed_children,
            "failed_children": failed_children,
            "cancelled_children": cancelled_children,
            "blocked_children": blocked_children,
            "updated_at": ts,
        }
        if preparation_state is not None:
            values["preparation_state"] = preparation_state.value
        if started_at is not None:
            values["started_at"] = _normalize_utc(started_at)
        if finished_at is not None:
            values["finished_at"] = _normalize_utc(finished_at)
        if cancellation_requested_at is not None:
            values["cancellation_requested_at"] = _normalize_utc(cancellation_requested_at)
        if cancellation_reason is not None:
            values["cancellation_reason"] = cancellation_reason

        stmt = update(AssessmentRunModel).where(AssessmentRunModel.id == run_id)
        if expected_statuses is not None:
            stmt = stmt.where(AssessmentRunModel.status.in_([s.value for s in expected_statuses]))
        if expected_preparation_state is not None:
            stmt = stmt.where(
                AssessmentRunModel.preparation_state == expected_preparation_state.value
            )
        if require_not_cancelled:
            stmt = stmt.where(AssessmentRunModel.cancellation_requested_at.is_(None))
        stmt = stmt.values(**values)
        try:
            res = cast(CursorResult[Any], await self._session.execute(stmt))
        except IntegrityError as exc:
            if commit:
                await self._session.rollback()
            raise ConflictError(
                "Assessment run lifecycle transition rejected by database integrity constraints."
            ) from exc
        if res.rowcount != 1:
            return None
        if commit:
            await self._session.commit()
        else:
            await self._session.flush()
        self._session.expire_all()
        return await self.get_by_id(run_id)
