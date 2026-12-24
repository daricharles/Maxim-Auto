"""Append-oriented persistence repository for Assessment Executions (Phase 3D.1).

Security and transaction boundaries:
- Intentionally exposes NO delete operation, NO arbitrary status-update operation,
  NO automatic retry, and NO Docker or worker dispatch.
- Every state transition uses conditional `UPDATE ... WHERE id = :id AND status = :expected`
  and verifies `rowcount == 1`.
- Caller-owned `commit=False` operations never implicitly commit or roll back on error,
  preserving enclosing transactions and SAVEPOINTs.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from functools import cache
from types import MappingProxyType
from typing import Any, Protocol

from sqlalchemy import and_, case, func, literal, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, ValidationAppError
from app.db.base import UTCDateTime
from app.db.models.assessment import AssessmentModel
from app.db.models.cleanup import ExecutionCleanupTaskModel
from app.db.models.execution import AssessmentExecutionModel
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.domain.executions import (
    ACTIVE_EXECUTION_STATUSES,
    DEFAULT_TIMEOUT_SECONDS,
    TERMINAL_EXECUTION_STATUSES,
    AssessmentExecutionRecord,
    CleanupStatus,
    ExecutionStatus,
    validate_execution_transition,
)
from app.domain.policy import PolicyOutcome, PolicyReasonCode
from app.domain.runtime import CleanupOutcome

_ACTIVE_STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in ACTIVE_EXECUTION_STATUSES)


# `ownership_unknown` needs operator attention, so records report it as failed.
_PRESENTED_CLEANUP: dict[str, CleanupStatus] = {
    CleanupOutcome.VERIFIED.value: CleanupStatus.VERIFIED,
    CleanupOutcome.PENDING.value: CleanupStatus.PENDING,
    CleanupOutcome.FAILED.value: CleanupStatus.FAILED,
    CleanupOutcome.OWNERSHIP_UNKNOWN.value: CleanupStatus.FAILED,
}


@cache
def _default_registry() -> ExecutionAdapterRegistry:
    """Closed registry used only to *classify* rows; classification is not enablement."""
    return ExecutionAdapterRegistry.default()


def _normalize_utc(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


def _to_domain(model: AssessmentExecutionModel) -> AssessmentExecutionRecord:
    return AssessmentExecutionRecord(
        id=model.id,
        assessment_id=model.assessment_id,
        engagement_id=model.engagement_id,
        target_id=model.target_id,
        attempt_number=model.attempt_number,
        checkpoint_a_snapshot_id=model.checkpoint_a_snapshot_id,
        checkpoint_b_snapshot_id=model.checkpoint_b_snapshot_id,
        checkpoint_b_outcome=PolicyOutcome(model.checkpoint_b_outcome),
        checkpoint_b_reason_codes=tuple(
            PolicyReasonCode(code) for code in model.checkpoint_b_reason_codes_json
        ),
        allows_execution=bool(model.allows_execution),
        tool_id=model.tool_id,
        tool_version=model.tool_version,
        tool_image_digest=model.tool_image_digest,
        tool_config=MappingProxyType(dict(model.tool_config_json)),
        status=ExecutionStatus(model.status),
        worker_id=model.worker_id,
        container_id=model.container_id,
        network_id=model.network_id,
        exit_code=model.exit_code,
        cleanup_status=CleanupStatus(model.cleanup_status),
        timeout_seconds=model.timeout_seconds,
        cancellation_requested_at=model.cancellation_requested_at,
        cancellation_reason=model.cancellation_reason,
        started_at=model.started_at,
        finished_at=model.finished_at,
        heartbeat_at=model.heartbeat_at,
        created_at=model.created_at,
        updated_at=model.updated_at,
        run_id=model.run_id,
        tool_slot_index=model.tool_slot_index,
        tool_profile_id=model.tool_profile_id,
        tool_environment_id=model.tool_environment_id,
        tool_commit_sha=model.tool_commit_sha,
        llm_provider_id=model.llm_provider_id,
        llm_model_id=model.llm_model_id,
        runtime_kind=model.runtime_kind,
        daemon_id=model.daemon_id,
        execution_class=ExecutionClass(model.execution_class),
        network_mode=RecordedNetworkMode(model.network_mode),
    )


class ExecutionRepository(Protocol):
    """Persistence contract for Phase 3D.1 assessment executions."""

    async def allocate_next_attempt_number(self, assessment_id: str) -> int: ...

    async def create(
        self,
        *,
        execution_id: str,
        assessment_id: str,
        engagement_id: str,
        target_id: str,
        attempt_number: int,
        checkpoint_a_snapshot_id: str,
        checkpoint_b_snapshot_id: str,
        checkpoint_b_outcome: PolicyOutcome,
        checkpoint_b_reason_codes: Sequence[PolicyReasonCode],
        tool_id: str,
        tool_version: str,
        tool_image_digest: str | None,
        tool_config: Mapping[str, Any],
        status: ExecutionStatus,
        now: datetime,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
        cleanup_status: CleanupStatus = CleanupStatus.NOT_STARTED,
        allows_execution: bool = False,
        run_id: str | None = None,
        tool_slot_index: int | None = None,
        tool_profile_id: str | None = None,
        tool_environment_id: str | None = None,
        tool_commit_sha: str | None = None,
        llm_provider_id: str | None = None,
        llm_model_id: str | None = None,
        runtime_kind: str | None = None,
        daemon_id: str | None = None,
        commit: bool = True,
    ) -> AssessmentExecutionRecord: ...

    async def get_by_id(self, execution_id: str) -> AssessmentExecutionRecord | None: ...

    async def get_visible_by_id(self, execution_id: str) -> AssessmentExecutionRecord | None: ...

    async def get_unresolved_cleanup_state_for_assessment(
        self,
        assessment_id: str,
    ) -> str | None: ...

    async def get_by_id_for_assessment(
        self,
        assessment_id: str,
        execution_id: str,
    ) -> AssessmentExecutionRecord | None: ...

    async def list_by_assessment(
        self,
        assessment_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AssessmentExecutionRecord], int]: ...

    async def get_latest_for_assessment(
        self,
        assessment_id: str,
    ) -> AssessmentExecutionRecord | None: ...

    async def get_active_for_assessment(
        self,
        assessment_id: str,
    ) -> AssessmentExecutionRecord | None: ...

    async def get_active_for_run_slot(
        self,
        run_id: str,
        tool_slot_index: int,
    ) -> AssessmentExecutionRecord | None: ...

    async def list_by_run(
        self,
        run_id: str,
    ) -> list[AssessmentExecutionRecord]: ...

    async def list_active(self, *, limit: int = 100) -> list[AssessmentExecutionRecord]: ...

    async def transition_status(
        self,
        execution_id: str,
        *,
        expected_status: ExecutionStatus,
        target_status: ExecutionStatus,
        updated_at: datetime,
        worker_id: str | None = None,
        container_id: str | None = None,
        network_id: str | None = None,
        exit_code: int | None = None,
        cleanup_status: CleanupStatus | None = None,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
        heartbeat_at: datetime | None = None,
        cancellation_requested_at: datetime | None = None,
        cancellation_reason: str | None = None,
        runtime_kind: str | None = None,
        daemon_id: str | None = None,
        launch_decision_id: str | None = None,
        commit: bool = True,
    ) -> AssessmentExecutionRecord | None: ...

    async def update_runtime_metadata(
        self,
        execution_id: str,
        *,
        expected_status: ExecutionStatus,
        updated_at: datetime,
        heartbeat_at: datetime | None = None,
        container_id: str | None = None,
        network_id: str | None = None,
        cleanup_status: CleanupStatus | None = None,
        commit: bool = True,
    ) -> AssessmentExecutionRecord | None: ...

    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...


class SQLAlchemyExecutionRepository:
    """SQLAlchemy 2.x implementation of `ExecutionRepository`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def allocate_next_attempt_number(self, assessment_id: str) -> int:
        """Compute the next sequential attempt number for `assessment_id`.

        Callers must invoke this inside a serialized write transaction (e.g., SQLite
        `BEGIN IMMEDIATE`); the `uq_assessment_executions_attempt` constraint provides
        additional database-level collision protection.
        """
        stmt = select(func.coalesce(func.max(AssessmentExecutionModel.attempt_number), 0)).where(
            AssessmentExecutionModel.assessment_id == assessment_id
        )
        current_max = int((await self._session.execute(stmt)).scalar_one())
        return current_max + 1

    async def create(
        self,
        *,
        execution_id: str,
        assessment_id: str,
        engagement_id: str,
        target_id: str,
        attempt_number: int,
        checkpoint_a_snapshot_id: str,
        checkpoint_b_snapshot_id: str,
        checkpoint_b_outcome: PolicyOutcome,
        checkpoint_b_reason_codes: Sequence[PolicyReasonCode],
        tool_id: str,
        tool_version: str,
        tool_image_digest: str | None,
        tool_config: Mapping[str, Any],
        status: ExecutionStatus,
        now: datetime,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
        cleanup_status: CleanupStatus = CleanupStatus.NOT_STARTED,
        allows_execution: bool = False,
        run_id: str | None = None,
        tool_slot_index: int | None = None,
        tool_profile_id: str | None = None,
        tool_environment_id: str | None = None,
        tool_commit_sha: str | None = None,
        llm_provider_id: str | None = None,
        llm_model_id: str | None = None,
        runtime_kind: str | None = None,
        daemon_id: str | None = None,
        commit: bool = True,
    ) -> AssessmentExecutionRecord:
        utc_now = _normalize_utc(now)
        # Class and network mode are derived from the closed registry, never from the caller. An
        # unregistered tool/version raises NotFoundError (fail closed) before any row is written.
        classification = _default_registry().classify(tool_id=tool_id, tool_version=tool_version)
        # Validate all domain invariants before persisting
        validated = AssessmentExecutionRecord(
            id=execution_id,
            assessment_id=assessment_id,
            engagement_id=engagement_id,
            target_id=target_id,
            attempt_number=attempt_number,
            checkpoint_a_snapshot_id=checkpoint_a_snapshot_id,
            checkpoint_b_snapshot_id=checkpoint_b_snapshot_id,
            checkpoint_b_outcome=checkpoint_b_outcome,
            checkpoint_b_reason_codes=tuple(checkpoint_b_reason_codes),
            allows_execution=allows_execution,
            tool_id=tool_id,
            tool_version=tool_version,
            tool_image_digest=tool_image_digest,
            tool_config=MappingProxyType(dict(tool_config)),
            status=status,
            cleanup_status=cleanup_status,
            timeout_seconds=timeout_seconds,
            created_at=utc_now,
            updated_at=utc_now,
            run_id=run_id,
            tool_slot_index=tool_slot_index,
            tool_profile_id=tool_profile_id,
            tool_environment_id=tool_environment_id,
            tool_commit_sha=tool_commit_sha,
            llm_provider_id=llm_provider_id,
            llm_model_id=llm_model_id,
            runtime_kind=runtime_kind,
            daemon_id=daemon_id,
            execution_class=classification.execution_class,
            network_mode=classification.network_mode,
        )

        row = AssessmentExecutionModel(
            id=validated.id,
            assessment_id=validated.assessment_id,
            engagement_id=validated.engagement_id,
            target_id=validated.target_id,
            attempt_number=validated.attempt_number,
            checkpoint_a_snapshot_id=validated.checkpoint_a_snapshot_id,
            checkpoint_b_snapshot_id=validated.checkpoint_b_snapshot_id,
            checkpoint_b_outcome=validated.checkpoint_b_outcome.value,
            checkpoint_b_reason_codes_json=[
                code.value for code in validated.checkpoint_b_reason_codes
            ],
            allows_execution=validated.allows_execution,
            tool_id=validated.tool_id,
            tool_version=validated.tool_version,
            tool_image_digest=validated.tool_image_digest,
            tool_config_json=dict(validated.tool_config),
            status=validated.status.value,
            worker_id=None,
            container_id=None,
            network_id=None,
            exit_code=None,
            cleanup_status=validated.cleanup_status.value,
            timeout_seconds=validated.timeout_seconds,
            cancellation_requested_at=None,
            cancellation_reason=None,
            started_at=None,
            finished_at=None,
            heartbeat_at=None,
            created_at=utc_now,
            updated_at=utc_now,
            run_id=validated.run_id,
            tool_slot_index=validated.tool_slot_index,
            tool_profile_id=validated.tool_profile_id,
            tool_environment_id=validated.tool_environment_id,
            tool_commit_sha=validated.tool_commit_sha,
            llm_provider_id=validated.llm_provider_id,
            llm_model_id=validated.llm_model_id,
            runtime_kind=validated.runtime_kind,
            daemon_id=validated.daemon_id,
            execution_class=validated.execution_class.value,
            network_mode=validated.network_mode.value,
        )
        self._session.add(row)
        try:
            if commit:
                await self._session.commit()
                await self._session.refresh(row)
            else:
                await self._session.flush()
        except IntegrityError as exc:
            if commit:
                await self._session.rollback()
            raise ConflictError(
                "Assessment execution could not be created due to an integrity, provenance, "
                "attempt-number, or active-execution conflict."
            ) from exc
        return _to_domain(row)

    async def _current(self, row: AssessmentExecutionModel) -> AssessmentExecutionRecord:
        """Domain record carrying the current cleanup status.

        A terminal row is immutable and keeps what was known when it finished. Later
        progress lives only on its cleanup task, which therefore wins when present.
        """
        record = _to_domain(row)
        if record.status not in TERMINAL_EXECUTION_STATUSES:
            return record
        state = await self._session.scalar(
            select(ExecutionCleanupTaskModel.state).where(
                ExecutionCleanupTaskModel.execution_id == record.id
            )
        )
        return (
            record if state is None else replace(record, cleanup_status=_PRESENTED_CLEANUP[state])
        )

    async def get_by_id(self, execution_id: str) -> AssessmentExecutionRecord | None:
        stmt = select(AssessmentExecutionModel).where(AssessmentExecutionModel.id == execution_id)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return await self._current(row) if row is not None else None

    async def get_visible_by_id(self, execution_id: str) -> AssessmentExecutionRecord | None:
        """Return an execution only if its parent assessment exists and is not soft-deleted."""
        stmt = (
            select(AssessmentExecutionModel)
            .join(AssessmentModel, AssessmentModel.id == AssessmentExecutionModel.assessment_id)
            .where(
                AssessmentExecutionModel.id == execution_id,
                AssessmentModel.deleted_at.is_(None),
            )
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return await self._current(row) if row is not None else None

    async def get_unresolved_cleanup_state_for_assessment(
        self,
        assessment_id: str,
    ) -> str | None:
        """Return the earliest unresolved cleanup state for an assessment, if any.

        Because terminal `assessment_executions` rows are immutable, an existing
        `execution_cleanup_tasks` row is authoritative for current cleanup progress.
        Legacy executions without a cleanup task fall back to `cleanup_status`.
        """
        stmt = (
            select(
                func.coalesce(
                    ExecutionCleanupTaskModel.state,
                    AssessmentExecutionModel.cleanup_status,
                )
            )
            .select_from(AssessmentExecutionModel)
            .outerjoin(
                ExecutionCleanupTaskModel,
                ExecutionCleanupTaskModel.execution_id == AssessmentExecutionModel.id,
            )
            .where(
                AssessmentExecutionModel.assessment_id == assessment_id,
                or_(
                    and_(
                        ExecutionCleanupTaskModel.execution_id.is_not(None),
                        ExecutionCleanupTaskModel.state != CleanupOutcome.VERIFIED.value,
                    ),
                    and_(
                        ExecutionCleanupTaskModel.execution_id.is_(None),
                        AssessmentExecutionModel.cleanup_status.in_(
                            (CleanupStatus.PENDING.value, CleanupStatus.FAILED.value)
                        ),
                    ),
                ),
            )
            .order_by(AssessmentExecutionModel.created_at.asc(), AssessmentExecutionModel.id.asc())
            .limit(1)
        )
        state = (await self._session.execute(stmt)).scalar_one_or_none()
        return str(state) if state is not None else None

    async def get_by_id_for_assessment(
        self,
        assessment_id: str,
        execution_id: str,
    ) -> AssessmentExecutionRecord | None:
        stmt = select(AssessmentExecutionModel).where(
            AssessmentExecutionModel.id == execution_id,
            AssessmentExecutionModel.assessment_id == assessment_id,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return await self._current(row) if row is not None else None

    async def list_by_assessment(
        self,
        assessment_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AssessmentExecutionRecord], int]:
        count_stmt = (
            select(func.count())
            .select_from(AssessmentExecutionModel)
            .where(AssessmentExecutionModel.assessment_id == assessment_id)
        )
        total = int((await self._session.execute(count_stmt)).scalar_one())

        rows_stmt = (
            select(AssessmentExecutionModel)
            .where(AssessmentExecutionModel.assessment_id == assessment_id)
            .order_by(AssessmentExecutionModel.attempt_number.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([await self._current(row) for row in rows], total)

    async def get_latest_for_assessment(
        self,
        assessment_id: str,
    ) -> AssessmentExecutionRecord | None:
        stmt = (
            select(AssessmentExecutionModel)
            .where(AssessmentExecutionModel.assessment_id == assessment_id)
            .order_by(AssessmentExecutionModel.attempt_number.desc())
            .limit(1)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return await self._current(row) if row is not None else None

    async def get_active_for_assessment(
        self,
        assessment_id: str,
    ) -> AssessmentExecutionRecord | None:
        stmt = (
            select(AssessmentExecutionModel)
            .where(
                AssessmentExecutionModel.assessment_id == assessment_id,
                AssessmentExecutionModel.status.in_(_ACTIVE_STATUS_VALUES),
            )
            .limit(1)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def get_active_for_run_slot(
        self,
        run_id: str,
        tool_slot_index: int,
    ) -> AssessmentExecutionRecord | None:
        stmt = (
            select(AssessmentExecutionModel)
            .where(
                AssessmentExecutionModel.run_id == run_id,
                AssessmentExecutionModel.tool_slot_index == tool_slot_index,
                AssessmentExecutionModel.status.in_(_ACTIVE_STATUS_VALUES),
            )
            .limit(1)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def list_by_run(
        self,
        run_id: str,
    ) -> list[AssessmentExecutionRecord]:
        stmt = (
            select(AssessmentExecutionModel)
            .where(AssessmentExecutionModel.run_id == run_id)
            .order_by(
                AssessmentExecutionModel.tool_slot_index.asc(),
                AssessmentExecutionModel.attempt_number.asc(),
            )
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [await self._current(row) for row in rows]

    async def list_active(self, *, limit: int = 100) -> list[AssessmentExecutionRecord]:
        stmt = (
            select(AssessmentExecutionModel)
            .where(AssessmentExecutionModel.status.in_(_ACTIVE_STATUS_VALUES))
            .order_by(AssessmentExecutionModel.created_at.asc(), AssessmentExecutionModel.id.asc())
            .limit(limit)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_to_domain(row) for row in rows]

    async def transition_status(
        self,
        execution_id: str,
        *,
        expected_status: ExecutionStatus,
        target_status: ExecutionStatus,
        updated_at: datetime,
        worker_id: str | None = None,
        container_id: str | None = None,
        network_id: str | None = None,
        exit_code: int | None = None,
        cleanup_status: CleanupStatus | None = None,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
        heartbeat_at: datetime | None = None,
        cancellation_requested_at: datetime | None = None,
        cancellation_reason: str | None = None,
        runtime_kind: str | None = None,
        daemon_id: str | None = None,
        launch_decision_id: str | None = None,
        commit: bool = True,
    ) -> AssessmentExecutionRecord | None:
        """Conditionally transition an execution from `expected_status` to `target_status`.

        Validates the transition against the domain state machine, executes
        `UPDATE ... WHERE id = :id AND status = :expected_status`, and returns `None`
        if `rowcount != 1` (concurrent modification or status mismatch).
        """
        validate_execution_transition(expected_status, target_status)

        if (
            expected_status is ExecutionStatus.PREPARING
            and target_status is ExecutionStatus.RUNNING
            and launch_decision_id is None
        ):
            # ADR-020: RUNNING means "launch authorized". Only the fence supplies the decision.
            raise ValidationAppError(
                "PREPARING -> RUNNING requires the fence's launch_decision_id."
            )
        if launch_decision_id is not None and not (
            expected_status is ExecutionStatus.PREPARING
            and target_status is ExecutionStatus.RUNNING
        ):
            raise ValidationAppError("launch_decision_id is set only by PREPARING -> RUNNING.")

        # Enforce cancellation & cleanup invariants before issuing the conditional UPDATE
        if target_status is ExecutionStatus.CANCELLING:
            if cancellation_requested_at is None:
                raise ValidationAppError(
                    "Transitioning to CANCELLING requires cancellation_requested_at."
                )
            if cleanup_status is CleanupStatus.VERIFIED:
                raise ValidationAppError(
                    "CANCELLING execution cannot have cleanup_status='verified'."
                )
        elif target_status is ExecutionStatus.CANCELLED:
            if finished_at is None:
                raise ValidationAppError("Transitioning to CANCELLED requires finished_at.")
            if expected_status is ExecutionStatus.QUEUED:
                if cancellation_requested_at is None:
                    raise ValidationAppError(
                        "QUEUED -> CANCELLED requires cancellation_requested_at."
                    )
                if cleanup_status is not None and cleanup_status is not CleanupStatus.NOT_STARTED:
                    raise ValidationAppError(
                        "QUEUED -> CANCELLED cannot record runtime cleanup status."
                    )
            elif expected_status is ExecutionStatus.CANCELLING:
                if cleanup_status is not CleanupStatus.VERIFIED:
                    raise ValidationAppError(
                        "CANCELLING -> CANCELLED requires cleanup_status='verified'."
                    )

        values: dict[str, Any] = {
            "status": target_status.value,
            "updated_at": _normalize_utc(updated_at),
        }
        if worker_id is not None:
            values["worker_id"] = worker_id
        if container_id is not None:
            values["container_id"] = container_id
        if network_id is not None:
            values["network_id"] = network_id
        if exit_code is not None:
            values["exit_code"] = exit_code
        if cleanup_status is not None:
            values["cleanup_status"] = cleanup_status.value
        if started_at is not None:
            values["started_at"] = _normalize_utc(started_at)
        if finished_at is not None:
            # A wall clock moved backwards must not make finishing (or stopping) impossible.
            finished = literal(_normalize_utc(finished_at), UTCDateTime())
            values["finished_at"] = case(
                (
                    AssessmentExecutionModel.started_at > finished,
                    AssessmentExecutionModel.started_at,
                ),
                else_=finished,
            )
        if heartbeat_at is not None:
            values["heartbeat_at"] = _normalize_utc(heartbeat_at)
        if cancellation_requested_at is not None:
            values["cancellation_requested_at"] = _normalize_utc(cancellation_requested_at)
        if cancellation_reason is not None:
            values["cancellation_reason"] = cancellation_reason
        if runtime_kind is not None:
            values["runtime_kind"] = runtime_kind
        if daemon_id is not None:
            values["daemon_id"] = daemon_id
        if launch_decision_id is not None:
            values["launch_decision_id"] = launch_decision_id

        stmt = (
            update(AssessmentExecutionModel)
            .where(
                AssessmentExecutionModel.id == execution_id,
                AssessmentExecutionModel.status == expected_status.value,
            )
            .values(**values)
        )
        try:
            result = await self._session.execute(stmt)
            rowcount = getattr(result, "rowcount", 0) or 0
            if rowcount != 1:
                if commit:
                    await self._session.rollback()
                return None

            if commit:
                await self._session.commit()
            else:
                await self._session.flush()
        except IntegrityError as exc:
            if commit:
                await self._session.rollback()
            raise ConflictError(
                "Execution status transition violated a database integrity invariant."
            ) from exc

        self._session.expire_all()
        return await self.get_by_id(execution_id)

    async def update_runtime_metadata(
        self,
        execution_id: str,
        *,
        expected_status: ExecutionStatus,
        updated_at: datetime,
        heartbeat_at: datetime | None = None,
        container_id: str | None = None,
        network_id: str | None = None,
        cleanup_status: CleanupStatus | None = None,
        commit: bool = True,
    ) -> AssessmentExecutionRecord | None:
        """Update narrowly scoped non-terminal runtime metadata with conditional status guard."""
        if expected_status in TERMINAL_EXECUTION_STATUSES:
            raise ConflictError(
                f"Cannot update runtime metadata for terminal status '{expected_status.value}'."
            )
        if cleanup_status is CleanupStatus.VERIFIED:
            raise ValidationAppError(
                "cleanup_status='verified' is not permitted on non-terminal executions."
            )
        if expected_status is ExecutionStatus.QUEUED and (
            container_id is not None
            or network_id is not None
            or (cleanup_status is not None and cleanup_status is not CleanupStatus.NOT_STARTED)
        ):
            raise ValidationAppError(
                "QUEUED executions cannot set container/network IDs or non-not_started cleanup."
            )
        if (
            heartbeat_at is None
            and container_id is None
            and network_id is None
            and cleanup_status is None
        ):
            raise ValidationAppError("At least one runtime metadata field must be provided.")

        values: dict[str, Any] = {"updated_at": _normalize_utc(updated_at)}
        if heartbeat_at is not None:
            values["heartbeat_at"] = _normalize_utc(heartbeat_at)
        if container_id is not None:
            values["container_id"] = container_id
        if network_id is not None:
            values["network_id"] = network_id
        if cleanup_status is not None:
            values["cleanup_status"] = cleanup_status.value

        stmt = (
            update(AssessmentExecutionModel)
            .where(
                AssessmentExecutionModel.id == execution_id,
                AssessmentExecutionModel.status == expected_status.value,
            )
            .values(**values)
        )
        try:
            result = await self._session.execute(stmt)
            rowcount = getattr(result, "rowcount", 0) or 0
            if rowcount != 1:
                if commit:
                    await self._session.rollback()
                return None

            if commit:
                await self._session.commit()
            else:
                await self._session.flush()
        except IntegrityError as exc:
            if commit:
                await self._session.rollback()
            raise ConflictError(
                "Execution runtime metadata update violated a database integrity invariant."
            ) from exc

        self._session.expire_all()
        return await self.get_by_id(execution_id)

    async def commit(self) -> None:
        try:
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise ConflictError(
                "Execution commit failed due to uniqueness or integrity conflict."
            ) from exc

    async def rollback(self) -> None:
        await self._session.rollback()
