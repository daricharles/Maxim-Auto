"""Durable cleanup state, and verification routed to the daemon that owns the resources."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.cleanup import ExecutionCleanupTaskModel
from app.db.models.execution import AssessmentExecutionModel
from app.db.session import DatabaseManager
from app.domain.execution_classification import ExecutionClass
from app.domain.executions import (
    TERMINAL_EXECUTION_STATUSES,
    AssessmentExecutionRecord,
    CleanupVerificationReceipt,
)
from app.domain.runtime import CleanupOutcome, RuntimeKind
from app.services.docker_runtime import CleanupAssessment, ContainerRuntime, DockerCleanupVerifier
from app.services.llm_manager.secret_store import redact_secrets
from app.services.llm_manager.tool_broker import ToolLLMBroker

_TERMINAL = tuple(status.value for status in TERMINAL_EXECUTION_STATUSES)


def owning_runtime(execution: AssessmentExecutionRecord) -> RuntimeKind:
    """Legacy NULL identity predates rootless support, so it is rootful."""
    return RuntimeKind(execution.runtime_kind or RuntimeKind.ROOTFUL)


async def record_cleanup_state(
    session: AsyncSession,
    *,
    execution_id: str,
    runtime_kind: RuntimeKind,
    state: CleanupOutcome,
    now: datetime,
    error: str = "",
    attempted: bool = True,
) -> None:
    """Upsert the task inside the caller's transaction. `verified` is never changed."""
    task = await session.get(ExecutionCleanupTaskModel, execution_id)
    if task is None:
        task = ExecutionCleanupTaskModel(
            execution_id=execution_id,
            runtime_kind=runtime_kind.value,
            attempts=0,
            created_at=now,
        )
        session.add(task)
    elif task.state == CleanupOutcome.VERIFIED:
        return
    task.state = state.value
    task.attempts += 1 if attempted else 0
    task.last_error = redact_secrets(error)[:1024] or None
    task.updated_at = now


async def outstanding_cleanup_ids(session: AsyncSession, *, limit: int) -> list[str]:
    """Unverified cleanups of finished executions, least recently tried first."""
    stmt = (
        select(ExecutionCleanupTaskModel.execution_id)
        .join(
            AssessmentExecutionModel,
            AssessmentExecutionModel.id == ExecutionCleanupTaskModel.execution_id,
        )
        .where(
            ExecutionCleanupTaskModel.state != CleanupOutcome.VERIFIED.value,
            AssessmentExecutionModel.status.in_(_TERMINAL),
        )
        .order_by(ExecutionCleanupTaskModel.updated_at, ExecutionCleanupTaskModel.execution_id)
        .limit(limit)
    )
    return [str(row) for row in (await session.execute(stmt)).scalars()]


async def outstanding_cleanup_counts(session: AsyncSession) -> dict[str, int]:
    stmt = (
        select(ExecutionCleanupTaskModel.state, func.count())
        .join(
            AssessmentExecutionModel,
            AssessmentExecutionModel.id == ExecutionCleanupTaskModel.execution_id,
        )
        .where(
            ExecutionCleanupTaskModel.state != CleanupOutcome.VERIFIED.value,
            AssessmentExecutionModel.status.in_(_TERMINAL),
        )
        .group_by(ExecutionCleanupTaskModel.state)
    )
    return {str(state): int(count) for state, count in (await session.execute(stmt)).all()}


class RoutedCleanupVerifier:
    """`CleanupVerifier` that asks the owning daemon and records the result durably."""

    def __init__(
        self,
        *,
        runtime_for: Callable[[RuntimeKind], ContainerRuntime | None],
        db_manager: DatabaseManager,
        broker: ToolLLMBroker | None,
        work_dir: Path | None,
        now_fn: Callable[[], datetime],
    ) -> None:
        self._runtime_for = runtime_for
        self._db_manager = db_manager
        self._broker = broker
        self._work_dir = work_dir
        self._now_fn = now_fn

    async def verify_cleanup(
        self, execution: AssessmentExecutionRecord
    ) -> CleanupVerificationReceipt:
        kind = owning_runtime(execution)
        if execution.execution_class is ExecutionClass.REAL:
            # The reaper alone settles a ``real`` run's cleanup (ADR-017 §7, ADR-020 §22.16). The
            # backend has no daemon view in this class, so a Docker answer here would be a second,
            # conflicting authority: report "not verified" and write nothing.
            return DockerCleanupVerifier(
                None,  # type: ignore[arg-type]  # not used: nothing is inspected
                broker=self._broker,
                work_dir=self._work_dir,
                now_fn=self._now_fn,
            ).receipt(
                execution.id,
                CleanupAssessment(CleanupOutcome.PENDING, "Awaiting the reaper's attestation."),
            )
        runtime = self._runtime_for(kind)
        verifier = DockerCleanupVerifier(
            runtime,  # type: ignore[arg-type]  # not used when None
            broker=self._broker,
            work_dir=self._work_dir,
            now_fn=self._now_fn,
        )
        if runtime is None:
            assessment = CleanupAssessment(
                CleanupOutcome.PENDING, f"No access to the {kind.value} runtime."
            )
        else:
            assessment = await verifier.assess_cleanup(execution)
        async with self._db_manager.session_factory() as session:
            await record_cleanup_state(
                session,
                execution_id=execution.id,
                runtime_kind=kind,
                state=assessment.outcome,
                now=self._now_fn(),
                error=assessment.detail,
            )
            await session.commit()
        return verifier.receipt(execution.id, assessment)
