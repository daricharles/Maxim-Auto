"""Multi-tool AssessmentRun orchestration service (ADR-013, Milestone 3).

Security invariants:
- Never weakens Checkpoint A, Checkpoint B, or PrelaunchAuthorizationGate.
- Every child execution is independently prepared via `ExecutionService.prepare_execution()`
  and therefore undergoes fresh Checkpoint B policy + DNS validation.
- Default scheduling is strictly sequential (`execution_mode=sequential`, `max_concurrency=1`).
- Child executions fail, time out, or cancel independently; a failed child never erases
  successful results from sibling children (`RunStatus.PARTIAL_SUCCESS`).
- Parent Emergency Stop cancels all active/queued children and revokes their broker tokens.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import text

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.domain.assessments import AssessmentStatus
from app.domain.audit import AuditOutcome
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.domain.execution_classification import (
    REASON_ADAPTER_NOT_REGISTERED,
    REASON_MIXED_CLASS_RUN,
    ExecutionClass,
    ExecutionCreationDeniedError,
    creation_denial_reasons,
)
from app.domain.executions import (
    ACTIVE_EXECUTION_STATUSES,
    AssessmentExecutionRecord,
    CleanupStatus,
    ExecutionStatus,
)
from app.domain.runs import (
    ACTIVE_RUN_STATUSES,
    MAX_RUN_TOOL_SLOTS,
    TERMINAL_RUN_STATUSES,
    AssessmentRunRecord,
    RunExecutionMode,
    RunPreparationState,
    RunStatus,
    ToolSlotPlan,
    derive_run_aggregate,
)
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.run_repository import SQLAlchemyAssessmentRunRepository
from app.services.audit_service import AuditService
from app.services.execution_eligibility import load_engagement_permitted_classes
from app.services.execution_service import ExecutionService
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.work_guard import assert_work_allowed

logger = logging.getLogger(__name__)


async def _run_cancellation_safe[T](coro: Awaitable[T]) -> tuple[T, bool]:
    """Run `coro` to completion even if repeated `CancelledError`s arrive.

    Creates a single task and awaits it until done (no untracked background tasks).
    Returns `(result, was_cancelled_again)` and never swallows non-cancellation errors.
    """
    task = asyncio.ensure_future(coro)
    repeated_cancel = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            repeated_cancel = True
    return task.result(), repeated_cancel


@dataclass(frozen=True, slots=True)
class AssessmentRunDetail:
    """Combined parent run and its ordered child executions."""

    run: AssessmentRunRecord
    children: tuple[AssessmentExecutionRecord, ...]


def _count_children(
    children: Sequence[AssessmentExecutionRecord],
) -> tuple[int, int, int, int]:
    """Return `(completed, failed, cancelled, blocked)` counts without requiring non-empty."""
    completed = sum(1 for c in children if c.status is ExecutionStatus.COMPLETED)
    failed = sum(
        1 for c in children if c.status in (ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT)
    )
    cancelled = sum(1 for c in children if c.status is ExecutionStatus.CANCELLED)
    blocked = sum(1 for c in children if c.status is ExecutionStatus.POLICY_BLOCKED)
    return completed, failed, cancelled, blocked


class AssessmentRunService:
    """Orchestrates multi-tool parent AssessmentRuns and independent child executions."""

    def __init__(
        self,
        *,
        run_repository: SQLAlchemyAssessmentRunRepository,
        assessment_repository: SQLAlchemyAssessmentRepository,
        execution_repository: SQLAlchemyExecutionRepository,
        execution_service: ExecutionService,
        adapter_registry: ExecutionAdapterRegistry | None = None,
        audit_service: AuditService | None = None,
        broker: ToolLLMBroker | None = None,
        now_fn: Callable[[], datetime] | None = None,
        rootless_available: Callable[[], Awaitable[bool]] | None = None,
    ) -> None:
        self._run_repo = run_repository
        self._assessment_repo = assessment_repository
        self._execution_repo = execution_repository
        self._execution_service = execution_service
        self._adapter_registry = adapter_registry or ExecutionAdapterRegistry.default()
        self._audit = audit_service
        self._broker = broker
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._rootless_available = rootless_available

    async def _require_creation_eligibility(
        self,
        *,
        assessment_id: str,
        engagement_id: str,
        tool_slots: Sequence[ToolSlotPlan],
        actor: str,
        source: str,
    ) -> None:
        """Deny the whole run before any row exists unless every slot is eligible (ADR-020 D10).

        Class comes from the closed registry, never from the caller. A run is homogeneous,
        every class must be eligible (M1: simulation only) and permitted by the engagement.
        An unregistered adapter or version is a typed creation denial (HTTP 422), the same
        as for a single execution.
        """
        reasons: list[str] = []
        classes: set[ExecutionClass] = set()
        try:
            classifications = [
                self._adapter_registry.classify(
                    tool_id=slot.tool_id, tool_version=slot.tool_version
                )
                for slot in tool_slots
            ]
        except NotFoundError:
            reasons.append(REASON_ADAPTER_NOT_REGISTERED)
        else:
            classes = {c.execution_class for c in classifications}
            if len(classes) > 1:
                reasons.append(REASON_MIXED_CLASS_RUN)
            permitted = await load_engagement_permitted_classes(
                self._run_repo.session, engagement_id
            )
            for slot, classification in zip(tool_slots, classifications, strict=True):
                for reason in creation_denial_reasons(
                    classification.execution_class,
                    permitted,
                    adapter=(slot.tool_id, slot.tool_version),
                ):
                    if reason not in reasons:
                        reasons.append(reason)
        if not reasons:
            return
        if self._audit is not None:
            await self._audit.record_event(
                event_type="execution.creation_denied",
                actor=actor,
                source=source,
                outcome=AuditOutcome.DENIED,
                resource_type="assessment",
                resource_id=assessment_id,
                metadata={
                    "assessment_id": assessment_id,
                    "engagement_id": engagement_id,
                    "scope": "run",
                    "tools": [
                        {"tool_id": slot.tool_id, "tool_version": slot.tool_version}
                        for slot in tool_slots
                    ],
                    "execution_classes": sorted(c.value for c in classes),
                    "reason_codes": reasons,
                },
            )
        raise ExecutionCreationDeniedError(
            tuple(reasons),
            status_code=422 if reasons == [REASON_ADAPTER_NOT_REGISTERED] else None,
        )

    async def create_run(
        self,
        *,
        assessment_id: str,
        tool_slots: Sequence[ToolSlotPlan],
        execution_mode: RunExecutionMode = RunExecutionMode.SEQUENTIAL,
        max_concurrency: int = 1,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> AssessmentRunDetail:
        """Create an AssessmentRun and prepare each child execution through Checkpoint B."""
        if not tool_slots or len(tool_slots) > MAX_RUN_TOOL_SLOTS:
            raise ValidationAppError(
                f"Multi-tool run requires between 1 and {MAX_RUN_TOOL_SLOTS} tool slots."
            )
        if execution_mode is RunExecutionMode.SEQUENTIAL and max_concurrency != 1:
            raise ValidationAppError("Sequential execution mode requires max_concurrency=1.")

        assessment = await self._assessment_repo.get_by_id(assessment_id)
        if assessment is None:
            raise NotFoundError("Assessment not found.")
        if assessment.status is not AssessmentStatus.POLICY_VERIFIED:
            raise ConflictError(
                f"Assessment in status '{assessment.status.value}' cannot launch a multi-tool run."
            )

        existing_active_run = await self._run_repo.get_active_for_assessment(assessment_id)
        if existing_active_run is not None:
            raise ConflictError(
                f"Assessment already has an active multi-tool run in status "
                f"'{existing_active_run.status.value}'."
            )

        await self._require_creation_eligibility(
            assessment_id=assessment.id,
            engagement_id=assessment.engagement_id,
            tool_slots=tool_slots,
            actor=actor,
            source=source,
        )

        # Validate every requested tool slot through the closed adapter registry
        # and enforce adapter readiness before accepting the run.
        validated_slots: list[ToolSlotPlan] = []
        seen_indices: set[int] = set()
        for slot in tool_slots:
            if slot.slot_index in seen_indices:
                raise ValidationAppError(f"Duplicate tool slot_index: {slot.slot_index}.")
            seen_indices.add(slot.slot_index)
            adapter = self._adapter_registry.resolve(
                tool_id=slot.tool_id, tool_version=slot.tool_version
            )
            if not adapter.capabilities.is_simulated:
                readiness = adapter.verify_readiness(
                    image_present=False,
                    rootless_available=(
                        self._rootless_available is not None and await self._rootless_available()
                    ),
                )
                if not readiness.ready:
                    raise ConflictError(
                        f"Tool '{adapter.capabilities.tool_id}' is not ready for execution "
                        f"({readiness.reason_code}): {readiness.detail}"
                    )
            validated_cfg = adapter.validate_config(slot.tool_config)
            bounded_timeout = min(
                slot.timeout_seconds,
                adapter.capabilities.resource_limits.max_timeout_seconds,
            )
            validated_slots.append(
                ToolSlotPlan(
                    slot_index=slot.slot_index,
                    tool_id=adapter.capabilities.tool_id,
                    tool_version=adapter.capabilities.tool_version,
                    tool_config=validated_cfg,
                    timeout_seconds=bounded_timeout,
                    tool_profile_id=slot.tool_profile_id,
                    tool_environment_id=slot.tool_environment_id,
                    tool_commit_sha=slot.tool_commit_sha or adapter.capabilities.pinned_commit_sha,
                    llm_provider_id=slot.llm_provider_id,
                    llm_model_id=slot.llm_model_id,
                )
            )
        validated_slots.sort(key=lambda s: s.slot_index)

        # One binding for the whole run, checked before any row is written.
        binding = await self._execution_service.resolve_runtime_binding()
        self._execution_service.require_daemon_identity(binding)

        session = getattr(self._run_repo, "_session", None)
        if session is not None:
            await assert_work_allowed(session)
        now = self._now_fn().astimezone(UTC)
        run_id = str(uuid4())
        run = await self._run_repo.create(
            run_id=run_id,
            assessment_id=assessment.id,
            engagement_id=assessment.engagement_id,
            target_id=assessment.target_id,
            execution_mode=execution_mode,
            max_concurrency=max_concurrency,
            selected_tools=[slot.to_plan_dict() for slot in validated_slots],
            status=RunStatus.QUEUED,
            preparation_state=RunPreparationState.PREPARING,
            now=now,
            commit=True,
        )

        # Prepare each child execution independently via Checkpoint B.
        children: list[AssessmentExecutionRecord] = []
        try:
            for slot in validated_slots:
                current_run = await self._run_repo.get_by_id(run.id)
                if current_run is None:
                    raise ConflictError("Multi-tool run disappeared during preparation.")
                if current_run.preparation_state is not RunPreparationState.PREPARING:
                    raise ConflictError(
                        "Multi-tool run preparation state changed concurrently to "
                        f"'{current_run.preparation_state.value}'."
                    )
                if (
                    current_run.cancellation_requested_at is not None
                    or current_run.status is RunStatus.CANCELLING
                ):
                    finalized_cancel = await self._finalize_aborted_preparation(
                        run_id=run.id,
                        aborted_prep_state=RunPreparationState.CANCELLED,
                        reason="Run cancellation requested during slot preparation.",
                        actor=actor,
                        source=source,
                    )
                    persisted_children = await self._execution_repo.list_by_run(run.id)
                    if finalized_cancel is None:
                        raise ConflictError("Multi-tool run disappeared during cancellation.")
                    return AssessmentRunDetail(
                        run=finalized_cancel,
                        children=tuple(persisted_children),
                    )
                prep = await self._execution_service.prepare_execution(
                    assessment_id=assessment.id,
                    tool_id=slot.tool_id,
                    tool_version=slot.tool_version,
                    tool_image_digest=None,
                    tool_config=slot.tool_config,
                    timeout_seconds=slot.timeout_seconds,
                    run_id=run.id,
                    tool_slot_index=slot.slot_index,
                    tool_profile_id=slot.tool_profile_id,
                    tool_environment_id=slot.tool_environment_id,
                    tool_commit_sha=slot.tool_commit_sha,
                    llm_provider_id=slot.llm_provider_id,
                    llm_model_id=slot.llm_model_id,
                    runtime_binding=binding,
                    actor=actor,
                    source=source,
                )
                if (
                    prep.execution is None
                    or prep.execution.run_id != run.id
                    or prep.execution.tool_slot_index != slot.slot_index
                ):
                    raise ConflictError(
                        f"Tool slot {slot.slot_index} failed preparation without creating "
                        "a valid execution record."
                    )
                children.append(prep.execution)

            # Finalize readiness atomically inside the same try block so any failure
            # or concurrent cancellation rolls back and triggers safe finalization.
            reconciled = await self._finalize_ready_run(
                run_id=run.id,
                expected_indices={slot.slot_index for slot in validated_slots},
                actor=actor,
                source=source,
            )
            if reconciled.preparation_state is RunPreparationState.CANCELLED:
                return AssessmentRunDetail(
                    run=reconciled,
                    children=tuple(await self._execution_repo.list_by_run(run.id)),
                )
            return AssessmentRunDetail(
                run=reconciled,
                children=tuple(await self._execution_repo.list_by_run(run.id)),
            )
        except asyncio.CancelledError:
            try:
                await _run_cancellation_safe(
                    self._finalize_aborted_preparation(
                        run_id=run.id,
                        aborted_prep_state=RunPreparationState.CANCELLED,
                        reason="Slot preparation task was cancelled.",
                        actor=actor,
                        source=source,
                    )
                )
            except Exception:
                logger.exception(
                    "Failed to finalize cancelled run preparation for run %s",
                    run.id,
                    extra={"run_id": run.id},
                )
            raise
        except Exception as exc:
            try:
                await _run_cancellation_safe(
                    self._finalize_aborted_preparation(
                        run_id=run.id,
                        aborted_prep_state=RunPreparationState.FAILED,
                        reason=f"Slot preparation failed: {type(exc).__name__}",
                        actor=actor,
                        source=source,
                    )
                )
            except Exception as finalize_exc:
                logger.exception(
                    "Failed to finalize failed run preparation for run %s",
                    run.id,
                    extra={"run_id": run.id},
                )
                raise exc from finalize_exc
            raise

    async def _begin_write_transaction(self) -> None:
        session = getattr(self._run_repo, "_session", None)
        if session is None:
            return
        if session.in_transaction():
            await session.rollback()
        if session.get_bind().dialect.name == "sqlite":
            await session.execute(text("BEGIN IMMEDIATE"))

    async def _cancel_children_in_tx(
        self,
        *,
        children: Sequence[AssessmentExecutionRecord],
        cancel_running: bool,
        reason: str,
        now: datetime,
        actor: str,
        source: str,
        run_id: str,
    ) -> None:
        """Transition eligible child executions inside the caller's write transaction."""
        for child in children:
            if cancel_running and self._broker is not None:
                self._broker.revoke_execution_tokens(child.id)
            if child.status is ExecutionStatus.QUEUED:
                updated_child = await self._execution_repo.transition_status(
                    child.id,
                    expected_status=ExecutionStatus.QUEUED,
                    target_status=ExecutionStatus.CANCELLED,
                    updated_at=now,
                    cancellation_requested_at=now,
                    cancellation_reason=reason,
                    finished_at=now,
                    cleanup_status=CleanupStatus.NOT_STARTED,
                    commit=False,
                )
                if updated_child is not None and self._audit is not None:
                    await self._audit.record_event(
                        event_type="execution.cancelled",
                        actor=actor,
                        source=source,
                        outcome=AuditOutcome.SUCCESS,
                        resource_type="assessment_execution",
                        resource_id=updated_child.id,
                        metadata={
                            "assessment_id": updated_child.assessment_id,
                            "engagement_id": updated_child.engagement_id,
                            "target_id": updated_child.target_id,
                            "run_id": run_id,
                            "previous_status": ExecutionStatus.QUEUED.value,
                            "new_status": ExecutionStatus.CANCELLED.value,
                            "cleanup_status": updated_child.cleanup_status.value,
                            "cancellation_reason": reason,
                            "allows_execution": False,
                        },
                        commit=False,
                    )
            elif cancel_running and child.status in (
                ExecutionStatus.PREPARING,
                ExecutionStatus.RUNNING,
            ):
                next_cleanup = (
                    CleanupStatus.PENDING
                    if child.cleanup_status is CleanupStatus.NOT_STARTED
                    else child.cleanup_status
                )
                updated_child = await self._execution_repo.transition_status(
                    child.id,
                    expected_status=child.status,
                    target_status=ExecutionStatus.CANCELLING,
                    updated_at=now,
                    cancellation_requested_at=now,
                    cancellation_reason=reason,
                    cleanup_status=next_cleanup,
                    commit=False,
                )
                if updated_child is not None and self._audit is not None:
                    await self._audit.record_event(
                        event_type="execution.cancel_requested",
                        actor=actor,
                        source=source,
                        outcome=AuditOutcome.SUCCESS,
                        resource_type="assessment_execution",
                        resource_id=updated_child.id,
                        metadata={
                            "assessment_id": updated_child.assessment_id,
                            "engagement_id": updated_child.engagement_id,
                            "target_id": updated_child.target_id,
                            "run_id": run_id,
                            "previous_status": child.status.value,
                            "new_status": updated_child.status.value,
                            "cleanup_status": updated_child.cleanup_status.value,
                            "cancellation_reason": reason,
                            "allows_execution": False,
                        },
                        commit=False,
                    )

    async def _finalize_ready_run(
        self,
        *,
        run_id: str,
        expected_indices: set[int],
        actor: str,
        source: str,
    ) -> AssessmentRunRecord:
        """Verify slot completeness and atomically transition `PREPARING -> READY`."""
        session = getattr(self._run_repo, "_session", None)
        try:
            await self._begin_write_transaction()
            current = await self._run_repo.get_by_id(run_id)
            if current is None:
                if session is not None:
                    await session.rollback()
                raise ConflictError("Multi-tool run disappeared before readiness transition.")
            if (
                current.cancellation_requested_at is not None
                or current.status is RunStatus.CANCELLING
            ):
                if session is not None:
                    await session.rollback()
                finalized_cancel = await self._finalize_aborted_preparation(
                    run_id=run_id,
                    aborted_prep_state=RunPreparationState.CANCELLED,
                    reason="Run cancellation requested before readiness transition.",
                    actor=actor,
                    source=source,
                )
                if finalized_cancel is None:
                    raise ConflictError("Multi-tool run disappeared during cancellation.")
                return finalized_cancel
            if current.preparation_state is not RunPreparationState.PREPARING:
                if session is not None:
                    await session.rollback()
                raise ConflictError(
                    "Multi-tool run preparation state changed concurrently to "
                    f"'{current.preparation_state.value}'."
                )

            persisted_children = await self._execution_repo.list_by_run(run_id)
            actual_indices = [
                c.tool_slot_index for c in persisted_children if c.tool_slot_index is not None
            ]
            if (
                len(persisted_children) != current.total_children
                or len(actual_indices) != len(expected_indices)
                or set(actual_indices) != expected_indices
            ):
                if session is not None:
                    await session.rollback()
                raise ConflictError(
                    "Multi-tool run cannot transition to ready with incomplete or "
                    "mismatched tool slots."
                )

            new_status, completed, failed, cancelled, blocked = derive_run_aggregate(
                [c.status for c in persisted_children],
                cancel_requested=False,
            )
            now = self._now_fn().astimezone(UTC)
            started_at = current.started_at
            if started_at is None and new_status is not RunStatus.QUEUED:
                child_starts = [
                    c.started_at for c in persisted_children if c.started_at is not None
                ]
                started_at = min(child_starts) if child_starts else now
            finished_at = now if new_status in TERMINAL_RUN_STATUSES else None

            updated = await self._run_repo.update_aggregate(
                run_id=run_id,
                status=new_status,
                completed_children=completed,
                failed_children=failed,
                cancelled_children=cancelled,
                blocked_children=blocked,
                preparation_state=RunPreparationState.READY,
                started_at=started_at,
                finished_at=finished_at,
                now=now,
                expected_preparation_state=RunPreparationState.PREPARING,
                expected_statuses=(RunStatus.QUEUED, RunStatus.RUNNING),
                require_not_cancelled=True,
                commit=(session is None),
            )
            if updated is None:
                if session is not None:
                    await session.rollback()
                finalized_cancel = await self._finalize_aborted_preparation(
                    run_id=run_id,
                    aborted_prep_state=RunPreparationState.CANCELLED,
                    reason="Run state changed concurrently before readiness commit.",
                    actor=actor,
                    source=source,
                )
                if finalized_cancel is not None:
                    return finalized_cancel
                raise ConflictError("Multi-tool run could not transition to ready.")

            if self._audit is not None:
                await self._audit.record_event(
                    event_type="assessment_run.created",
                    actor=actor,
                    outcome=AuditOutcome.SUCCESS,
                    source=source,
                    resource_type="assessment_run",
                    resource_id=updated.id,
                    metadata={
                        "run_id": updated.id,
                        "assessment_id": updated.assessment_id,
                        "execution_mode": updated.execution_mode.value,
                        "max_concurrency": updated.max_concurrency,
                        "total_children": updated.total_children,
                        "status": updated.status.value,
                        "preparation_state": updated.preparation_state.value,
                    },
                    commit=(session is None),
                )
            if session is not None:
                await session.commit()
            return updated
        except Exception:
            if session is not None:
                await session.rollback()
            raise

    async def _finalize_aborted_preparation(
        self,
        *,
        run_id: str,
        aborted_prep_state: RunPreparationState,
        reason: str,
        actor: str,
        source: str,
    ) -> AssessmentRunRecord | None:
        """Atomically finalize an aborted preparation and cancel any queued children.

        Preserves every already-created child execution, evidence record, and cleanup
        obligation. Active/running children keep the parent non-terminal until confirmed
        terminated.
        """
        session = getattr(self._run_repo, "_session", None)
        effective_prep = aborted_prep_state
        try:
            await self._begin_write_transaction()
            run = await self._run_repo.get_by_id(run_id)
            if run is None:
                if session is not None:
                    await session.rollback()
                return None
            if run.preparation_state is not RunPreparationState.PREPARING:
                if session is not None:
                    await session.rollback()
                return run

            cancel_mode = (
                aborted_prep_state is RunPreparationState.CANCELLED
                or run.cancellation_requested_at is not None
                or run.status is RunStatus.CANCELLING
            )
            if cancel_mode:
                effective_prep = RunPreparationState.CANCELLED
                event_type = "assessment_run.preparation_cancelled"
                audit_outcome = AuditOutcome.INFO
            else:
                effective_prep = RunPreparationState.FAILED
                event_type = "assessment_run.preparation_failed"
                audit_outcome = AuditOutcome.FAILURE

            now = self._now_fn().astimezone(UTC)
            children = await self._execution_repo.list_by_run(run_id)
            await self._cancel_children_in_tx(
                children=children,
                cancel_running=cancel_mode,
                reason=reason,
                now=now,
                actor=actor,
                source=source,
                run_id=run.id,
            )

            refreshed = await self._execution_repo.list_by_run(run_id)
            completed, failed, cancelled, blocked = _count_children(refreshed)
            outstanding_active = [c for c in refreshed if c.status in ACTIVE_EXECUTION_STATUSES]

            if outstanding_active:
                next_status = RunStatus.CANCELLING if cancel_mode else RunStatus.RUNNING
                finished_at = None
            else:
                next_status = RunStatus.CANCELLED if cancel_mode else RunStatus.FAILED
                finished_at = run.finished_at or now

            updated = await self._run_repo.update_aggregate(
                run_id=run.id,
                status=next_status,
                completed_children=completed,
                failed_children=failed,
                cancelled_children=cancelled,
                blocked_children=blocked,
                preparation_state=effective_prep,
                finished_at=finished_at,
                cancellation_requested_at=(
                    run.cancellation_requested_at or now if cancel_mode else None
                ),
                cancellation_reason=(run.cancellation_reason or reason if cancel_mode else None),
                now=now,
                expected_preparation_state=RunPreparationState.PREPARING,
                commit=(session is None),
            )
            if updated is None:
                if session is not None:
                    await session.rollback()
                return await self._run_repo.get_by_id(run_id)

            if self._audit is not None:
                await self._audit.record_event(
                    event_type=event_type,
                    actor=actor,
                    outcome=audit_outcome,
                    source=source,
                    resource_type="assessment_run",
                    resource_id=updated.id,
                    metadata={
                        "run_id": updated.id,
                        "assessment_id": updated.assessment_id,
                        "preparation_state": effective_prep.value,
                        "status": updated.status.value,
                        "prepared_children": len(refreshed),
                        "active_children": len(outstanding_active),
                        "total_children": updated.total_children,
                        "reason": reason,
                    },
                    commit=(session is None),
                )
            if session is not None:
                await session.commit()
            return updated
        except Exception:
            logger.exception(
                "Failed to finalize aborted preparation for run %s",
                run_id,
                extra={"run_id": run_id, "preparation_state": effective_prep.value},
            )
            if session is not None:
                await session.rollback()
            raise

    async def get_run_detail(self, run_id: str) -> AssessmentRunDetail:
        run = await self._run_repo.get_visible_by_id(run_id)
        if run is None:
            raise NotFoundError("Assessment run not found.")
        children = await self._execution_repo.list_by_run(run_id)
        return AssessmentRunDetail(run=run, children=tuple(children))

    async def list_runs_for_assessment(
        self,
        assessment_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AssessmentRunRecord], int]:
        if await self._assessment_repo.get_by_id(assessment_id) is None:
            raise NotFoundError("Assessment not found.")
        return await self._run_repo.list_by_assessment(assessment_id, limit=limit, offset=offset)

    async def reconcile_run(self, run_id: str) -> AssessmentRunRecord:
        """Recompute authoritative parent run status and counts from child executions."""
        session = getattr(self._run_repo, "_session", None)
        try:
            await self._begin_write_transaction()
            run = await self._run_repo.get_by_id(run_id)
            if run is None:
                if session is not None:
                    await session.rollback()
                raise NotFoundError("Assessment run not found.")
            children = await self._execution_repo.list_by_run(run_id)
            now = self._now_fn().astimezone(UTC)

            # Terminal runs never regress back to active states (e.g. FAILED -> RUNNING).
            if run.status in TERMINAL_RUN_STATUSES:
                completed, failed, cancelled, blocked = (
                    _count_children(children)
                    if children
                    else (
                        run.completed_children,
                        run.failed_children,
                        run.cancelled_children,
                        run.blocked_children,
                    )
                )
                if (
                    completed == run.completed_children
                    and failed == run.failed_children
                    and cancelled == run.cancelled_children
                    and blocked == run.blocked_children
                    and run.finished_at is not None
                ):
                    if session is not None:
                        await session.rollback()
                    return run
                updated = await self._run_repo.update_aggregate(
                    run_id=run.id,
                    status=run.status,
                    completed_children=completed,
                    failed_children=failed,
                    cancelled_children=cancelled,
                    blocked_children=blocked,
                    started_at=run.started_at,
                    finished_at=run.finished_at or now,
                    now=now,
                    expected_statuses=(run.status,),
                    commit=(session is None),
                )
                if updated is None:
                    if session is not None:
                        await session.rollback()
                    refreshed = await self._run_repo.get_by_id(run_id)
                    if refreshed is None:
                        raise NotFoundError("Assessment run disappeared during reconciliation.")
                    return refreshed
                if session is not None:
                    await session.commit()
                return updated

            if not children:
                if run.preparation_state is RunPreparationState.PREPARING:
                    if session is not None:
                        await session.rollback()
                    return run
                empty_terminal = (
                    RunStatus.CANCELLED
                    if (
                        run.cancellation_requested_at is not None
                        or run.preparation_state is RunPreparationState.CANCELLED
                    )
                    else RunStatus.FAILED
                )
                updated = await self._run_repo.update_aggregate(
                    run_id=run.id,
                    status=empty_terminal,
                    completed_children=0,
                    failed_children=0,
                    cancelled_children=0,
                    blocked_children=0,
                    started_at=run.started_at,
                    finished_at=run.finished_at or now,
                    now=now,
                    expected_statuses=(run.status,),
                    commit=(session is None),
                )
                if updated is None:
                    if session is not None:
                        await session.rollback()
                    refreshed = await self._run_repo.get_by_id(run_id)
                    if refreshed is None:
                        raise NotFoundError("Assessment run disappeared during reconciliation.")
                    return refreshed
                if session is not None:
                    await session.commit()
                return updated

            completed, failed, cancelled, blocked = _count_children(children)
            outstanding_active = [c for c in children if c.status in ACTIVE_EXECUTION_STATUSES]

            if run.preparation_state is RunPreparationState.PREPARING:
                new_status, _, _, _, _ = derive_run_aggregate(
                    [c.status for c in children],
                    cancel_requested=run.cancellation_requested_at is not None,
                )
                if new_status in TERMINAL_RUN_STATUSES:
                    new_status = (
                        RunStatus.CANCELLING
                        if run.cancellation_requested_at is not None
                        else RunStatus.RUNNING
                    )
            elif run.preparation_state in (
                RunPreparationState.FAILED,
                RunPreparationState.CANCELLED,
            ):
                if outstanding_active:
                    new_status = (
                        RunStatus.CANCELLING
                        if (
                            run.preparation_state is RunPreparationState.CANCELLED
                            or run.cancellation_requested_at is not None
                        )
                        else RunStatus.RUNNING
                    )
                else:
                    new_status = (
                        RunStatus.CANCELLED
                        if run.preparation_state is RunPreparationState.CANCELLED
                        else RunStatus.FAILED
                    )
            else:
                new_status, completed, failed, cancelled, blocked = derive_run_aggregate(
                    [c.status for c in children],
                    cancel_requested=run.cancellation_requested_at is not None,
                )
                if new_status is RunStatus.COMPLETED and completed < run.total_children:
                    new_status = RunStatus.PARTIAL_SUCCESS

            started_at = run.started_at
            if started_at is None and new_status is not RunStatus.QUEUED:
                child_starts = [c.started_at for c in children if c.started_at is not None]
                started_at = min(child_starts) if child_starts else now
            finished_at = run.finished_at
            if finished_at is None and new_status in TERMINAL_RUN_STATUSES:
                finished_at = now

            updated = await self._run_repo.update_aggregate(
                run_id=run.id,
                status=new_status,
                completed_children=completed,
                failed_children=failed,
                cancelled_children=cancelled,
                blocked_children=blocked,
                started_at=started_at,
                finished_at=finished_at,
                now=now,
                expected_statuses=(run.status,),
                expected_preparation_state=run.preparation_state,
                commit=(session is None),
            )
            if updated is None:
                if session is not None:
                    await session.rollback()
                refreshed = await self._run_repo.get_by_id(run_id)
                if refreshed is None:
                    raise NotFoundError("Assessment run disappeared during reconciliation.")
                return refreshed
            if session is not None:
                await session.commit()
            return updated
        except Exception:
            if session is not None:
                await session.rollback()
            raise

    async def cancel_run(
        self,
        *,
        run_id: str,
        reason: str,
        actor: str = "local_user",
        source: str = "desktop_api",
        require_visible_assessment: bool = False,
    ) -> AssessmentRunDetail:
        """Atomically request cancellation for a run and all its eligible child executions."""
        clean_reason = reason.strip()
        if not clean_reason:
            raise ValidationAppError("Cancellation reason must be non-empty.")

        session = getattr(self._run_repo, "_session", None)
        try:
            await self._begin_write_transaction()
            run = (
                await self._run_repo.get_visible_by_id(run_id)
                if require_visible_assessment
                else await self._run_repo.get_by_id(run_id)
            )
            if run is None:
                if session is not None:
                    await session.rollback()
                raise NotFoundError("Assessment run not found.")
            if run.status in TERMINAL_RUN_STATUSES:
                if session is not None:
                    await session.rollback()
                raise ConflictError(
                    f"Assessment run in terminal status '{run.status.value}' cannot be cancelled."
                )

            now = self._now_fn().astimezone(UTC)
            marked = await self._run_repo.update_aggregate(
                run_id=run.id,
                status=RunStatus.CANCELLING,
                completed_children=run.completed_children,
                failed_children=run.failed_children,
                cancelled_children=run.cancelled_children,
                blocked_children=run.blocked_children,
                cancellation_requested_at=run.cancellation_requested_at or now,
                cancellation_reason=clean_reason,
                now=now,
                expected_statuses=tuple(ACTIVE_RUN_STATUSES),
                commit=False,
            )
            if marked is None:
                if session is not None:
                    await session.rollback()
                raise ConflictError("Assessment run status changed concurrently during cancel.")

            children = await self._execution_repo.list_by_run(run_id)
            await self._cancel_children_in_tx(
                children=children,
                cancel_running=True,
                reason=f"Parent run cancelled: {clean_reason}",
                now=now,
                actor=actor,
                source=source,
                run_id=run.id,
            )

            refreshed_children = await self._execution_repo.list_by_run(run_id)
            completed, failed, cancelled, blocked = _count_children(refreshed_children)
            outstanding_active = [
                c for c in refreshed_children if c.status in ACTIVE_EXECUTION_STATUSES
            ]

            if marked.preparation_state is RunPreparationState.PREPARING or outstanding_active:
                final_status = RunStatus.CANCELLING
                finished_at = None
            elif not refreshed_children:
                final_status = RunStatus.CANCELLED
                finished_at = marked.finished_at or now
            else:
                final_status, completed, failed, cancelled, blocked = derive_run_aggregate(
                    [c.status for c in refreshed_children],
                    cancel_requested=True,
                )
                finished_at = now if final_status in TERMINAL_RUN_STATUSES else None

            reconciled = await self._run_repo.update_aggregate(
                run_id=run.id,
                status=final_status,
                completed_children=completed,
                failed_children=failed,
                cancelled_children=cancelled,
                blocked_children=blocked,
                started_at=marked.started_at,
                finished_at=finished_at,
                now=now,
                expected_statuses=(RunStatus.CANCELLING,),
                commit=False,
            )
            if reconciled is None:
                if session is not None:
                    await session.rollback()
                raise ConflictError("Assessment run could not be updated during cancellation.")

            if self._audit is not None:
                await self._audit.record_event(
                    event_type="assessment_run.cancellation_requested",
                    actor=actor,
                    outcome=AuditOutcome.SUCCESS,
                    source=source,
                    resource_type="assessment_run",
                    resource_id=reconciled.id,
                    metadata={
                        "run_id": reconciled.id,
                        "reason": clean_reason,
                        "status": reconciled.status.value,
                    },
                    commit=False,
                )
            if session is not None:
                await session.commit()
            return AssessmentRunDetail(run=reconciled, children=tuple(refreshed_children))
        except Exception:
            if session is not None:
                await session.rollback()
            raise

    async def cancel_child_execution(
        self,
        *,
        run_id: str,
        execution_id: str,
        reason: str,
        actor: str = "local_user",
        source: str = "desktop_api",
        require_visible_assessment: bool = False,
    ) -> AssessmentRunDetail:
        """Independently cancel one child execution without cancelling its siblings."""
        run = (
            await self._run_repo.get_visible_by_id(run_id)
            if require_visible_assessment
            else await self._run_repo.get_by_id(run_id)
        )
        if run is None:
            raise NotFoundError("Assessment run not found.")
        child = (
            await self._execution_repo.get_visible_by_id(execution_id)
            if require_visible_assessment
            else await self._execution_repo.get_by_id(execution_id)
        )
        if child is None or child.run_id != run_id:
            raise NotFoundError("Child execution not found in this assessment run.")

        if self._broker is not None:
            self._broker.revoke_execution_tokens(child.id)

        await self._execution_service.request_cancellation(
            execution_id=child.id,
            reason=reason,
            actor=actor,
            source=source,
            require_visible_assessment=require_visible_assessment,
        )
        reconciled = await self.reconcile_run(run_id)
        refreshed_children = await self._execution_repo.list_by_run(run_id)
        return AssessmentRunDetail(run=reconciled, children=tuple(refreshed_children))
