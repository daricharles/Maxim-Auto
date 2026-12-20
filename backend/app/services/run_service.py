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

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.domain.assessments import AssessmentStatus
from app.domain.audit import AuditOutcome
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.domain.executions import ACTIVE_EXECUTION_STATUSES, AssessmentExecutionRecord
from app.domain.runs import (
    MAX_RUN_TOOL_SLOTS,
    TERMINAL_RUN_STATUSES,
    AssessmentRunRecord,
    RunExecutionMode,
    RunStatus,
    ToolSlotPlan,
    derive_run_aggregate,
)
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.run_repository import SQLAlchemyAssessmentRunRepository
from app.services.audit_service import AuditService
from app.services.execution_service import ExecutionService
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.work_guard import assert_work_allowed


@dataclass(frozen=True, slots=True)
class AssessmentRunDetail:
    """Combined parent run and its ordered child executions."""

    run: AssessmentRunRecord
    children: tuple[AssessmentExecutionRecord, ...]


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
        self._adapter_registry = adapter_registry or ExecutionAdapterRegistry()
        self._audit = audit_service
        self._broker = broker
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._rootless_available = rootless_available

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
            now=now,
            commit=True,
        )

        # Prepare each child execution independently via Checkpoint B.
        children: list[AssessmentExecutionRecord] = []
        for slot in validated_slots:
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
            if prep.execution is not None:
                children.append(prep.execution)

        reconciled = await self.reconcile_run(run.id)
        if self._audit is not None:
            await self._audit.record_event(
                event_type="assessment_run.created",
                actor=actor,
                outcome=AuditOutcome.SUCCESS,
                source=source,
                resource_type="assessment_run",
                resource_id=reconciled.id,
                metadata={
                    "run_id": reconciled.id,
                    "assessment_id": reconciled.assessment_id,
                    "execution_mode": reconciled.execution_mode.value,
                    "max_concurrency": reconciled.max_concurrency,
                    "total_children": reconciled.total_children,
                    "status": reconciled.status.value,
                },
            )
        return AssessmentRunDetail(run=reconciled, children=tuple(children))

    async def get_run_detail(self, run_id: str) -> AssessmentRunDetail:
        run = await self._run_repo.get_by_id(run_id)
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
        run = await self._run_repo.get_by_id(run_id)
        if run is None:
            raise NotFoundError("Assessment run not found.")
        children = await self._execution_repo.list_by_run(run_id)
        if not children:
            return run

        new_status, completed, failed, cancelled, blocked = derive_run_aggregate(
            [c.status for c in children],
            cancel_requested=run.cancellation_requested_at is not None,
        )
        now = self._now_fn().astimezone(UTC)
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
            commit=True,
        )
        if updated is None:
            raise NotFoundError("Assessment run disappeared during reconciliation.")
        return updated

    async def cancel_run(
        self,
        *,
        run_id: str,
        reason: str,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> AssessmentRunDetail:
        """Emergency Stop: cancel all active/queued child executions and revoke broker tokens."""
        clean_reason = reason.strip()
        if not clean_reason:
            raise ValidationAppError("Cancellation reason must be non-empty.")

        run = await self._run_repo.get_by_id(run_id)
        if run is None:
            raise NotFoundError("Assessment run not found.")
        if run.status in TERMINAL_RUN_STATUSES:
            raise ConflictError(
                f"Assessment run in terminal status '{run.status.value}' cannot be cancelled."
            )

        now = self._now_fn().astimezone(UTC)
        await self._run_repo.update_aggregate(
            run_id=run.id,
            status=RunStatus.CANCELLING,
            completed_children=run.completed_children,
            failed_children=run.failed_children,
            cancelled_children=run.cancelled_children,
            blocked_children=run.blocked_children,
            cancellation_requested_at=run.cancellation_requested_at or now,
            cancellation_reason=clean_reason,
            now=now,
            commit=True,
        )

        children = await self._execution_repo.list_by_run(run_id)
        for child in children:
            if self._broker is not None:
                self._broker.revoke_execution_tokens(child.id)
            if child.status in ACTIVE_EXECUTION_STATUSES:
                await self._execution_service.request_cancellation(
                    execution_id=child.id,
                    reason=f"Parent run cancelled: {clean_reason}",
                    actor=actor,
                    source=source,
                )

        reconciled = await self.reconcile_run(run_id)
        refreshed_children = await self._execution_repo.list_by_run(run_id)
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
            )
        return AssessmentRunDetail(run=reconciled, children=tuple(refreshed_children))

    async def cancel_child_execution(
        self,
        *,
        run_id: str,
        execution_id: str,
        reason: str,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> AssessmentRunDetail:
        """Independently cancel one child execution without cancelling its siblings."""
        run = await self._run_repo.get_by_id(run_id)
        if run is None:
            raise NotFoundError("Assessment run not found.")
        child = await self._execution_repo.get_by_id(execution_id)
        if child is None or child.run_id != run_id:
            raise NotFoundError("Child execution not found in this assessment run.")

        if self._broker is not None:
            self._broker.revoke_execution_tokens(child.id)

        await self._execution_service.request_cancellation(
            execution_id=child.id,
            reason=reason,
            actor=actor,
            source=source,
        )
        reconciled = await self.reconcile_run(run_id)
        refreshed_children = await self._execution_repo.list_by_run(run_id)
        return AssessmentRunDetail(run=reconciled, children=tuple(refreshed_children))
