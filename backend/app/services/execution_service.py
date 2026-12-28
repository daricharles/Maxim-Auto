"""Trusted application service for Checkpoint B execution preparation (Phase 3D.2.1).

Responsibilities:
- Derive all authoritative engagement, target, and Checkpoint A snapshot context
  exclusively from persisted `AssessmentRecord` database state (never trusting
  caller-supplied scope, policy, DNS, or authorization claims).
- Request fresh authoritative Checkpoint B evaluation (`PolicyCheckpointService`)
  outside any DB write lock for DNS I/O.
- Atomically persist Checkpoint B snapshot, checkpoint audit, `AssessmentExecutionRecord`
  (`QUEUED` for ALLOW; `POLICY_BLOCKED` for DENY/INDETERMINATE), and execution audit
  inside Checkpoint B's single SQLite `BEGIN IMMEDIATE` transaction via `on_before_commit`.
- Handle post-commit DNS pin expiry and post-commit exceptions fail-closed by
  reconciling any committed `QUEUED` execution to `FAILED` with a dedicated
  `execution.reconciled_expired` audit event.
- Enforce `allows_execution=False` and `allows_runtime_launch=False` unconditionally.

Explicitly out of scope for Phase 3D.2.1:
- Docker/container runtime, scanner invocation, worker loops, final prelaunch
  authorization, automatic retries, REST API, Rust IPC, and PostgreSQL concurrency.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import (
    ConflictError,
    NotFoundError,
    ServiceUnavailableError,
    ValidationAppError,
)
from app.db.models.run import AssessmentRunModel
from app.db.session import _extract_sqlalchemy_session, assert_shared_sqlalchemy_session
from app.domain.assessments import AssessmentStatus
from app.domain.audit import AuditOutcome
from app.domain.dns_policy import DNSValidationStatus
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.domain.execution_classification import (
    REASON_ADAPTER_NOT_REGISTERED,
    ExecutionCreationDeniedError,
    creation_denial_reasons,
)
from app.domain.execution_preparation import ExecutionPreparationResult
from app.domain.executions import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_CANCELLATION_REASON_LEN,
    AssessmentExecutionRecord,
    CleanupStatus,
    CleanupVerificationReceipt,
    CleanupVerifier,
    ExecutionStatus,
)
from app.domain.policy import PolicyCheckpoint, PolicyOutcome, PolicyReasonCode
from app.domain.policy_checkpoint import PolicyCheckpointResult
from app.domain.runs import RunPreparationState, RunStatus
from app.domain.runtime import RuntimeBinding
from app.repositories.assessment_repository import AssessmentRepository
from app.repositories.execution_repository import ExecutionRepository
from app.services.audit_service import AuditService
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService
from app.services.execution_eligibility import load_engagement_permitted_classes
from app.services.launch_permit import process_permit_authority
from app.services.work_guard import assert_work_allowed

logger = logging.getLogger(__name__)


async def _assert_parent_run_accepts_child(
    session: AsyncSession,
    *,
    run_id: str,
    assessment_id: str,
) -> None:
    """Fail closed unless the parent run is actively preparing and not cancelled."""
    parent_run = await session.get(AssessmentRunModel, run_id)
    if (
        parent_run is None
        or parent_run.assessment_id != assessment_id
        or parent_run.preparation_state != RunPreparationState.PREPARING.value
        or parent_run.status not in (RunStatus.QUEUED.value, RunStatus.RUNNING.value)
        or parent_run.cancellation_requested_at is not None
    ):
        raise ConflictError(
            "Parent multi-tool run is cancelling, cancelled, or no longer preparing."
        )


def _validate_tool_inputs(
    *,
    assessment_id: str,
    tool_id: str,
    tool_version: str,
    tool_image_digest: str | None,
    tool_config: Mapping[str, Any],
    timeout_seconds: int,
    now: datetime,
) -> None:
    """Validate caller-supplied tool/timeout inputs via pure domain invariants before I/O."""
    placeholder_uuid = "00000000-0000-4000-8000-000000000000"
    AssessmentExecutionRecord(
        id=placeholder_uuid,
        assessment_id=assessment_id,
        engagement_id=placeholder_uuid,
        target_id=placeholder_uuid,
        attempt_number=1,
        checkpoint_a_snapshot_id=placeholder_uuid,
        checkpoint_b_snapshot_id=placeholder_uuid,
        checkpoint_b_outcome=PolicyOutcome.ALLOW,
        checkpoint_b_reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
        allows_execution=False,
        tool_id=tool_id,
        tool_version=tool_version,
        tool_image_digest=tool_image_digest,
        tool_config=MappingProxyType(dict(tool_config)),
        status=ExecutionStatus.QUEUED,
        cleanup_status=CleanupStatus.NOT_STARTED,
        timeout_seconds=timeout_seconds,
        created_at=now,
        updated_at=now,
    )


class ExecutionService:
    """Coordinates Checkpoint B evaluation and atomic execution-attempt preparation."""

    def __init__(
        self,
        assessment_repository: AssessmentRepository,
        execution_repository: ExecutionRepository,
        checkpoint_service: PolicyCheckpointService,
        audit_service: AuditService | None = None,
        *,
        cleanup_verifier: CleanupVerifier | None = None,
        now_fn: Callable[[], datetime] | None = None,
        runtime_binding: Callable[[], Awaitable[RuntimeBinding]] | None = None,
        adapter_registry: ExecutionAdapterRegistry | None = None,
    ) -> None:
        assert_shared_sqlalchemy_session(
            assessment_repository,
            execution_repository,
            getattr(checkpoint_service, "_snapshot_repository", None),
            getattr(checkpoint_service, "_engagement_repository", None),
            getattr(checkpoint_service, "_target_repository", None),
            getattr(checkpoint_service, "_authorization_repository", None),
            getattr(checkpoint_service, "_exclusion_repository", None),
            audit_service,
            owner="ExecutionService",
        )
        self._assessment_repository = assessment_repository
        self._execution_repository = execution_repository
        self._checkpoint_service = checkpoint_service
        self._audit_service = audit_service
        self._cleanup_verifier = cleanup_verifier
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._runtime_binding = runtime_binding
        # Closed registry used to derive the class; callers can never supply one.
        self._adapter_registry = adapter_registry or ExecutionAdapterRegistry.default()

    async def resolve_runtime_binding(self) -> RuntimeBinding | None:
        """The binding for new executions; None where no runtime is configured."""
        return None if self._runtime_binding is None else await self._runtime_binding()

    @staticmethod
    def require_daemon_identity(binding: RuntimeBinding | None) -> None:
        """Refuse to queue work that could not be tied to a specific daemon."""
        if binding is not None and binding.daemon_id is None:
            raise ServiceUnavailableError(
                f"The {binding.kind.value} Docker daemon is unavailable, so this execution "
                "cannot be assigned to it. Start the daemon and try again."
            )

    async def _end_read_transaction(self) -> None:
        """Release any open SQLAlchemy read transaction before awaiting DNS network I/O."""
        session = _extract_sqlalchemy_session(self._execution_repository)
        if session is not None and session.in_transaction():
            await session.rollback()

    async def _begin_write_transaction(self) -> None:
        """Acquire SQLite `BEGIN IMMEDIATE` write lock on the shared session."""
        session = _extract_sqlalchemy_session(self._execution_repository)
        if session is None:
            return
        if session.in_transaction():
            await session.rollback()
        if session.get_bind().dialect.name == "sqlite":
            await session.execute(text("BEGIN IMMEDIATE"))

    async def _require_creation_eligibility(
        self,
        *,
        assessment_id: str,
        engagement_id: str,
        tool_id: str,
        tool_version: str,
        actor: str,
        source: str,
    ) -> None:
        """ADR-020 D10 creation denial: runs before Checkpoint B and before any row exists.

        The class comes from the closed registry (exact id and version), never from the
        caller. Denies unless the class is eligible (M1: simulation only) and permitted by
        the engagement. Writes an `execution.creation_denied` audit event and no execution.
        """
        reasons: tuple[str, ...]
        classes: list[str] = []
        try:
            classification = self._adapter_registry.classify(
                tool_id=tool_id, tool_version=tool_version
            )
        except NotFoundError:
            reasons = (REASON_ADAPTER_NOT_REGISTERED,)
        else:
            classes = [classification.execution_class.value]
            permitted = await load_engagement_permitted_classes(
                _extract_sqlalchemy_session(self._execution_repository), engagement_id
            )
            reasons = creation_denial_reasons(
                classification.execution_class, permitted, adapter=(tool_id, tool_version)
            )
        if not reasons:
            return
        await self._end_read_transaction()
        if self._audit_service is not None:
            await self._audit_service.record_event(
                event_type="execution.creation_denied",
                actor=actor,
                source=source,
                outcome=AuditOutcome.DENIED,
                resource_type="assessment",
                resource_id=assessment_id,
                metadata={
                    "assessment_id": assessment_id,
                    "engagement_id": engagement_id,
                    "scope": "execution",
                    "tool_id": tool_id,
                    "tool_version": tool_version,
                    "execution_classes": classes,
                    "reason_codes": list(reasons),
                },
            )
        raise ExecutionCreationDeniedError(
            reasons, status_code=422 if reasons == (REASON_ADAPTER_NOT_REGISTERED,) else None
        )

    async def prepare_execution(
        self,
        *,
        assessment_id: str,
        tool_id: str,
        tool_version: str,
        tool_image_digest: str | None = None,
        tool_config: Mapping[str, Any] | None = None,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
        run_id: str | None = None,
        tool_slot_index: int | None = None,
        tool_profile_id: str | None = None,
        tool_environment_id: str | None = None,
        tool_commit_sha: str | None = None,
        llm_provider_id: str | None = None,
        llm_model_id: str | None = None,
        runtime_binding: RuntimeBinding | None = None,
        actor: str = "local_user",
        source: str = "execution_service",
    ) -> ExecutionPreparationResult:
        """Evaluate Checkpoint B and atomically prepare a durable execution attempt.

        Never enables runtime execution (`allows_execution=False`,
        `allows_runtime_launch=False`).
        """
        config_mapping: Mapping[str, Any] = dict(tool_config) if tool_config is not None else {}
        precheck_now = self._now_fn().astimezone(UTC)

        # 1. Pure domain validation of caller-supplied tool & timeout metadata
        _validate_tool_inputs(
            assessment_id=assessment_id,
            tool_id=tool_id,
            tool_version=tool_version,
            tool_image_digest=tool_image_digest,
            tool_config=config_mapping,
            timeout_seconds=timeout_seconds,
            now=precheck_now,
        )

        # 2. Preliminary read check (optimization only; all checks repeated inside BEGIN IMMEDIATE)
        assessment = await self._assessment_repository.get_by_id(assessment_id)
        if assessment is None:
            await self._end_read_transaction()
            raise NotFoundError("Assessment not found.")
        if assessment.status is not AssessmentStatus.POLICY_VERIFIED:
            await self._end_read_transaction()
            raise ConflictError(
                f"Assessment in status '{assessment.status.value}' is not eligible "
                "for execution preparation."
            )
        if assessment.checkpoint_a_snapshot_id is None:
            await self._end_read_transaction()
            raise ConflictError(
                "Assessment is missing its required Checkpoint A snapshot provenance."
            )

        if run_id is not None:
            if (
                isinstance(tool_slot_index, bool)
                or not isinstance(tool_slot_index, int)
                or tool_slot_index < 0
            ):
                await self._end_read_transaction()
                raise ValidationAppError(
                    "tool_slot_index must be a non-negative integer when run_id is provided."
                )
            if active_in_tx := await self._execution_repository.get_active_for_run_slot(
                run_id, tool_slot_index
            ):
                await self._end_read_transaction()
                raise ConflictError(
                    f"Run slot {tool_slot_index} already has an active execution in status "
                    f"'{active_in_tx.status.value}'."
                )
            prelim_session = _extract_sqlalchemy_session(self._execution_repository)
            if prelim_session is not None:
                try:
                    await _assert_parent_run_accepts_child(
                        prelim_session,
                        run_id=run_id,
                        assessment_id=assessment.id,
                    )
                except ConflictError:
                    await self._end_read_transaction()
                    raise
        else:
            existing_active = await self._execution_repository.get_active_for_assessment(
                assessment.id
            )
            if existing_active is not None:
                await self._end_read_transaction()
                raise ConflictError(
                    f"Assessment already has an active execution in status "
                    f"'{existing_active.status.value}'."
                )

        await self._require_creation_eligibility(
            assessment_id=assessment.id,
            engagement_id=assessment.engagement_id,
            tool_id=tool_id,
            tool_version=tool_version,
            actor=actor,
            source=source,
        )

        origin_engagement_id = assessment.engagement_id
        origin_target_id = assessment.target_id
        origin_snap_a_id = assessment.checkpoint_a_snapshot_id

        # Release read transaction before Checkpoint B performs async DNS resolution
        await self._end_read_transaction()

        # Read before Checkpoint B takes the write lock. A run passes one binding to
        # every child, so siblings cannot end up on different daemons.
        binding = runtime_binding or await self.resolve_runtime_binding()

        execution_id = str(uuid4())
        persisted_in_tx: AssessmentExecutionRecord | None = None

        async def _persist_execution_in_checkpoint_tx(
            cp_result: PolicyCheckpointResult,
        ) -> None:
            nonlocal persisted_in_tx
            if cp_result.snapshot_id is None:
                raise ValidationAppError(
                    "Checkpoint B callback invoked without a persisted Checkpoint B snapshot."
                )

            # Authoritatively re-read parent Assessment inside BEGIN IMMEDIATE
            fresh_assessment = await self._assessment_repository.get_by_id(assessment.id)
            if fresh_assessment is None:
                raise ConflictError("Parent assessment no longer exists.")
            if (
                fresh_assessment.engagement_id != origin_engagement_id
                or fresh_assessment.target_id != origin_target_id
                or fresh_assessment.checkpoint_a_snapshot_id != origin_snap_a_id
            ):
                raise ConflictError(
                    "Parent assessment identity or Checkpoint A provenance changed during "
                    "Checkpoint B evaluation."
                )

            if cp_result.outcome is PolicyOutcome.ALLOW:
                if fresh_assessment.status is not AssessmentStatus.POLICY_VERIFIED:
                    raise ConflictError(
                        f"Assessment transitioned to '{fresh_assessment.status.value}' "
                        "during Checkpoint B evaluation and cannot be queued."
                    )
                if run_id is not None and tool_slot_index is not None:
                    tx_session = _extract_sqlalchemy_session(self._execution_repository)
                    if tx_session is not None:
                        await _assert_parent_run_accepts_child(
                            tx_session,
                            run_id=run_id,
                            assessment_id=fresh_assessment.id,
                        )
                    active_in_tx = await self._execution_repository.get_active_for_run_slot(
                        run_id, tool_slot_index
                    )
                    if active_in_tx is not None:
                        raise ConflictError(
                            "An active execution was concurrently created for run slot "
                            f"{tool_slot_index}."
                        )
                else:
                    active_in_tx = await self._execution_repository.get_active_for_assessment(
                        fresh_assessment.id
                    )
                    if active_in_tx is not None:
                        raise ConflictError(
                            "An active execution was concurrently created for this assessment."
                        )
                initial_status = ExecutionStatus.QUEUED
                self.require_daemon_identity(binding)
            elif cp_result.outcome in (PolicyOutcome.DENY, PolicyOutcome.INDETERMINATE):
                initial_status = ExecutionStatus.POLICY_BLOCKED
            else:
                raise ValidationAppError(f"Unsupported Checkpoint B outcome: {cp_result.outcome!r}")

            attempt_number = await self._execution_repository.allocate_next_attempt_number(
                fresh_assessment.id
            )
            session = getattr(self._execution_repository, "_session", None)
            if session is not None:
                await assert_work_allowed(session)
            persisted_in_tx = await self._execution_repository.create(
                execution_id=execution_id,
                assessment_id=fresh_assessment.id,
                engagement_id=fresh_assessment.engagement_id,
                target_id=fresh_assessment.target_id,
                attempt_number=attempt_number,
                checkpoint_a_snapshot_id=origin_snap_a_id,
                checkpoint_b_snapshot_id=cp_result.snapshot_id,
                checkpoint_b_outcome=cp_result.outcome,
                checkpoint_b_reason_codes=cp_result.reason_codes,
                tool_id=tool_id,
                tool_version=tool_version,
                tool_image_digest=tool_image_digest,
                tool_config=config_mapping,
                status=initial_status,
                now=cp_result.evaluated_at,
                timeout_seconds=timeout_seconds,
                cleanup_status=CleanupStatus.NOT_STARTED,
                allows_execution=False,
                run_id=run_id,
                tool_slot_index=tool_slot_index,
                tool_profile_id=tool_profile_id,
                tool_environment_id=tool_environment_id,
                tool_commit_sha=tool_commit_sha,
                llm_provider_id=llm_provider_id,
                llm_model_id=llm_model_id,
                runtime_kind=None if binding is None else binding.kind.value,
                daemon_id=None if binding is None else binding.daemon_id,
                commit=False,
            )

            if self._audit_service is not None:
                await self._record_execution_prepared_audit(
                    persisted_in_tx,
                    actor=actor,
                    source=source,
                )

        # 3. Invoke Checkpoint B with atomic on_before_commit callback
        try:
            cp_result = await self._checkpoint_service.evaluate_checkpoint_b(
                engagement_id=origin_engagement_id,
                target_id=origin_target_id,
                checkpoint_a_snapshot_id=origin_snap_a_id,
                assessment_id=assessment.id,
                actor=actor,
                source=source,
                on_before_commit=_persist_execution_in_checkpoint_tx,
            )
        except Exception as exc:
            # Never assume an exception means rollback: inspect persisted DB state and
            # reconcile ONLY when durable post-commit expiry evidence exists for this
            # exact execution and Checkpoint B snapshot.
            if persisted_in_tx is not None and persisted_in_tx.status is ExecutionStatus.QUEUED:
                await self._reconcile_if_committed_queued_on_error(
                    execution_id=execution_id,
                    assessment_id=assessment.id,
                    engagement_id=origin_engagement_id,
                    snapshot_b_id=persisted_in_tx.checkpoint_b_snapshot_id,
                    original_exc=exc,
                    actor=actor,
                    source=source,
                )
            raise

        # 4. No Checkpoint B snapshot (provenance denial or pre-commit DNS expiry rollback)
        if cp_result.snapshot_id is None or persisted_in_tx is None:
            return ExecutionPreparationResult(
                checkpoint_result=cp_result,
                execution=None,
                queued_for_future_worker=False,
                allows_runtime_launch=False,
            )

        # 5. Post-commit DNS expiry downgraded ALLOW -> INDETERMINATE after commit:
        #    reconcile committed QUEUED execution -> FAILED only when final Checkpoint B
        #    result or durable audit marker explicitly establishes post-commit expiry.
        if (
            persisted_in_tx.status is ExecutionStatus.QUEUED
            and cp_result.outcome is not PolicyOutcome.ALLOW
        ):
            durable_reasons = await self._get_durable_post_commit_expiry_reason_codes(
                cp_result.snapshot_id,
                assessment_id=assessment.id,
                engagement_id=origin_engagement_id,
            )
            result_establishes_expiry = cp_result.outcome is PolicyOutcome.INDETERMINATE and (
                PolicyReasonCode.DNS_PIN_EXPIRED in cp_result.reason_codes
                or cp_result.dns_status is DNSValidationStatus.EXPIRED
            )
            if not result_establishes_expiry and durable_reasons is None:
                raise ConflictError(
                    "Checkpoint B returned a non-ALLOW outcome after QUEUED commit without "
                    "authoritative post-commit expiry evidence."
                )

            effective_reasons = (
                durable_reasons
                if durable_reasons is not None
                else (cp_result.reason_codes or (PolicyReasonCode.DNS_PIN_EXPIRED,))
            )
            reconciled = await self._reconcile_committed_queued(
                execution_id=execution_id,
                assessment_id=assessment.id,
                engagement_id=origin_engagement_id,
                snapshot_b_id=cp_result.snapshot_id,
                reason_codes=effective_reasons,
                actor=actor,
                source=source,
            )
            if reconciled is None or reconciled.status is ExecutionStatus.QUEUED:
                raise ConflictError(
                    "Execution could not be reconciled out of QUEUED after "
                    "post-commit Checkpoint B DNS expiry."
                )
            return ExecutionPreparationResult(
                checkpoint_result=cp_result,
                execution=reconciled,
                queued_for_future_worker=False,
                allows_runtime_launch=False,
            )

        return ExecutionPreparationResult(
            checkpoint_result=cp_result,
            execution=persisted_in_tx,
            queued_for_future_worker=(
                persisted_in_tx.status is ExecutionStatus.QUEUED
                and cp_result.outcome is PolicyOutcome.ALLOW
            ),
            allows_runtime_launch=False,
        )

    async def request_cancellation(
        self,
        *,
        execution_id: str,
        reason: str | None = None,
        actor: str = "local_user",
        source: str = "execution_service",
        require_visible_assessment: bool = False,
    ) -> AssessmentExecutionRecord:
        """Request or perform cancellation according to the Phase 3D.2.2 lifecycle contract.

        Contract:
        - `QUEUED`: directly transitions `QUEUED -> CANCELLED` (no runtime cleanup required)
          and atomically records `execution.cancelled`.
        - `PREPARING` / `RUNNING`: transitions to `CANCELLING` (`cleanup_status='pending'`
          if previously `'not_started'`) and atomically records `execution.cancel_requested`.
          Never reports `CANCELLED` before cleanup verification.
        - `CANCELLING` / `CANCELLED`: idempotent no-op returning current state without
          emitting duplicate audit events.
        - Other terminal states (`POLICY_BLOCKED`, `COMPLETED`, `FAILED`, `TIMED_OUT`):
          raises `ConflictError` without mutating state.
        """
        normalized_reason: str | None = None
        if reason is not None:
            if (
                not isinstance(reason, str)
                or not reason.strip()
                or len(reason) > MAX_CANCELLATION_REASON_LEN
            ):
                raise ValidationAppError(
                    "Execution cancellation reason must be non-blank and "
                    f"<= {MAX_CANCELLATION_REASON_LEN} characters."
                )
            normalized_reason = reason.strip()

        try:
            await self._begin_write_transaction()
            existing = (
                await self._execution_repository.get_visible_by_id(execution_id)
                if require_visible_assessment
                else await self._execution_repository.get_by_id(execution_id)
            )
            if existing is None:
                await self._execution_repository.rollback()
                raise NotFoundError("Execution not found.")

            # Idempotent states: already cancelling or cancelled -> no duplicate audit
            if existing.status in (ExecutionStatus.CANCELLING, ExecutionStatus.CANCELLED):
                await self._execution_repository.rollback()
                return existing

            if existing.status is ExecutionStatus.QUEUED:
                now = self._now_fn().astimezone(UTC)
                updated = await self._execution_repository.transition_status(
                    execution_id,
                    expected_status=ExecutionStatus.QUEUED,
                    target_status=ExecutionStatus.CANCELLED,
                    updated_at=now,
                    cancellation_requested_at=now,
                    cancellation_reason=normalized_reason,
                    finished_at=now,
                    cleanup_status=CleanupStatus.NOT_STARTED,
                    commit=False,
                )
                if updated is None:
                    await self._execution_repository.rollback()
                    raise ConflictError(
                        "Execution state changed concurrently during QUEUED cancellation."
                    )
                if self._audit_service is not None:
                    await self._audit_service.record_event(
                        event_type="execution.cancelled",
                        actor=actor,
                        source=source,
                        outcome=AuditOutcome.SUCCESS,
                        resource_type="assessment_execution",
                        resource_id=updated.id,
                        metadata={
                            "assessment_id": updated.assessment_id,
                            "engagement_id": updated.engagement_id,
                            "target_id": updated.target_id,
                            "attempt_number": updated.attempt_number,
                            "checkpoint_a_snapshot_id": updated.checkpoint_a_snapshot_id,
                            "checkpoint_b_snapshot_id": updated.checkpoint_b_snapshot_id,
                            "previous_status": ExecutionStatus.QUEUED.value,
                            "new_status": updated.status.value,
                            "cleanup_status": updated.cleanup_status.value,
                            "cancellation_reason": normalized_reason,
                            "allows_execution": False,
                        },
                        commit=False,
                    )
                await self._execution_repository.commit()
                return updated

            if existing.status in (ExecutionStatus.PREPARING, ExecutionStatus.RUNNING):
                now = self._now_fn().astimezone(UTC)
                next_cleanup = (
                    CleanupStatus.PENDING
                    if existing.cleanup_status is CleanupStatus.NOT_STARTED
                    else existing.cleanup_status
                )
                updated = await self._execution_repository.transition_status(
                    execution_id,
                    expected_status=existing.status,
                    target_status=ExecutionStatus.CANCELLING,
                    updated_at=now,
                    cancellation_requested_at=now,
                    cancellation_reason=normalized_reason,
                    cleanup_status=next_cleanup,
                    commit=False,
                )
                if updated is None:
                    await self._execution_repository.rollback()
                    raise ConflictError(
                        "Execution state changed concurrently during cancellation request."
                    )
                if self._audit_service is not None:
                    await self._audit_service.record_event(
                        event_type="execution.cancel_requested",
                        actor=actor,
                        source=source,
                        outcome=AuditOutcome.SUCCESS,
                        resource_type="assessment_execution",
                        resource_id=updated.id,
                        metadata={
                            "assessment_id": updated.assessment_id,
                            "engagement_id": updated.engagement_id,
                            "target_id": updated.target_id,
                            "attempt_number": updated.attempt_number,
                            "checkpoint_a_snapshot_id": updated.checkpoint_a_snapshot_id,
                            "checkpoint_b_snapshot_id": updated.checkpoint_b_snapshot_id,
                            "previous_status": existing.status.value,
                            "new_status": updated.status.value,
                            "cleanup_status": updated.cleanup_status.value,
                            "cancellation_reason": normalized_reason,
                            "allows_execution": False,
                        },
                        commit=False,
                    )
                await self._execution_repository.commit()
                # A permit minted for this execution must not start anything after this.
                process_permit_authority().revoke_execution(execution_id)
                return updated

            await self._execution_repository.rollback()
            raise ConflictError(
                f"Execution in terminal status '{existing.status.value}' cannot be cancelled."
            )
        except Exception:
            await self._execution_repository.rollback()
            raise

    async def complete_cancellation(
        self,
        *,
        execution_id: str,
        actor: str = "local_user",
        source: str = "execution_service",
    ) -> AssessmentExecutionRecord:
        """Finalize a `CANCELLING` execution using only the injected trusted `CleanupVerifier`.

        Trust boundary & contract:
        - Callers cannot supply a bare `CleanupStatus.VERIFIED` or pass a self-constructed
          receipt.
        - With no `cleanup_verifier` configured (default in pre-worker Phase 3D.2.2), fails
          closed with `ConflictError`; `CANCELLING` executions remain in `CANCELLING` until
          a future runtime cleanup verifier is configured.
        - `cleanup_verifier.verify_cleanup(existing)` runs outside the SQLite write lock and
          must return a `CleanupVerificationReceipt` bound to the exact `execution_id`.
        - `VERIFIED` receipt -> `CANCELLING -> CANCELLED` + atomic `execution.cancelled`.
        - `FAILED` receipt -> `CANCELLING -> FAILED` (never `CANCELLED`) + atomic
          `execution.failed`.
        - Already `CANCELLED` -> idempotent no-op without invoking the verifier or emitting
          duplicate audit events.
        """
        if self._cleanup_verifier is None:
            raise ConflictError(
                "Cannot complete runtime cancellation: no trusted cleanup verifier is configured."
            )

        # Preliminary read outside write lock
        existing = await self._execution_repository.get_by_id(execution_id)
        await self._end_read_transaction()
        if existing is None:
            raise NotFoundError("Execution not found.")
        if existing.status is ExecutionStatus.CANCELLED:
            return existing
        if existing.status is not ExecutionStatus.CANCELLING:
            raise ConflictError(
                f"Execution in status '{existing.status.value}' cannot complete cancellation."
            )

        # Invoke trusted verifier outside DB write lock
        receipt = await self._cleanup_verifier.verify_cleanup(existing)
        if not isinstance(receipt, CleanupVerificationReceipt):
            raise ValidationAppError("Trusted cleanup verifier returned an invalid receipt object.")
        if receipt.execution_id != existing.id:
            raise ConflictError(
                "Cleanup verification receipt execution_id does not match target execution."
            )
        if receipt.cleanup_status not in (CleanupStatus.VERIFIED, CleanupStatus.FAILED):
            raise ValidationAppError(
                "Cleanup verification receipt must report 'verified' or 'failed' cleanup."
            )

        try:
            await self._begin_write_transaction()
            fresh = await self._execution_repository.get_by_id(execution_id)
            if fresh is None:
                await self._execution_repository.rollback()
                raise NotFoundError("Execution not found.")
            if fresh.status is ExecutionStatus.CANCELLED:
                await self._execution_repository.rollback()
                return fresh
            if fresh.status is not ExecutionStatus.CANCELLING:
                await self._execution_repository.rollback()
                raise ConflictError(
                    f"Execution in status '{fresh.status.value}' cannot complete cancellation."
                )

            now = self._now_fn().astimezone(UTC)
            if receipt.cleanup_status is CleanupStatus.VERIFIED:
                target_status = ExecutionStatus.CANCELLED
                event_type = "execution.cancelled"
                audit_outcome = AuditOutcome.SUCCESS
            else:
                target_status = ExecutionStatus.FAILED
                event_type = "execution.failed"
                audit_outcome = AuditOutcome.FAILURE

            updated = await self._execution_repository.transition_status(
                execution_id,
                expected_status=ExecutionStatus.CANCELLING,
                target_status=target_status,
                updated_at=now,
                finished_at=now,
                cleanup_status=receipt.cleanup_status,
                commit=False,
            )
            if updated is None:
                await self._execution_repository.rollback()
                raise ConflictError(
                    "Execution state changed concurrently while completing cancellation."
                )

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type=event_type,
                    actor=actor,
                    source=source,
                    outcome=audit_outcome,
                    resource_type="assessment_execution",
                    resource_id=updated.id,
                    metadata={
                        "assessment_id": updated.assessment_id,
                        "engagement_id": updated.engagement_id,
                        "target_id": updated.target_id,
                        "attempt_number": updated.attempt_number,
                        "checkpoint_a_snapshot_id": updated.checkpoint_a_snapshot_id,
                        "checkpoint_b_snapshot_id": updated.checkpoint_b_snapshot_id,
                        "previous_status": ExecutionStatus.CANCELLING.value,
                        "new_status": updated.status.value,
                        "cleanup_status": updated.cleanup_status.value,
                        "verifier_id": receipt.verifier_id,
                        "cleanup_verified_at": receipt.verified_at.astimezone(UTC).isoformat(),
                        "cleanup_summary": receipt.summary,
                        "allows_execution": False,
                    },
                    commit=False,
                )

            await self._execution_repository.commit()
            return updated
        except Exception:
            await self._execution_repository.rollback()
            raise

    async def _get_durable_post_commit_expiry_reason_codes(
        self,
        snapshot_b_id: str,
        *,
        assessment_id: str | None = None,
        engagement_id: str | None = None,
    ) -> tuple[PolicyReasonCode, ...] | None:
        """Return validated reason codes iff a well-formed durable expiry marker matches context."""
        if self._audit_service is None:
            return None
        offset = 0
        page_size = 200
        while True:
            events, total = await self._audit_service.list_events(
                event_type="policy.checkpoint_pin_expired_post_commit",
                limit=page_size,
                offset=offset,
            )
            for ev in events:
                if ev.resource_type != "policy_snapshot":
                    continue
                if ev.resource_id != snapshot_b_id:
                    continue
                meta = ev.metadata
                if not isinstance(meta, Mapping):
                    continue
                meta_snap = meta.get("snapshot_id")
                if meta_snap is not None and meta_snap != snapshot_b_id:
                    continue
                meta_checkpoint = meta.get("checkpoint")
                if (
                    meta_checkpoint is not None
                    and meta_checkpoint != PolicyCheckpoint.PRE_EXECUTION.value
                ):
                    continue
                if assessment_id is not None:
                    meta_assess = meta.get("assessment_id")
                    if meta_assess is not None and meta_assess != assessment_id:
                        continue
                if engagement_id is not None:
                    meta_eng = meta.get("engagement_id")
                    if meta_eng is not None and meta_eng != engagement_id:
                        continue

                raw_codes = meta.get("reason_codes")
                if not isinstance(raw_codes, list) or not raw_codes:
                    continue
                parsed_codes: list[PolicyReasonCode] = []
                valid_all = True
                for item in raw_codes:
                    if not isinstance(item, str):
                        valid_all = False
                        break
                    try:
                        parsed_codes.append(PolicyReasonCode(item))
                    except ValueError:
                        valid_all = False
                        break
                if not valid_all or not parsed_codes:
                    continue
                return tuple(parsed_codes)
            offset += len(events)
            if not events or offset >= total:
                return None

    async def _reconcile_if_committed_queued_on_error(
        self,
        *,
        execution_id: str,
        assessment_id: str,
        engagement_id: str,
        snapshot_b_id: str,
        original_exc: Exception,
        actor: str,
        source: str,
    ) -> None:
        """Reconcile a committed QUEUED row on error ONLY when durable expiry evidence exists."""
        await self._end_read_transaction()
        existing = await self._execution_repository.get_by_id(execution_id)
        if existing is None or existing.status is not ExecutionStatus.QUEUED:
            return
        if (
            existing.assessment_id != assessment_id
            or existing.engagement_id != engagement_id
            or existing.checkpoint_b_snapshot_id != snapshot_b_id
        ):
            return

        durable_reasons = await self._get_durable_post_commit_expiry_reason_codes(
            snapshot_b_id,
            assessment_id=assessment_id,
            engagement_id=engagement_id,
        )
        if durable_reasons is None:
            logger.warning(
                "Post-commit exception occurred without durable Checkpoint B expiry marker; "
                "leaving execution unmodified rather than fabricating expiry failure",
                extra={"execution_id": execution_id, "snapshot_b_id": snapshot_b_id},
            )
            return

        try:
            await self._reconcile_committed_queued(
                execution_id=execution_id,
                assessment_id=assessment_id,
                engagement_id=engagement_id,
                snapshot_b_id=snapshot_b_id,
                reason_codes=durable_reasons,
                require_durable_expiry_marker=True,
                actor=actor,
                source=source,
            )
        except Exception as reconcile_exc:
            raise reconcile_exc from original_exc

    async def _reconcile_committed_queued(
        self,
        *,
        execution_id: str,
        assessment_id: str,
        snapshot_b_id: str,
        reason_codes: tuple[PolicyReasonCode, ...],
        actor: str,
        source: str,
        engagement_id: str | None = None,
        require_durable_expiry_marker: bool = False,
    ) -> AssessmentExecutionRecord | None:
        """Conditionally and idempotently transition a post-commit expired QUEUED row to FAILED."""
        try:
            await self._begin_write_transaction()
            existing = await self._execution_repository.get_by_id(execution_id)
            if existing is None:
                await self._execution_repository.rollback()
                return None
            if (
                existing.assessment_id != assessment_id
                or existing.checkpoint_b_snapshot_id != snapshot_b_id
                or (engagement_id is not None and existing.engagement_id != engagement_id)
            ):
                await self._execution_repository.rollback()
                raise ConflictError(
                    "Execution identity or Checkpoint B snapshot does not match reconciliation "
                    "context."
                )
            if existing.status is not ExecutionStatus.QUEUED:
                await self._execution_repository.rollback()
                return existing

            if require_durable_expiry_marker:
                marker_reasons = await self._get_durable_post_commit_expiry_reason_codes(
                    snapshot_b_id,
                    assessment_id=existing.assessment_id,
                    engagement_id=existing.engagement_id,
                )
                if marker_reasons is None:
                    await self._execution_repository.rollback()
                    return existing

            now = self._now_fn().astimezone(UTC)
            reconciled = await self._execution_repository.transition_status(
                execution_id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.FAILED,
                updated_at=now,
                finished_at=now,
                commit=False,
            )
            if reconciled is None:
                await self._execution_repository.rollback()
                return await self._execution_repository.get_by_id(execution_id)

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="execution.reconciled_expired",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.DENIED,
                    resource_type="assessment_execution",
                    resource_id=reconciled.id,
                    metadata={
                        "assessment_id": reconciled.assessment_id,
                        "engagement_id": reconciled.engagement_id,
                        "target_id": reconciled.target_id,
                        "attempt_number": reconciled.attempt_number,
                        "checkpoint_a_snapshot_id": reconciled.checkpoint_a_snapshot_id,
                        "checkpoint_b_snapshot_id": snapshot_b_id,
                        "previous_status": ExecutionStatus.QUEUED.value,
                        "new_status": reconciled.status.value,
                        "reason_codes": [code.value for code in reason_codes],
                        "allows_execution": False,
                    },
                    commit=False,
                )

            await self._execution_repository.commit()
            return reconciled
        except Exception:
            await self._execution_repository.rollback()
            raise

    async def _record_execution_prepared_audit(
        self,
        record: AssessmentExecutionRecord,
        *,
        actor: str,
        source: str,
    ) -> None:
        if self._audit_service is None:
            return
        if record.status is ExecutionStatus.QUEUED:
            event_type = "execution.queued"
            audit_outcome = AuditOutcome.SUCCESS
        else:
            event_type = "execution.policy_blocked"
            audit_outcome = AuditOutcome.DENIED

        await self._audit_service.record_event(
            event_type=event_type,
            actor=actor,
            source=source,
            outcome=audit_outcome,
            resource_type="assessment_execution",
            resource_id=record.id,
            metadata={
                "assessment_id": record.assessment_id,
                "engagement_id": record.engagement_id,
                "target_id": record.target_id,
                "attempt_number": record.attempt_number,
                "status": record.status.value,
                "checkpoint_a_snapshot_id": record.checkpoint_a_snapshot_id,
                "checkpoint_b_snapshot_id": record.checkpoint_b_snapshot_id,
                "checkpoint_b_outcome": record.checkpoint_b_outcome.value,
                "reason_codes": [code.value for code in record.checkpoint_b_reason_codes],
                "tool_id": record.tool_id,
                "tool_version": record.tool_version,
                "runtime_kind": record.runtime_kind,
                "daemon_id": record.daemon_id,
                "execution_class": record.execution_class.value,
                "network_mode": record.network_mode.value,
                "allows_execution": False,
            },
            commit=False,
        )
