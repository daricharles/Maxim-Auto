"""Application service for policy-gated security assessments (Phase 3C.1).

Responsibilities:
- Create policy-gated assessment requests bound to one engagement and one registered target.
- Invoke `PolicyCheckpointService.evaluate_checkpoint_a()` unconditionally for every
  assessment creation (no bypass path).
- Compose assessment + `assessment.created` persistence inside Checkpoint A's atomic
  `BEGIN IMMEDIATE` transaction via `on_before_commit` so snapshot, checkpoint audit,
  assessment, and creation audit commit or roll back together.
- Explicitly reconcile post-commit DNS pin expiry so no assessment ever remains
  `POLICY_VERIFIED` when Checkpoint A's DNS pin expires after commit (even if the
  compensating policy audit write fails).
- Cancel `POLICY_VERIFIED` assessments atomically with `assessment.cancelled` audit.
- Enforce `allows_execution=False` unconditionally throughout Phase 3C.1.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import text

from app.core.exceptions import (
    ConflictError,
    NotFoundError,
    ServiceUnavailableError,
    ValidationAppError,
)
from app.db.session import _extract_sqlalchemy_session, assert_shared_sqlalchemy_session
from app.domain.assessments import (
    MAX_ASSESSMENT_DESCRIPTION_LEN,
    MAX_ASSESSMENT_NAME_LEN,
    MAX_CANCELLATION_REASON_LEN,
    AssessmentRecord,
    AssessmentStatus,
    map_checkpoint_a_outcome_to_status,
    validate_assessment_transition,
)
from app.domain.audit import AuditOutcome
from app.domain.policy import PolicyOutcome, PolicyReasonCode
from app.domain.policy_checkpoint import PolicyCheckpointResult
from app.domain.runs import RunPreparationState
from app.repositories.assessment_repository import AssessmentRepository
from app.repositories.engagement_repository import EngagementRepository
from app.repositories.execution_repository import (
    ExecutionRepository,
    SQLAlchemyExecutionRepository,
)
from app.repositories.run_repository import SQLAlchemyAssessmentRunRepository
from app.repositories.target_repository import TargetRepository
from app.services.audit_service import AuditService
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService

logger = logging.getLogger(__name__)

MAX_LIST_LIMIT = 100


def _clean_required_name(raw: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValidationAppError("Assessment name must not be empty.")
    cleaned = raw.strip()
    if len(cleaned) > MAX_ASSESSMENT_NAME_LEN:
        raise ValidationAppError(
            f"Assessment name must not exceed {MAX_ASSESSMENT_NAME_LEN} characters."
        )
    return cleaned


def _clean_optional_text(raw: str | None, *, field_name: str, max_len: int) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValidationAppError(f"{field_name} must be a string.")
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) > max_len:
        raise ValidationAppError(f"{field_name} must not exceed {max_len} characters.")
    return cleaned


class AssessmentService:
    """Orchestrates policy-gated Assessment creation, retrieval, listing, and cancellation."""

    def __init__(
        self,
        assessment_repository: AssessmentRepository,
        engagement_repository: EngagementRepository,
        target_repository: TargetRepository,
        checkpoint_service: PolicyCheckpointService,
        audit_service: AuditService | None = None,
        *,
        execution_repository: ExecutionRepository | None = None,
        run_repository: SQLAlchemyAssessmentRunRepository | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        assert_shared_sqlalchemy_session(
            assessment_repository,
            engagement_repository,
            target_repository,
            getattr(checkpoint_service, "_snapshot_repository", None),
            getattr(checkpoint_service, "_engagement_repository", None),
            getattr(checkpoint_service, "_target_repository", None),
            execution_repository,
            run_repository,
            audit_service,
            owner="AssessmentService",
        )
        self._assessment_repository = assessment_repository
        self._engagement_repository = engagement_repository
        self._target_repository = target_repository
        self._checkpoint_service = checkpoint_service
        self._execution_repository = execution_repository
        self._run_repository = run_repository
        self._audit_service = audit_service
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    async def _begin_write_transaction(self) -> None:
        """Acquire SQLite `BEGIN IMMEDIATE` write lock on the shared session."""
        session = _extract_sqlalchemy_session(self._assessment_repository)
        if session is None:
            return
        if session.in_transaction():
            await session.rollback()
        if session.get_bind().dialect.name == "sqlite":
            await session.execute(text("BEGIN IMMEDIATE"))

    async def _begin_sqlite_delete_transaction(self) -> None:
        """Acquire SQLite `BEGIN IMMEDIATE` or fail closed on unsupported dialects.

        Soft-deletion concurrency serialization and database-level deletion triggers
        are implemented and tested for SQLite only. Non-SQLite dialects (such as
        PostgreSQL) fail closed rather than running without equivalent guarantees.
        """
        session = _extract_sqlalchemy_session(self._assessment_repository)
        if session is None:
            return
        if session.in_transaction():
            await session.rollback()
        dialect_name = session.get_bind().dialect.name
        if dialect_name != "sqlite":
            raise ServiceUnavailableError(
                f"Assessment soft deletion is currently supported only on SQLite "
                f"(detected dialect '{dialect_name}'); coordinated write serialization "
                "and database-level deletion triggers are not implemented for this dialect.",
                code="unsupported_database_dialect",
            )
        await session.execute(text("BEGIN IMMEDIATE"))

    async def create_assessment(
        self,
        *,
        engagement_id: str,
        target_id: str,
        name: str,
        description: str | None = None,
        actor: str = "local_user",
        source: str = "assessment_service",
    ) -> AssessmentRecord:
        """Create a policy-gated assessment record via Checkpoint A.

        Never bypasses Checkpoint A, never authorizes execution (`allows_execution=False`),
        and ensures no assessment remains `POLICY_VERIFIED` if Checkpoint A detects
        post-commit DNS pin expiry.
        """
        cleaned_name = _clean_required_name(name)
        cleaned_desc = _clean_optional_text(
            description,
            field_name="Assessment description",
            max_len=MAX_ASSESSMENT_DESCRIPTION_LEN,
        )

        # Verify engagement and target ownership up front
        engagement = await self._engagement_repository.get_by_id(engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")
        target = await self._target_repository.get_by_id_for_engagement(
            engagement.id,
            target_id,
        )
        if target is None or target.engagement_id != engagement.id:
            raise NotFoundError("Target not found.")

        assessment_id = str(uuid4())
        persisted_in_tx: AssessmentRecord | None = None

        async def _persist_assessment_in_checkpoint_tx(
            cp_result: PolicyCheckpointResult,
        ) -> None:
            nonlocal persisted_in_tx
            status = map_checkpoint_a_outcome_to_status(cp_result.outcome)
            if status is AssessmentStatus.POLICY_VERIFIED and cp_result.snapshot_id is None:
                raise ValidationAppError(
                    "Checkpoint A returned ALLOW without a persisted policy snapshot."
                )
            persisted_in_tx = await self._assessment_repository.create(
                assessment_id=assessment_id,
                engagement_id=engagement.id,
                target_id=target.id,
                name=cleaned_name,
                description=cleaned_desc,
                status=status,
                checkpoint_a_outcome=cp_result.outcome,
                checkpoint_a_reason_codes=cp_result.reason_codes,
                checkpoint_a_snapshot_id=cp_result.snapshot_id,
                allows_execution=False,
                now=cp_result.evaluated_at,
                commit=False,
            )
            if self._audit_service is not None:
                await self._record_created_audit(
                    persisted_in_tx,
                    actor=actor,
                    source=source,
                )

        try:
            cp_result = await self._checkpoint_service.evaluate_checkpoint_a(
                engagement_id=engagement.id,
                target_id=target.id,
                assessment_id=assessment_id,
                actor=actor,
                source=source,
                on_before_commit=_persist_assessment_in_checkpoint_tx,
            )
        except Exception:
            # If Checkpoint A committed POLICY_VERIFIED and then failed while recording
            # its post-commit compensating expiry audit, reconcile the assessment row so
            # it never remains POLICY_VERIFIED before propagating the error.
            if (
                persisted_in_tx is not None
                and persisted_in_tx.status is AssessmentStatus.POLICY_VERIFIED
            ):
                await self._reconcile_if_committed_verified(
                    engagement_id=engagement.id,
                    assessment_id=assessment_id,
                    reason_codes=(PolicyReasonCode.DNS_PIN_EXPIRED,),
                    actor=actor,
                    source=source,
                )
            raise

        # Case 1: Pre-commit DNS expiry rolled back Checkpoint A before `on_before_commit` ran.
        # Persist the resulting POLICY_INDETERMINATE assessment (snapshot_id=None) atomically.
        if persisted_in_tx is None:
            indet_status = map_checkpoint_a_outcome_to_status(cp_result.outcome)
            if indet_status is AssessmentStatus.POLICY_VERIFIED:
                raise ValidationAppError(
                    "Assessment cannot be POLICY_VERIFIED when not persisted in Checkpoint A."
                )
            try:
                await self._begin_write_transaction()
                record = await self._assessment_repository.create(
                    assessment_id=assessment_id,
                    engagement_id=engagement.id,
                    target_id=target.id,
                    name=cleaned_name,
                    description=cleaned_desc,
                    status=indet_status,
                    checkpoint_a_outcome=cp_result.outcome,
                    checkpoint_a_reason_codes=cp_result.reason_codes,
                    checkpoint_a_snapshot_id=cp_result.snapshot_id,
                    allows_execution=False,
                    now=cp_result.evaluated_at,
                    commit=False,
                )
                if self._audit_service is not None:
                    await self._record_created_audit(record, actor=actor, source=source)
                await self._assessment_repository.commit()
                return record
            except Exception:
                await self._assessment_repository.rollback()
                raise

        # Case 2: Post-commit DNS expiry downgraded Checkpoint A from ALLOW -> INDETERMINATE
        # after commit. Reconcile the persisted assessment from POLICY_VERIFIED ->
        # POLICY_INDETERMINATE so the stored assessment never remains POLICY_VERIFIED.
        # Documented limitation (L-2): process crash, coroutine cancellation, or DB outage
        # between Checkpoint A commit and this reconciliation can leave a persisted
        # POLICY_VERIFIED record (bounded by allows_execution=False; durable recovery is
        # required before Checkpoint B / execution is enabled).
        if (
            persisted_in_tx.status is AssessmentStatus.POLICY_VERIFIED
            and cp_result.outcome is not PolicyOutcome.ALLOW
        ):
            reconciled = await self._reconcile_if_committed_verified(
                engagement_id=engagement.id,
                assessment_id=assessment_id,
                reason_codes=cp_result.reason_codes or (PolicyReasonCode.DNS_PIN_EXPIRED,),
                actor=actor,
                source=source,
            )
            if reconciled is None:
                reconciled = await self._assessment_repository.get_by_id_for_engagement(
                    engagement.id,
                    assessment_id,
                )
            if reconciled is None or reconciled.status is AssessmentStatus.POLICY_VERIFIED:
                raise ConflictError(
                    "Assessment could not be reconciled out of POLICY_VERIFIED after "
                    "post-commit Checkpoint A DNS expiry."
                )
            return reconciled

        return persisted_in_tx

    async def _reconcile_if_committed_verified(
        self,
        *,
        engagement_id: str,
        assessment_id: str,
        reason_codes: tuple[PolicyReasonCode, ...],
        actor: str,
        source: str,
    ) -> AssessmentRecord | None:
        """Transition a committed POLICY_VERIFIED assessment to POLICY_INDETERMINATE."""
        try:
            await self._begin_write_transaction()
            existing = await self._assessment_repository.get_by_id_for_engagement(
                engagement_id,
                assessment_id,
            )
            if existing is None or existing.status is not AssessmentStatus.POLICY_VERIFIED:
                await self._assessment_repository.rollback()
                return existing

            validate_assessment_transition(
                existing.status,
                AssessmentStatus.POLICY_INDETERMINATE,
                allow_expiry_reconciliation=True,
            )
            now = self._now_fn().astimezone(UTC)
            reconciled = await self._assessment_repository.reconcile_post_commit_expiry(
                engagement_id,
                assessment_id,
                reason_codes=reason_codes,
                updated_at=now,
                commit=False,
            )
            if reconciled is not None and self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="assessment.reconciled_expired",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.DENIED,
                    resource_type="assessment",
                    resource_id=reconciled.id,
                    metadata={
                        "engagement_id": reconciled.engagement_id,
                        "target_id": reconciled.target_id,
                        "previous_status": AssessmentStatus.POLICY_VERIFIED.value,
                        "new_status": reconciled.status.value,
                        "checkpoint_a_snapshot_id": reconciled.checkpoint_a_snapshot_id,
                        "reason_codes": [
                            code.value for code in reconciled.checkpoint_a_reason_codes
                        ],
                        "allows_execution": False,
                    },
                    commit=False,
                )
            await self._assessment_repository.commit()
            return reconciled
        except Exception:
            await self._assessment_repository.rollback()
            raise

    async def get_assessment_by_id(self, assessment_id: str) -> AssessmentRecord:
        record = await self._assessment_repository.get_by_id(assessment_id)
        if record is None:
            raise NotFoundError("Assessment not found.")
        return record

    async def get_assessment(
        self,
        engagement_id: str,
        assessment_id: str,
    ) -> AssessmentRecord:
        engagement = await self._engagement_repository.get_by_id(engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")
        record = await self._assessment_repository.get_by_id_for_engagement(
            engagement.id,
            assessment_id,
        )
        if record is None:
            raise NotFoundError("Assessment not found.")
        return record

    async def list_assessments(
        self,
        engagement_id: str,
        *,
        status: AssessmentStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AssessmentRecord], int]:
        engagement = await self._engagement_repository.get_by_id(engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")
        bounded_limit = max(1, min(limit, MAX_LIST_LIMIT))
        bounded_offset = max(0, offset)
        return await self._assessment_repository.list_by_engagement(
            engagement.id,
            status=status,
            limit=bounded_limit,
            offset=bounded_offset,
        )

    async def cancel_assessment_by_id(
        self,
        assessment_id: str,
        *,
        reason: str,
        actor: str = "local_user",
        source: str = "assessment_service",
    ) -> AssessmentRecord:
        """Resolve an assessment's owning engagement and delegate to `cancel_assessment()`."""
        cleaned_reason = _clean_optional_text(
            reason,
            field_name="Cancellation reason",
            max_len=MAX_CANCELLATION_REASON_LEN,
        )
        if cleaned_reason is None:
            raise ValidationAppError("Cancellation reason must not be empty.")

        existing = await self._assessment_repository.get_by_id(assessment_id)
        if existing is None:
            raise NotFoundError("Assessment not found.")

        return await self.cancel_assessment(
            existing.engagement_id,
            existing.id,
            reason=cleaned_reason,
            actor=actor,
            source=source,
        )

    async def cancel_assessment(
        self,
        engagement_id: str,
        assessment_id: str,
        *,
        reason: str | None = None,
        actor: str = "local_user",
        source: str = "assessment_service",
    ) -> AssessmentRecord:
        """Explicitly cancel a `POLICY_VERIFIED` assessment atomically with audit logging."""
        cleaned_reason = _clean_optional_text(
            reason,
            field_name="Cancellation reason",
            max_len=MAX_CANCELLATION_REASON_LEN,
        )

        try:
            await self._begin_write_transaction()
            engagement = await self._engagement_repository.get_by_id(engagement_id)
            if engagement is None:
                raise NotFoundError("Engagement not found.")

            existing = await self._assessment_repository.get_by_id_for_engagement(
                engagement.id,
                assessment_id,
            )
            if existing is None:
                raise NotFoundError("Assessment not found.")

            validate_assessment_transition(existing.status, AssessmentStatus.CANCELLED)

            cancelled_at = self._now_fn().astimezone(UTC)
            updated = await self._assessment_repository.cancel_for_engagement(
                engagement.id,
                assessment_id,
                cancelled_at=cancelled_at,
                cancellation_reason=cleaned_reason,
                updated_at=cancelled_at,
                commit=False,
            )
            if updated is None:
                raise ConflictError(
                    "Assessment could not be cancelled because its status changed concurrently."
                )

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="assessment.cancelled",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="assessment",
                    resource_id=updated.id,
                    metadata={
                        "engagement_id": updated.engagement_id,
                        "target_id": updated.target_id,
                        "previous_status": existing.status.value,
                        "new_status": updated.status.value,
                        "cancelled_at": cancelled_at.isoformat(),
                        "has_cancellation_reason": cleaned_reason is not None,
                    },
                    commit=False,
                )

            await self._assessment_repository.commit()
            return updated
        except Exception:
            await self._assessment_repository.rollback()
            raise

    async def delete_assessment(
        self,
        assessment_id: str,
        *,
        actor: str = "local_user",
        source: str = "assessment_service",
    ) -> AssessmentRecord:
        """Soft-delete an assessment atomically without removing history or evidence.

        Rejects deletion with `ConflictError` if the assessment is already deleted, has
        an active execution (`queued`, `preparing`, `running`, or `cancelling`), has an
        active or unprepared multi-tool run, or has unresolved execution cleanup
        (`pending`, `failed`, or `ownership_unknown`). Never cancels executions or runs,
        and never modifies cleanup records.

        Fails closed with `ServiceUnavailableError` on non-SQLite dialects where
        coordinated locking and database triggers are not implemented.
        """
        try:
            await self._begin_sqlite_delete_transaction()
            existing = await self._assessment_repository.get_by_id(
                assessment_id,
                include_deleted=True,
            )
            if existing is None:
                await self._assessment_repository.rollback()
                raise NotFoundError("Assessment not found.")
            if existing.deleted_at is not None:
                await self._assessment_repository.rollback()
                raise ConflictError("Assessment has already been deleted.")

            session = _extract_sqlalchemy_session(self._assessment_repository)
            exec_repo = self._execution_repository
            if exec_repo is None and session is not None:
                exec_repo = SQLAlchemyExecutionRepository(session)
            run_repo = self._run_repository
            if run_repo is None and session is not None:
                run_repo = SQLAlchemyAssessmentRunRepository(session)

            if exec_repo is not None:
                active_exec = await exec_repo.get_active_for_assessment(existing.id)
                if active_exec is not None:
                    await self._assessment_repository.rollback()
                    raise ConflictError(
                        f"Assessment cannot be deleted while execution is "
                        f"{active_exec.status.value}."
                    )

            if run_repo is not None:
                active_run = await run_repo.get_active_for_assessment(existing.id)
                if active_run is not None:
                    await self._assessment_repository.rollback()
                    if active_run.preparation_state is RunPreparationState.PREPARING:
                        raise ConflictError(
                            "Assessment cannot be deleted while a multi-tool run is "
                            "preparing tool slots."
                        )
                    raise ConflictError(
                        f"Assessment cannot be deleted while a multi-tool run is "
                        f"{active_run.status.value}."
                    )

            if exec_repo is not None:
                cleanup_state = await exec_repo.get_unresolved_cleanup_state_for_assessment(
                    existing.id
                )
                if cleanup_state is not None:
                    await self._assessment_repository.rollback()
                    raise ConflictError(
                        f"Assessment cannot be deleted while execution cleanup is "
                        f"unresolved ({cleanup_state})."
                    )

            deleted_at = self._now_fn().astimezone(UTC)
            updated = await self._assessment_repository.soft_delete(
                existing.id,
                deleted_at=deleted_at,
                updated_at=deleted_at,
                commit=False,
            )
            if updated is None:
                await self._assessment_repository.rollback()
                raise ConflictError(
                    "Assessment could not be deleted because it changed concurrently."
                )

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="assessment.deleted",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="assessment",
                    resource_id=updated.id,
                    metadata={
                        "assessment_id": updated.id,
                        "engagement_id": updated.engagement_id,
                        "target_id": updated.target_id,
                        "status": updated.status.value,
                        "deleted_at": deleted_at.isoformat(),
                        "deletion_mode": "soft",
                    },
                    commit=False,
                )

            await self._assessment_repository.commit()
            return updated
        except Exception:
            await self._assessment_repository.rollback()
            raise

    async def _record_created_audit(
        self,
        record: AssessmentRecord,
        *,
        actor: str,
        source: str,
    ) -> None:
        if self._audit_service is None:
            return
        audit_outcome = (
            AuditOutcome.SUCCESS
            if record.status is AssessmentStatus.POLICY_VERIFIED
            else AuditOutcome.DENIED
        )
        await self._audit_service.record_event(
            event_type="assessment.created",
            actor=actor,
            source=source,
            outcome=audit_outcome,
            resource_type="assessment",
            resource_id=record.id,
            metadata={
                "engagement_id": record.engagement_id,
                "target_id": record.target_id,
                "status": record.status.value,
                "checkpoint_a_outcome": record.checkpoint_a_outcome.value,
                "checkpoint_a_snapshot_id": record.checkpoint_a_snapshot_id,
                "reason_codes": [code.value for code in record.checkpoint_a_reason_codes],
                "allows_execution": False,
            },
            commit=False,
        )
