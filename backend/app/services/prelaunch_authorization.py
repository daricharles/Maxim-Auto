"""Fresh prelaunch authorization gate before any container launch (Gate B).

Security invariants:
- Checkpoint B permits queueing ONLY; it never permanently authorizes a later
  runtime launch.
- Immediately before starting any Docker container, `PrelaunchAuthorizationGate`
  re-reads authoritative execution, assessment, engagement, target, authorization,
  and exclusion state, verifies Checkpoint B has not been marked expired post-commit,
  and runs a fresh Checkpoint B evaluation (fresh DNS resolution outside DB write
  locks + fresh authoritative re-read inside `BEGIN IMMEDIATE`).
- Fails closed (`authorized=False`) on ANY non-ALLOW outcome, indeterminate policy,
  DNS failure/mismatch, revoked/expired authorization, exclusion, or context drift.
- Never launches Docker when `authorized=False`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from app.db.models.run import AssessmentRunModel
from app.db.session import _extract_sqlalchemy_session
from app.domain.assessments import AssessmentStatus
from app.domain.executions import ExecutionStatus
from app.domain.policy import PolicyOutcome, PolicyReasonCode
from app.domain.policy_checkpoint import PolicyCheckpointResult
from app.domain.runs import RunPreparationState, RunStatus
from app.repositories.assessment_repository import AssessmentRepository
from app.repositories.execution_repository import ExecutionRepository
from app.repositories.target_repository import TargetRepository
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService


@dataclass(frozen=True, slots=True)
class PrelaunchAuthorizationResult:
    """Ephemeral, non-persisted prelaunch decision gating one immediate container launch."""

    authorized: bool
    execution_id: str
    target_value: str | None
    checkpoint_result: PolicyCheckpointResult | None
    reason_codes: tuple[PolicyReasonCode, ...]
    explanation: str
    verified_at: datetime
    dns_verified: bool


class PrelaunchAuthorizationGate:
    """Fresh authorization, scope, exclusion, and DNS gate executed immediately pre-launch."""

    def __init__(
        self,
        *,
        execution_repository: ExecutionRepository,
        assessment_repository: AssessmentRepository,
        target_repository: TargetRepository,
        checkpoint_service: PolicyCheckpointService,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._execution_repository = execution_repository
        self._assessment_repository = assessment_repository
        self._target_repository = target_repository
        self._checkpoint_service = checkpoint_service
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    async def verify_before_launch(
        self,
        execution_id: str,
        *,
        actor: str = "execution_worker",
        source: str = "prelaunch_authorization_gate",
    ) -> PrelaunchAuthorizationResult:
        """Perform fresh prelaunch authorization; never trusts cached Checkpoint A/B."""
        now = self._now_fn().astimezone(UTC)

        execution = await self._execution_repository.get_by_id(execution_id)
        if execution is None:
            return PrelaunchAuthorizationResult(
                authorized=False,
                execution_id=execution_id,
                target_value=None,
                checkpoint_result=None,
                reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                explanation="Execution record not found during prelaunch verification.",
                verified_at=now,
                dns_verified=False,
            )

        if execution.status is not ExecutionStatus.PREPARING:
            return PrelaunchAuthorizationResult(
                authorized=False,
                execution_id=execution.id,
                target_value=None,
                checkpoint_result=None,
                reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                explanation=(
                    f"Execution in status '{execution.status.value}' is not eligible "
                    "for prelaunch authorization (must be PREPARING)."
                ),
                verified_at=now,
                dns_verified=False,
            )

        assessment = await self._assessment_repository.get_by_id(execution.assessment_id)
        if assessment is None or assessment.status is not AssessmentStatus.POLICY_VERIFIED:
            return PrelaunchAuthorizationResult(
                authorized=False,
                execution_id=execution.id,
                target_value=None,
                checkpoint_result=None,
                reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                explanation="Parent assessment is missing or no longer POLICY_VERIFIED.",
                verified_at=now,
                dns_verified=False,
            )

        if (
            assessment.engagement_id != execution.engagement_id
            or assessment.target_id != execution.target_id
            or assessment.checkpoint_a_snapshot_id != execution.checkpoint_a_snapshot_id
        ):
            return PrelaunchAuthorizationResult(
                authorized=False,
                execution_id=execution.id,
                target_value=None,
                checkpoint_result=None,
                reason_codes=(PolicyReasonCode.TARGET_OWNERSHIP_MISMATCH,),
                explanation="Execution context no longer matches parent assessment provenance.",
                verified_at=now,
                dns_verified=False,
            )

        if execution.run_id is not None:
            session = _extract_sqlalchemy_session(self._execution_repository)
            if session is not None:
                parent_run = await session.get(AssessmentRunModel, execution.run_id)
                if parent_run is None or (
                    parent_run.cancellation_requested_at is not None
                    or parent_run.status in (RunStatus.CANCELLING.value, RunStatus.CANCELLED.value)
                    or parent_run.preparation_state == RunPreparationState.CANCELLED.value
                ):
                    return PrelaunchAuthorizationResult(
                        authorized=False,
                        execution_id=execution.id,
                        target_value=None,
                        checkpoint_result=None,
                        reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                        explanation="Parent multi-tool run is cancelling or cancelled.",
                        verified_at=now,
                        dns_verified=False,
                    )

        # Reject if the queueing Checkpoint B snapshot was marked expired post-commit
        if await self._checkpoint_service._is_snapshot_marked_expired_post_commit(
            execution.checkpoint_b_snapshot_id
        ):
            return PrelaunchAuthorizationResult(
                authorized=False,
                execution_id=execution.id,
                target_value=None,
                checkpoint_result=None,
                reason_codes=(PolicyReasonCode.DNS_PIN_EXPIRED,),
                explanation="Queueing Checkpoint B snapshot was marked expired post-commit.",
                verified_at=now,
                dns_verified=False,
            )

        target = await self._target_repository.get_by_id_for_engagement(
            execution.engagement_id, execution.target_id
        )
        if target is None:
            return PrelaunchAuthorizationResult(
                authorized=False,
                execution_id=execution.id,
                target_value=None,
                checkpoint_result=None,
                reason_codes=(PolicyReasonCode.TARGET_NOT_FOUND,),
                explanation="Authorized target no longer exists in engagement.",
                verified_at=now,
                dns_verified=False,
            )

        # Fresh Checkpoint B re-evaluation: fresh async DNS + fresh DB re-read + fresh snapshot
        try:
            cp_result = await self._checkpoint_service.evaluate_checkpoint_b(
                engagement_id=execution.engagement_id,
                target_id=execution.target_id,
                checkpoint_a_snapshot_id=execution.checkpoint_a_snapshot_id,
                assessment_id=execution.assessment_id,
                actor=actor,
                source=source,
            )
        except Exception:
            return PrelaunchAuthorizationResult(
                authorized=False,
                execution_id=execution.id,
                target_value=target.value,
                checkpoint_result=None,
                reason_codes=(PolicyReasonCode.POLICY_EVALUATION_ERROR,),
                explanation="Prelaunch Checkpoint B re-evaluation failed closed with an error.",
                verified_at=self._now_fn().astimezone(UTC),
                dns_verified=False,
            )

        if cp_result.outcome is not PolicyOutcome.ALLOW or cp_result.snapshot_id is None:
            return PrelaunchAuthorizationResult(
                authorized=False,
                execution_id=execution.id,
                target_value=target.value,
                checkpoint_result=cp_result,
                reason_codes=cp_result.reason_codes,
                explanation=cp_result.explanation,
                verified_at=cp_result.evaluated_at,
                dns_verified=cp_result.dns_verified,
            )

        return PrelaunchAuthorizationResult(
            authorized=True,
            execution_id=execution.id,
            target_value=target.value,
            checkpoint_result=cp_result,
            reason_codes=cp_result.reason_codes,
            explanation="Fresh prelaunch authorization succeeded.",
            verified_at=cp_result.evaluated_at,
            dns_verified=cp_result.dns_verified,
        )
