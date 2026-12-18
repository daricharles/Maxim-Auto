"""Pure domain result model for Checkpoint B execution preparation (Phase 3D.2.1).

Security invariants:
- `allows_runtime_launch` is unconditionally `False`: Checkpoint B + durable queueing
  never authorize Docker or scanner execution. Final prelaunch authorization remains a
  separate future security boundary.
- `allows_execution` remains `False` across both checkpoint and execution records.
- `checkpoint_result.checkpoint` must always be `PolicyCheckpoint.PRE_EXECUTION`.
- `execution` and `checkpoint_result` identities, snapshot provenance, and outcomes must
  agree, with explicit support for post-commit DNS expiry reconciliation (`ALLOW` snapshot
  reconciled to `FAILED` or concurrently `CANCELLED` alongside final `INDETERMINATE`
  expiry result).
- `queued_for_future_worker` is `True` ONLY when a persisted `AssessmentExecutionRecord`
  is in `ExecutionStatus.QUEUED` AND the final `PolicyCheckpointResult` is `ALLOW`.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.core.exceptions import ValidationAppError
from app.domain.dns_policy import DNSValidationStatus
from app.domain.executions import AssessmentExecutionRecord, ExecutionStatus
from app.domain.policy import PolicyCheckpoint, PolicyOutcome, PolicyReasonCode
from app.domain.policy_checkpoint import PolicyCheckpointResult


def _is_post_commit_expiry_result(checkpoint_result: PolicyCheckpointResult) -> bool:
    """Return True iff `checkpoint_result` establishes a post-commit DNS expiry downgrade."""
    return (
        checkpoint_result.outcome is PolicyOutcome.INDETERMINATE
        and checkpoint_result.snapshot_id is not None
        and (
            PolicyReasonCode.DNS_PIN_EXPIRED in checkpoint_result.reason_codes
            or checkpoint_result.dns_status is DNSValidationStatus.EXPIRED
        )
    )


@dataclass(frozen=True, slots=True)
class ExecutionPreparationResult:
    """Immutable result of `ExecutionService.prepare_execution()`."""

    checkpoint_result: PolicyCheckpointResult
    execution: AssessmentExecutionRecord | None
    queued_for_future_worker: bool
    allows_runtime_launch: bool = False

    def __post_init__(self) -> None:
        if self.allows_runtime_launch is not False:
            raise ValidationAppError(
                "ExecutionPreparationResult never authorizes runtime launch "
                "(allows_runtime_launch must remain False)."
            )
        if self.checkpoint_result.allows_execution is not False:
            raise ValidationAppError(
                "Checkpoint result in ExecutionPreparationResult must keep allows_execution=False."
            )
        if self.checkpoint_result.checkpoint is not PolicyCheckpoint.PRE_EXECUTION:
            raise ValidationAppError(
                "ExecutionPreparationResult requires a PRE_EXECUTION (Checkpoint B) result."
            )

        if self.execution is None:
            if self.checkpoint_result.outcome is PolicyOutcome.ALLOW:
                raise ValidationAppError(
                    "execution=None cannot be paired with a final Checkpoint B ALLOW outcome."
                )
        else:
            if self.execution.allows_execution is not False:
                raise ValidationAppError(
                    "Execution record in ExecutionPreparationResult must keep "
                    "allows_execution=False."
                )
            if self.checkpoint_result.snapshot_id is None:
                raise ValidationAppError(
                    "Execution record requires a non-null Checkpoint B snapshot_id on "
                    "checkpoint_result."
                )
            if self.execution.checkpoint_b_snapshot_id != self.checkpoint_result.snapshot_id:
                raise ValidationAppError(
                    "Execution checkpoint_b_snapshot_id must match checkpoint_result.snapshot_id."
                )
            if self.execution.engagement_id != self.checkpoint_result.engagement_id:
                raise ValidationAppError(
                    "Execution engagement_id must match checkpoint_result.engagement_id."
                )
            if self.execution.target_id != self.checkpoint_result.target_id:
                raise ValidationAppError(
                    "Execution target_id must match checkpoint_result.target_id."
                )
            if (
                self.checkpoint_result.assessment_id is not None
                and self.execution.assessment_id != self.checkpoint_result.assessment_id
            ):
                raise ValidationAppError(
                    "Execution assessment_id must match checkpoint_result.assessment_id."
                )

            if self.execution.status is ExecutionStatus.QUEUED:
                if (
                    self.checkpoint_result.outcome is not PolicyOutcome.ALLOW
                    or self.execution.checkpoint_b_outcome is not PolicyOutcome.ALLOW
                ):
                    raise ValidationAppError(
                        "QUEUED execution requires both final and persisted Checkpoint B "
                        "outcomes to be ALLOW."
                    )
            elif self.execution.status is ExecutionStatus.POLICY_BLOCKED:
                if self.checkpoint_result.outcome is PolicyOutcome.ALLOW:
                    raise ValidationAppError(
                        "POLICY_BLOCKED execution cannot be paired with Checkpoint B ALLOW."
                    )
                if self.execution.checkpoint_b_outcome is not self.checkpoint_result.outcome:
                    raise ValidationAppError(
                        "POLICY_BLOCKED execution checkpoint_b_outcome must match "
                        "checkpoint_result.outcome."
                    )
            elif self.execution.status in (ExecutionStatus.FAILED, ExecutionStatus.CANCELLED):
                # Explicitly supported post-commit DNS expiry reconciliation (or concurrent
                # cancellation observed during post-commit expiry reconciliation).
                if not (
                    self.execution.checkpoint_b_outcome is PolicyOutcome.ALLOW
                    and _is_post_commit_expiry_result(self.checkpoint_result)
                ):
                    raise ValidationAppError(
                        f"Execution in status '{self.execution.status.value}' is only valid "
                        "in ExecutionPreparationResult for post-commit DNS expiry reconciliation."
                    )
            else:
                raise ValidationAppError(
                    f"Unsupported execution status '{self.execution.status.value}' in "
                    "ExecutionPreparationResult."
                )

        expected_queued = (
            self.execution is not None
            and self.execution.status is ExecutionStatus.QUEUED
            and self.checkpoint_result.outcome is PolicyOutcome.ALLOW
        )
        if self.queued_for_future_worker is not expected_queued:
            raise ValidationAppError(
                "queued_for_future_worker must be True iff execution is QUEUED and "
                "final Checkpoint B outcome is ALLOW."
            )
