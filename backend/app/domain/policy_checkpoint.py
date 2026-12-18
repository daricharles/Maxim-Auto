"""Pure domain models and deterministic composition logic for Policy Checkpoints A & B.

Phase 3B.5.2:
- Zero database, DNS, HTTP, Docker, or framework dependencies.
- Reuses `PolicyCheckpoint` (`ASSESSMENT_CREATE`, `PRE_EXECUTION`), `PolicyOutcome`
  (`ALLOW`, `DENY`, `INDETERMINATE`), and `PolicyReasonCode`.
- Hard invariant: `allows_execution` is ALWAYS `False` throughout Phase 3B.5.2.
  A checkpoint `ALLOW` signifies only that all required policy checks passed for this
  checkpoint; it never authorizes tool execution.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from app.core.exceptions import ValidationAppError
from app.domain.dns_policy import DNSValidationResult, DNSValidationStatus
from app.domain.policy import (
    PolicyCheckpoint,
    PolicyDecision,
    PolicyOutcome,
    PolicyReasonCode,
)
from app.domain.policy_snapshot import (
    SnapshotVerificationResult,
    SnapshotVerificationStatus,
)

SUPPORTED_CHECKPOINTS: frozenset[PolicyCheckpoint] = frozenset(
    {PolicyCheckpoint.ASSESSMENT_CREATE, PolicyCheckpoint.PRE_EXECUTION}
)


@dataclass(frozen=True, slots=True)
class PolicyCheckpointResult:
    """Immutable, fail-closed result of Checkpoint A or Checkpoint B evaluation."""

    checkpoint: PolicyCheckpoint
    outcome: PolicyOutcome
    engagement_id: str
    target_id: str
    assessment_id: str | None
    snapshot_id: str | None
    parent_snapshot_id: str | None
    reason_codes: tuple[PolicyReasonCode, ...]
    explanation: str
    evaluated_at: datetime
    policy_engine_version: str
    scope_matcher_version: str | None
    address_classifier_version: str | None
    dns_policy_version: str | None
    resolver_version: str | None
    dns_status: DNSValidationStatus | None
    dns_verified: bool
    allows_execution: bool = False
    checkpoint_a_verification_status: SnapshotVerificationStatus | None = None

    def __post_init__(self) -> None:
        if self.checkpoint not in SUPPORTED_CHECKPOINTS:
            raise ValidationAppError(
                f"Unsupported policy checkpoint '{self.checkpoint.value}' for Phase 3B.5.2."
            )
        if self.allows_execution:
            raise ValidationAppError(
                "Phase 3B.5.2 policy checkpoints never authorize execution "
                "(allows_execution must remain False)."
            )
        if not isinstance(self.evaluated_at, datetime) or self.evaluated_at.tzinfo is None:
            raise ValidationAppError("Checkpoint evaluated_at must be a timezone-aware datetime.")
        if not self.reason_codes:
            raise ValidationAppError("Checkpoint result must include at least one reason code.")


def compose_checkpoint_outcome(
    *,
    checkpoint: PolicyCheckpoint,
    offline_decision: PolicyDecision,
    requires_dns: bool,
    dns_result: DNSValidationResult | None,
    checkpoint_a_verification: SnapshotVerificationResult | None = None,
    target_drift_detected: bool = False,
) -> tuple[PolicyOutcome, tuple[PolicyReasonCode, ...], str, bool]:
    """Deterministically compose Checkpoint A or B outcome from verified inputs.

    Returns `(outcome, reason_codes, explanation, dns_verified)`.
    Always fails closed on missing, stale, contradictory, or ambiguous inputs.
    """
    if checkpoint not in SUPPORTED_CHECKPOINTS:
        return (
            PolicyOutcome.DENY,
            (PolicyReasonCode.POLICY_INPUT_INVALID,),
            f"Unsupported checkpoint '{checkpoint.value}'.",
            False,
        )

    # 1. Checkpoint B requires a verified, current Checkpoint A snapshot and zero target drift
    if checkpoint is PolicyCheckpoint.PRE_EXECUTION:
        if checkpoint_a_verification is None:
            return (
                PolicyOutcome.DENY,
                (PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_MISSING,),
                "Checkpoint A snapshot is missing; Checkpoint B cannot proceed.",
                False,
            )
        if checkpoint_a_verification.status is SnapshotVerificationStatus.STALE_POLICY_VERSION:
            return (
                PolicyOutcome.DENY,
                (PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_STALE,),
                "Checkpoint A snapshot was captured under an older schema or policy version.",
                False,
            )
        if (
            checkpoint_a_verification.status is not SnapshotVerificationStatus.VALID
            or not checkpoint_a_verification.is_current_policy_version
        ):
            return (
                PolicyOutcome.DENY,
                (PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_INVALID,),
                "Checkpoint A snapshot failed integrity or schema verification.",
                False,
            )
        if target_drift_detected:
            return (
                PolicyOutcome.DENY,
                (PolicyReasonCode.CHECKPOINT_TARGET_DRIFT,),
                "Target definition has drifted since Checkpoint A snapshot capture.",
                False,
            )

    # 2. Offline engagement, authorization, scope, and IP-tier checks
    if offline_decision.outcome is PolicyOutcome.DENY:
        return (
            PolicyOutcome.DENY,
            offline_decision.reason_codes,
            offline_decision.explanation,
            False,
        )

    if PolicyReasonCode.SCOPE_MATCHED_OFFLINE not in offline_decision.reason_codes:
        return (
            PolicyOutcome.INDETERMINATE,
            offline_decision.reason_codes or (PolicyReasonCode.POLICY_EVALUATION_ERROR,),
            "Offline policy evaluation did not establish explicit scope match.",
            False,
        )

    # 3. Hostname / hostname-based URL targets require fresh, valid DNS pinning
    if requires_dns:
        if dns_result is None:
            return (
                PolicyOutcome.INDETERMINATE,
                (PolicyReasonCode.DNS_VALIDATION_REQUIRED,),
                "Hostname target requires DNS validation before checkpoint can pass.",
                False,
            )
        if dns_result.status is DNSValidationStatus.FAILED_CLOSED:
            return (
                PolicyOutcome.INDETERMINATE,
                dns_result.reason_codes or (PolicyReasonCode.DNS_RESOLUTION_FAILED,),
                dns_result.explanation,
                False,
            )
        if dns_result.status is DNSValidationStatus.EXPIRED:
            return (
                PolicyOutcome.INDETERMINATE,
                dns_result.reason_codes or (PolicyReasonCode.DNS_PIN_EXPIRED,),
                dns_result.explanation,
                False,
            )
        if dns_result.status is DNSValidationStatus.INVALID:
            return (
                PolicyOutcome.DENY,
                dns_result.reason_codes or (PolicyReasonCode.DNS_RESOLUTION_FAILED,),
                dns_result.explanation,
                False,
            )
        if dns_result.status is DNSValidationStatus.VALID:
            if not dns_result.pinned_destinations:
                return (
                    PolicyOutcome.INDETERMINATE,
                    (PolicyReasonCode.DNS_EMPTY_RESPONSE,),
                    "DNS validation succeeded without pinned destinations; failing closed.",
                    False,
                )
            return (
                PolicyOutcome.ALLOW,
                (
                    PolicyReasonCode.SCOPE_MATCHED_OFFLINE,
                    PolicyReasonCode.DNS_VALIDATED_PINNED,
                    PolicyReasonCode.CHECKPOINT_EXECUTION_DISABLED,
                ),
                (
                    f"All policy and DNS checks passed for {checkpoint.value}; "
                    "execution remains disabled."
                ),
                True,
            )
        return (
            PolicyOutcome.INDETERMINATE,
            (PolicyReasonCode.POLICY_EVALUATION_ERROR,),
            "Unrecognized DNS validation status; failing closed.",
            False,
        )

    # 4. Offline-only targets (IP, CIDR, IP-literal URL)
    return (
        PolicyOutcome.ALLOW,
        (
            PolicyReasonCode.SCOPE_MATCHED_OFFLINE,
            PolicyReasonCode.CHECKPOINT_EXECUTION_DISABLED,
        ),
        (
            f"All offline policy and address-classification checks passed for "
            f"{checkpoint.value}; execution remains disabled."
        ),
        False,
    )
