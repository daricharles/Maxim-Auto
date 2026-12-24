"""Assessment domain models, statuses, and fail-closed state machine (Phase 3C.1).

Phase 3C.1 boundaries:
- Pure domain models with zero database, HTTP, DNS, Docker, or framework coupling.
- An Assessment represents one policy-gated request to assess exactly one registered
  target within one engagement.
- `allows_execution` is permanently `False` throughout Phase 3C.
- No execution states (`RUNNING`, `STOPPING`, `COMPLETED`, `FAILED`) exist in Phase 3C.1.
- Permitted operator transition: `POLICY_VERIFIED -> CANCELLED`.
- Permitted system expiry reconciliation: `POLICY_VERIFIED -> POLICY_INDETERMINATE`.
- Terminal states (`POLICY_DENIED`, `POLICY_INDETERMINATE`, `CANCELLED`) are immutable.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from uuid import UUID

from app.core.exceptions import ConflictError, ValidationAppError
from app.domain.policy import PolicyOutcome, PolicyReasonCode

MAX_ASSESSMENT_NAME_LEN = 256
MAX_ASSESSMENT_DESCRIPTION_LEN = 2000
MAX_CANCELLATION_REASON_LEN = 512


class AssessmentStatus(StrEnum):
    """Phase 3C.1 assessment lifecycle statuses (non-executing)."""

    POLICY_VERIFIED = "policy_verified"
    POLICY_DENIED = "policy_denied"
    POLICY_INDETERMINATE = "policy_indeterminate"
    CANCELLED = "cancelled"


TERMINAL_ASSESSMENT_STATUSES: frozenset[AssessmentStatus] = frozenset(
    {
        AssessmentStatus.POLICY_DENIED,
        AssessmentStatus.POLICY_INDETERMINATE,
        AssessmentStatus.CANCELLED,
    }
)


def _require_canonical_uuid(value: str, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationAppError(f"Assessment {field_name} must be a canonical UUID string.")
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise ValidationAppError(
            f"Assessment {field_name} must be a canonical UUID string."
        ) from exc
    if str(parsed) != value:
        raise ValidationAppError(f"Assessment {field_name} must be lowercase canonical UUID.")
    return value


def _require_tz_aware(value: datetime, *, field_name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValidationAppError(f"Assessment {field_name} must be a timezone-aware datetime.")
    return value


def map_checkpoint_a_outcome_to_status(outcome: PolicyOutcome) -> AssessmentStatus:
    """Deterministically map Checkpoint A `PolicyOutcome` to initial `AssessmentStatus`."""
    if outcome is PolicyOutcome.ALLOW:
        return AssessmentStatus.POLICY_VERIFIED
    if outcome is PolicyOutcome.DENY:
        return AssessmentStatus.POLICY_DENIED
    if outcome is PolicyOutcome.INDETERMINATE:
        return AssessmentStatus.POLICY_INDETERMINATE
    raise ValidationAppError(f"Unsupported Checkpoint A outcome: {outcome!r}")


def validate_assessment_transition(
    current_status: AssessmentStatus,
    target_status: AssessmentStatus,
    *,
    allow_expiry_reconciliation: bool = False,
) -> None:
    """Enforce the Phase 3C.1 fail-closed assessment state machine.

    - Operator transitions: `POLICY_VERIFIED -> CANCELLED` only.
    - System post-commit DNS expiry reconciliation: `POLICY_VERIFIED -> POLICY_INDETERMINATE`
      when `allow_expiry_reconciliation=True`.
    - All terminal states (`POLICY_DENIED`, `POLICY_INDETERMINATE`, `CANCELLED`) are immutable.
    """
    if current_status in TERMINAL_ASSESSMENT_STATUSES:
        raise ConflictError(
            f"Assessment in terminal status '{current_status.value}' cannot transition to "
            f"'{target_status.value}'."
        )
    if current_status is AssessmentStatus.POLICY_VERIFIED:
        if target_status is AssessmentStatus.CANCELLED:
            return
        if allow_expiry_reconciliation and target_status is AssessmentStatus.POLICY_INDETERMINATE:
            return
    raise ConflictError(
        f"Transition from '{current_status.value}' to '{target_status.value}' is not permitted."
    )


@dataclass(frozen=True, slots=True)
class AssessmentRecord:
    """Immutable domain representation of a policy-gated security assessment request."""

    id: str
    engagement_id: str
    target_id: str
    name: str
    description: str | None
    status: AssessmentStatus
    checkpoint_a_outcome: PolicyOutcome
    checkpoint_a_reason_codes: tuple[PolicyReasonCode, ...]
    checkpoint_a_snapshot_id: str | None
    allows_execution: bool
    created_at: datetime
    updated_at: datetime
    cancelled_at: datetime | None = None
    cancellation_reason: str | None = None
    deleted_at: datetime | None = None

    @property
    def is_deleted(self) -> bool:
        return self.deleted_at is not None

    def __post_init__(self) -> None:
        _require_canonical_uuid(self.id, field_name="id")
        _require_canonical_uuid(self.engagement_id, field_name="engagement_id")
        _require_canonical_uuid(self.target_id, field_name="target_id")
        if self.checkpoint_a_snapshot_id is not None:
            _require_canonical_uuid(
                self.checkpoint_a_snapshot_id,
                field_name="checkpoint_a_snapshot_id",
            )

        if not isinstance(self.name, str) or not self.name.strip():
            raise ValidationAppError("Assessment name must be a non-empty string.")
        if len(self.name) > MAX_ASSESSMENT_NAME_LEN:
            raise ValidationAppError(
                f"Assessment name must not exceed {MAX_ASSESSMENT_NAME_LEN} characters."
            )
        if self.description is not None and len(self.description) > MAX_ASSESSMENT_DESCRIPTION_LEN:
            raise ValidationAppError(
                f"Assessment description must not exceed {MAX_ASSESSMENT_DESCRIPTION_LEN} chars."
            )

        if self.allows_execution is not False:
            raise ValidationAppError(
                "Phase 3C.1 assessments never authorize execution "
                "(allows_execution must remain False)."
            )

        if not self.checkpoint_a_reason_codes:
            raise ValidationAppError(
                "Assessment must record at least one Checkpoint A reason code."
            )

        _require_tz_aware(self.created_at, field_name="created_at")
        _require_tz_aware(self.updated_at, field_name="updated_at")
        if self.deleted_at is not None:
            _require_tz_aware(self.deleted_at, field_name="deleted_at")

        if self.status is AssessmentStatus.POLICY_VERIFIED:
            if self.checkpoint_a_outcome is not PolicyOutcome.ALLOW:
                raise ValidationAppError(
                    "POLICY_VERIFIED assessment requires Checkpoint A ALLOW outcome."
                )
            if self.checkpoint_a_snapshot_id is None:
                raise ValidationAppError(
                    "POLICY_VERIFIED assessment requires a persisted Checkpoint A snapshot."
                )
            if self.cancelled_at is not None or self.cancellation_reason is not None:
                raise ValidationAppError(
                    "POLICY_VERIFIED assessment must not have cancellation metadata."
                )
        elif self.status is AssessmentStatus.POLICY_DENIED:
            if self.checkpoint_a_outcome is not PolicyOutcome.DENY:
                raise ValidationAppError(
                    "POLICY_DENIED assessment requires Checkpoint A DENY outcome."
                )
            if self.cancelled_at is not None or self.cancellation_reason is not None:
                raise ValidationAppError(
                    "POLICY_DENIED assessment must not have cancellation metadata."
                )
        elif self.status is AssessmentStatus.POLICY_INDETERMINATE:
            if self.checkpoint_a_outcome is not PolicyOutcome.INDETERMINATE:
                raise ValidationAppError(
                    "POLICY_INDETERMINATE assessment requires Checkpoint A INDETERMINATE outcome."
                )
            if self.cancelled_at is not None or self.cancellation_reason is not None:
                raise ValidationAppError(
                    "POLICY_INDETERMINATE assessment must not have cancellation metadata."
                )
        elif self.status is AssessmentStatus.CANCELLED:
            if self.checkpoint_a_outcome is not PolicyOutcome.ALLOW:
                raise ValidationAppError(
                    "CANCELLED assessment must originate from a POLICY_VERIFIED (ALLOW) record."
                )
            if self.checkpoint_a_snapshot_id is None:
                raise ValidationAppError(
                    "CANCELLED assessment requires its originating Checkpoint A snapshot."
                )
            if self.cancelled_at is None:
                raise ValidationAppError("CANCELLED assessment requires cancelled_at timestamp.")
            _require_tz_aware(self.cancelled_at, field_name="cancelled_at")
            if (
                self.cancellation_reason is not None
                and len(self.cancellation_reason) > MAX_CANCELLATION_REASON_LEN
            ):
                raise ValidationAppError(
                    f"Cancellation reason must not exceed {MAX_CANCELLATION_REASON_LEN} chars."
                )
