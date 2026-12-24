"""Pure domain models, statuses, and fail-closed state machine for Executions (Phase 3D.1).

Phase 3D.1 boundaries:
- Pure domain models with zero database, Docker, subprocess, network, or framework coupling.
- Every `AssessmentExecutionRecord` models a single execution attempt belonging to one
  persisted `AssessmentRecord`, preserving both Checkpoint A and Checkpoint B provenance.
- `allows_execution` remains unconditionally `False` throughout Phase 3D.1 (persistence
  foundation only; no execution is enabled or dispatched).

Status distinction:
- `POLICY_BLOCKED`: Persisted Checkpoint B `DENY` or `INDETERMINATE` refusal. The attempt
  was never queued, never claimed by a worker, and never started a container.
- `FAILED`: Runtime, preparation, cleanup, or crash-recovery failure of an attempt that
  passed Checkpoint B (`ALLOW`) and entered the execution lifecycle.
- No automatic retry transitions exist. A retry is a new `AssessmentExecutionRecord` with
  a new UUID, incremented `attempt_number`, and fresh Checkpoint B evaluation in a later phase.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Protocol
from uuid import UUID

from app.core.exceptions import ConflictError, ValidationAppError
from app.domain.execution_classification import (
    ExecutionClass,
    RecordedNetworkMode,
    require_consistent_classification,
)
from app.domain.policy import PolicyOutcome, PolicyReasonCode

MAX_TOOL_ID_LEN = 128
MAX_TOOL_VERSION_LEN = 64
MAX_IMAGE_DIGEST_LEN = 128
MAX_RUNTIME_ID_LEN = 128
MAX_CANCELLATION_REASON_LEN = 512
MAX_VERIFIER_ID_LEN = 128
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 1800
DEFAULT_TIMEOUT_SECONDS = 300

_TOOL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class ExecutionStatus(StrEnum):
    """Lifecycle statuses for an `AssessmentExecution` attempt (Phase 3D.1)."""

    POLICY_BLOCKED = "policy_blocked"
    QUEUED = "queued"
    PREPARING = "preparing"
    RUNNING = "running"
    CANCELLING = "cancelling"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMED_OUT = "timed_out"


class CleanupStatus(StrEnum):
    """Tracked container/network/workspace cleanup verification state."""

    NOT_STARTED = "not_started"
    PENDING = "pending"
    VERIFIED = "verified"
    FAILED = "failed"


ACTIVE_EXECUTION_STATUSES: frozenset[ExecutionStatus] = frozenset(
    {
        ExecutionStatus.QUEUED,
        ExecutionStatus.PREPARING,
        ExecutionStatus.RUNNING,
        ExecutionStatus.CANCELLING,
    }
)

TERMINAL_EXECUTION_STATUSES: frozenset[ExecutionStatus] = frozenset(
    {
        ExecutionStatus.POLICY_BLOCKED,
        ExecutionStatus.COMPLETED,
        ExecutionStatus.FAILED,
        ExecutionStatus.CANCELLED,
        ExecutionStatus.TIMED_OUT,
    }
)

ALLOWED_EXECUTION_TRANSITIONS: Mapping[ExecutionStatus, frozenset[ExecutionStatus]] = (
    MappingProxyType(
        {
            ExecutionStatus.POLICY_BLOCKED: frozenset(),
            ExecutionStatus.QUEUED: frozenset(
                {
                    ExecutionStatus.PREPARING,
                    ExecutionStatus.CANCELLED,
                    ExecutionStatus.FAILED,
                }
            ),
            ExecutionStatus.PREPARING: frozenset(
                {
                    ExecutionStatus.RUNNING,
                    ExecutionStatus.CANCELLING,
                    ExecutionStatus.FAILED,
                    ExecutionStatus.TIMED_OUT,
                }
            ),
            ExecutionStatus.RUNNING: frozenset(
                {
                    ExecutionStatus.COMPLETED,
                    ExecutionStatus.CANCELLING,
                    ExecutionStatus.FAILED,
                    ExecutionStatus.TIMED_OUT,
                }
            ),
            ExecutionStatus.CANCELLING: frozenset(
                {
                    ExecutionStatus.CANCELLED,
                    ExecutionStatus.FAILED,
                }
            ),
            ExecutionStatus.COMPLETED: frozenset(),
            ExecutionStatus.FAILED: frozenset(),
            ExecutionStatus.CANCELLED: frozenset(),
            ExecutionStatus.TIMED_OUT: frozenset(),
        }
    )
)


def validate_execution_transition(
    current_status: ExecutionStatus,
    target_status: ExecutionStatus,
) -> None:
    """Enforce the fail-closed execution state machine.

    Terminal states are strictly immutable and reject all further transitions.
    Automatic retry transitions are prohibited.
    """
    if current_status in TERMINAL_EXECUTION_STATUSES:
        raise ConflictError(
            f"Execution in terminal status '{current_status.value}' cannot transition to "
            f"'{target_status.value}'."
        )
    allowed = ALLOWED_EXECUTION_TRANSITIONS.get(current_status, frozenset())
    if target_status not in allowed:
        raise ConflictError(
            f"Execution transition from '{current_status.value}' to '{target_status.value}' "
            "is not permitted."
        )


def _require_canonical_uuid(value: str, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationAppError(f"Execution {field_name} must be a canonical UUID string.")
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise ValidationAppError(
            f"Execution {field_name} must be a canonical UUID string."
        ) from exc
    if str(parsed) != value:
        raise ValidationAppError(f"Execution {field_name} must be a lowercase canonical UUID.")
    return value


def _require_tz_aware(value: datetime, *, field_name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValidationAppError(f"Execution {field_name} must be a timezone-aware datetime.")
    return value


def _require_positive_int(value: int, *, field_name: str, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValidationAppError(f"Execution {field_name} must be an integer >= {minimum}.")
    return value


def _validate_optional_runtime_id(value: str | None, *, field_name: str) -> None:
    if value is None:
        return
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValidationAppError(
            f"Execution {field_name} must be a non-blank string without surrounding whitespace."
        )
    if len(value) > MAX_RUNTIME_ID_LEN:
        raise ValidationAppError(
            f"Execution {field_name} must not exceed {MAX_RUNTIME_ID_LEN} characters."
        )


def _validate_tool_config(config: Mapping[str, Any]) -> None:
    if not isinstance(config, Mapping):
        raise ValidationAppError("Execution tool_config must be a JSON object mapping.")
    try:
        json.dumps(dict(config), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValidationAppError(
            "Execution tool_config must be finite, JSON-serializable data."
        ) from exc


@dataclass(frozen=True, slots=True)
class AssessmentExecutionRecord:
    """Immutable domain representation of a single Assessment Execution attempt."""

    id: str
    assessment_id: str
    engagement_id: str
    target_id: str
    attempt_number: int
    checkpoint_a_snapshot_id: str
    checkpoint_b_snapshot_id: str
    checkpoint_b_outcome: PolicyOutcome
    checkpoint_b_reason_codes: tuple[PolicyReasonCode, ...]
    tool_id: str
    tool_version: str
    tool_image_digest: str | None
    tool_config: Mapping[str, Any]
    status: ExecutionStatus
    cleanup_status: CleanupStatus
    timeout_seconds: int
    created_at: datetime
    updated_at: datetime
    allows_execution: bool = False
    worker_id: str | None = None
    container_id: str | None = None
    network_id: str | None = None
    exit_code: int | None = None
    cancellation_requested_at: datetime | None = None
    cancellation_reason: str | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    heartbeat_at: datetime | None = None
    run_id: str | None = None
    tool_slot_index: int | None = None
    tool_profile_id: str | None = None
    tool_environment_id: str | None = None
    tool_commit_sha: str | None = None
    llm_provider_id: str | None = None
    llm_model_id: str | None = None
    runtime_kind: str | None = None
    daemon_id: str | None = None
    # ADR-020: derived from the closed adapter registry; legacy rows are unclassified/unrecorded.
    execution_class: ExecutionClass = ExecutionClass.UNCLASSIFIED
    network_mode: RecordedNetworkMode = RecordedNetworkMode.UNRECORDED

    def __post_init__(self) -> None:
        require_consistent_classification(self.execution_class, self.network_mode)
        # 1. Canonical UUID provenance validation
        _require_canonical_uuid(self.id, field_name="id")
        _require_canonical_uuid(self.assessment_id, field_name="assessment_id")
        if self.run_id is not None:
            _require_canonical_uuid(self.run_id, field_name="run_id")
            if (
                isinstance(self.tool_slot_index, bool)
                or not isinstance(self.tool_slot_index, int)
                or self.tool_slot_index < 0
            ):
                raise ValidationAppError(
                    "Execution tool_slot_index must be a non-negative integer when run_id is set."
                )
        elif self.tool_slot_index is not None:
            raise ValidationAppError("Execution tool_slot_index requires run_id to be set.")
        for opt_uuid_field in ("tool_profile_id", "tool_environment_id", "llm_provider_id"):
            opt_val = getattr(self, opt_uuid_field)
            if opt_val is not None:
                _require_canonical_uuid(opt_val, field_name=opt_uuid_field)
        _require_canonical_uuid(self.engagement_id, field_name="engagement_id")
        _require_canonical_uuid(self.target_id, field_name="target_id")
        _require_canonical_uuid(
            self.checkpoint_a_snapshot_id,
            field_name="checkpoint_a_snapshot_id",
        )
        _require_canonical_uuid(
            self.checkpoint_b_snapshot_id,
            field_name="checkpoint_b_snapshot_id",
        )

        # 2. Hard Phase 3D.1 non-execution invariant
        if self.allows_execution is not False:
            raise ValidationAppError(
                "Phase 3D.1 execution records never authorize execution "
                "(allows_execution must remain False)."
            )

        # 3. Attempt number & timeout validation
        _require_positive_int(self.attempt_number, field_name="attempt_number", minimum=1)
        _require_positive_int(
            self.timeout_seconds,
            field_name="timeout_seconds",
            minimum=MIN_TIMEOUT_SECONDS,
        )
        if self.timeout_seconds > MAX_TIMEOUT_SECONDS:
            raise ValidationAppError(
                f"Execution timeout_seconds must not exceed {MAX_TIMEOUT_SECONDS} seconds."
            )

        # 4. Tool identity, digest, and config validation
        if not isinstance(self.tool_id, str) or not _TOOL_ID_RE.match(self.tool_id):
            raise ValidationAppError(
                "Execution tool_id must be a lowercase alphanumeric/._- identifier "
                f"(1..{MAX_TOOL_ID_LEN} chars)."
            )
        if (
            not isinstance(self.tool_version, str)
            or not self.tool_version.strip()
            or self.tool_version != self.tool_version.strip()
            or len(self.tool_version) > MAX_TOOL_VERSION_LEN
        ):
            raise ValidationAppError(
                "Execution tool_version must be a non-blank string "
                f"(<= {MAX_TOOL_VERSION_LEN} chars)."
            )
        if self.tool_image_digest is not None:
            if not isinstance(self.tool_image_digest, str) or not _IMAGE_DIGEST_RE.match(
                self.tool_image_digest
            ):
                raise ValidationAppError(
                    "Execution tool_image_digest must match 'sha256:<64 lowercase hex chars>'."
                )
        _validate_tool_config(self.tool_config)

        # 5. Checkpoint B reason codes and enum types
        if not isinstance(self.status, ExecutionStatus):
            raise ValidationAppError("Execution status must be an ExecutionStatus enum value.")
        if not isinstance(self.cleanup_status, CleanupStatus):
            raise ValidationAppError("Execution cleanup_status must be a CleanupStatus enum value.")
        if not isinstance(self.checkpoint_b_outcome, PolicyOutcome):
            raise ValidationAppError(
                "Execution checkpoint_b_outcome must be a PolicyOutcome enum value."
            )
        if not self.checkpoint_b_reason_codes:
            raise ValidationAppError("Execution must record at least one Checkpoint B reason code.")

        # 6. Runtime metadata & exit code validation
        _validate_optional_runtime_id(self.worker_id, field_name="worker_id")
        _validate_optional_runtime_id(self.container_id, field_name="container_id")
        _validate_optional_runtime_id(self.network_id, field_name="network_id")
        if self.exit_code is not None and (
            isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int)
        ):
            raise ValidationAppError("Execution exit_code must be an integer when present.")
        if self.cancellation_reason is not None:
            if (
                not isinstance(self.cancellation_reason, str)
                or not self.cancellation_reason.strip()
                or len(self.cancellation_reason) > MAX_CANCELLATION_REASON_LEN
            ):
                raise ValidationAppError(
                    "Execution cancellation_reason must be non-blank and "
                    f"<= {MAX_CANCELLATION_REASON_LEN} characters."
                )

        # 7. Timestamp validation (all must be timezone-aware)
        _require_tz_aware(self.created_at, field_name="created_at")
        _require_tz_aware(self.updated_at, field_name="updated_at")
        if self.started_at is not None:
            _require_tz_aware(self.started_at, field_name="started_at")
        if self.finished_at is not None:
            _require_tz_aware(self.finished_at, field_name="finished_at")
        if self.heartbeat_at is not None:
            _require_tz_aware(self.heartbeat_at, field_name="heartbeat_at")
        if self.cancellation_requested_at is not None:
            _require_tz_aware(
                self.cancellation_requested_at,
                field_name="cancellation_requested_at",
            )
        if (
            self.started_at is not None
            and self.finished_at is not None
            and self.finished_at < self.started_at
        ):
            raise ValidationAppError("Execution finished_at must not precede started_at.")

        # 8. Cross-field status / Checkpoint B outcome / runtime consistency
        if self.status is ExecutionStatus.POLICY_BLOCKED:
            if self.checkpoint_b_outcome not in (PolicyOutcome.DENY, PolicyOutcome.INDETERMINATE):
                raise ValidationAppError(
                    "POLICY_BLOCKED execution requires Checkpoint B DENY or INDETERMINATE outcome."
                )
            if self.cleanup_status is not CleanupStatus.NOT_STARTED:
                raise ValidationAppError(
                    "POLICY_BLOCKED execution must have cleanup_status='not_started'."
                )
            if any(
                val is not None
                for val in (
                    self.worker_id,
                    self.container_id,
                    self.network_id,
                    self.exit_code,
                    self.started_at,
                    self.heartbeat_at,
                    self.cancellation_requested_at,
                    self.cancellation_reason,
                )
            ):
                raise ValidationAppError(
                    "POLICY_BLOCKED execution must not contain runtime or cancellation metadata."
                )
        else:
            if self.checkpoint_b_outcome is not PolicyOutcome.ALLOW:
                raise ValidationAppError(
                    f"Execution status '{self.status.value}' requires Checkpoint B ALLOW outcome."
                )

        if self.status is ExecutionStatus.QUEUED:
            if self.cleanup_status is not CleanupStatus.NOT_STARTED:
                raise ValidationAppError("QUEUED execution must have cleanup_status='not_started'.")
            if any(
                val is not None
                for val in (
                    self.container_id,
                    self.network_id,
                    self.exit_code,
                    self.started_at,
                    self.finished_at,
                    self.cancellation_requested_at,
                    self.cancellation_reason,
                )
            ):
                raise ValidationAppError(
                    "QUEUED execution must not have started, finished, container, "
                    "or cancellation metadata."
                )
        elif self.status in (ExecutionStatus.PREPARING, ExecutionStatus.RUNNING):
            if self.exit_code is not None:
                raise ValidationAppError(
                    f"Active execution status '{self.status.value}' must not have exit_code."
                )
            if self.cleanup_status is CleanupStatus.VERIFIED:
                raise ValidationAppError(
                    f"Active execution status '{self.status.value}' cannot have "
                    "cleanup_status='verified'."
                )
            if self.cancellation_requested_at is not None or self.cancellation_reason is not None:
                raise ValidationAppError(
                    f"Execution status '{self.status.value}' must not have "
                    "cancellation-request metadata."
                )
            if self.finished_at is not None:
                raise ValidationAppError(
                    f"Active execution status '{self.status.value}' must not have finished_at."
                )
        elif self.status is ExecutionStatus.CANCELLING:
            if self.exit_code is not None:
                raise ValidationAppError("CANCELLING execution must not have exit_code.")
            if self.cleanup_status is CleanupStatus.VERIFIED:
                raise ValidationAppError(
                    "CANCELLING execution cannot have cleanup_status='verified'."
                )
            if self.cancellation_requested_at is None:
                raise ValidationAppError(
                    "CANCELLING execution requires cancellation_requested_at timestamp."
                )
            if self.finished_at is not None:
                raise ValidationAppError("CANCELLING execution must not have finished_at.")
        elif self.status is ExecutionStatus.COMPLETED:
            if self.finished_at is None:
                raise ValidationAppError(
                    "Terminal execution status 'completed' requires finished_at."
                )
            if self.cancellation_requested_at is not None or self.cancellation_reason is not None:
                raise ValidationAppError(
                    "COMPLETED execution must not have cancellation-request metadata."
                )
        elif self.status in (
            ExecutionStatus.FAILED,
            ExecutionStatus.TIMED_OUT,
        ):
            if self.finished_at is None:
                raise ValidationAppError(
                    f"Terminal execution status '{self.status.value}' requires finished_at."
                )
        elif self.status is ExecutionStatus.CANCELLED:
            if self.cancellation_requested_at is None or self.finished_at is None:
                raise ValidationAppError(
                    "CANCELLED execution requires both cancellation_requested_at and finished_at."
                )


@dataclass(frozen=True, slots=True)
class CleanupVerificationReceipt:
    """Immutable cleanup-verification evidence produced by a trusted `CleanupVerifier`.

    Trust boundary:
    - Callers of `ExecutionService.complete_cancellation()` cannot supply a bare
      `CleanupStatus.VERIFIED` or pass a caller-constructed receipt.
    - Only an injected `CleanupVerifier` collaborator produces this receipt for the
      exact `AssessmentExecutionRecord` loaded by `ExecutionService`.
    """

    execution_id: str
    cleanup_status: CleanupStatus
    verified_at: datetime
    verifier_id: str
    summary: str | None = None

    def __post_init__(self) -> None:
        _require_canonical_uuid(self.execution_id, field_name="execution_id")
        if self.cleanup_status not in (CleanupStatus.VERIFIED, CleanupStatus.FAILED):
            raise ValidationAppError(
                "CleanupVerificationReceipt cleanup_status must be 'verified' or 'failed'."
            )
        _require_tz_aware(self.verified_at, field_name="verified_at")
        if (
            not isinstance(self.verifier_id, str)
            or not self.verifier_id.strip()
            or self.verifier_id != self.verifier_id.strip()
            or len(self.verifier_id) > MAX_VERIFIER_ID_LEN
        ):
            raise ValidationAppError(
                "CleanupVerificationReceipt verifier_id must be a non-blank string "
                f"(<= {MAX_VERIFIER_ID_LEN} chars)."
            )
        if self.summary is not None and (
            not isinstance(self.summary, str)
            or not self.summary.strip()
            or len(self.summary) > MAX_CANCELLATION_REASON_LEN
        ):
            raise ValidationAppError(
                "CleanupVerificationReceipt summary must be non-blank and "
                f"<= {MAX_CANCELLATION_REASON_LEN} characters."
            )


class CleanupVerifier(Protocol):
    """Trusted collaborator protocol that independently verifies runtime cleanup."""

    async def verify_cleanup(
        self,
        execution: AssessmentExecutionRecord,
    ) -> CleanupVerificationReceipt: ...
