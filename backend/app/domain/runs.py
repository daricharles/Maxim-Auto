"""Pure domain models and deterministic status aggregation for multi-tool AssessmentRuns (ADR-013).

Security invariants:
- An AssessmentRun orchestrates one or more independently policy-gated child executions
  under a single `POLICY_VERIFIED` Assessment.
- Default execution mode is `sequential` with `max_concurrency = 1`.
- Aggregate run status is derived deterministically from child execution states:
  a failed, timed-out, blocked, or cancelled child NEVER erases successful sibling results
  (`partial_success`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from uuid import UUID

from app.core.exceptions import ValidationAppError
from app.domain.execution_classification import ExecutionClass
from app.domain.executions import ACTIVE_EXECUTION_STATUSES, ExecutionStatus

MAX_RUN_TOOL_SLOTS = 8
MAX_CONTROLLED_CONCURRENCY = 2


class RunExecutionMode(StrEnum):
    """Supported multi-tool scheduling modes."""

    SEQUENTIAL = "sequential"
    CONTROLLED_PARALLEL = "controlled_parallel"


class RunStatus(StrEnum):
    """Aggregate lifecycle state of a parent AssessmentRun."""

    QUEUED = "queued"
    RUNNING = "running"
    CANCELLING = "cancelling"
    COMPLETED = "completed"
    PARTIAL_SUCCESS = "partial_success"
    FAILED = "failed"
    CANCELLED = "cancelled"


class RunPreparationState(StrEnum):
    """Persisted preparation phase for multi-tool run slot creation."""

    PREPARING = "preparing"
    READY = "ready"
    FAILED = "failed"
    CANCELLED = "cancelled"


ACTIVE_RUN_STATUSES: frozenset[RunStatus] = frozenset(
    {
        RunStatus.QUEUED,
        RunStatus.RUNNING,
        RunStatus.CANCELLING,
    }
)
TERMINAL_RUN_STATUSES: frozenset[RunStatus] = frozenset(
    {
        RunStatus.COMPLETED,
        RunStatus.PARTIAL_SUCCESS,
        RunStatus.FAILED,
        RunStatus.CANCELLED,
    }
)


def _require_uuid(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationAppError(f"{field_name} must be a canonical UUID string.")
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise ValidationAppError(f"{field_name} must be a canonical UUID string.") from exc
    if str(parsed) != value:
        raise ValidationAppError(f"{field_name} must be a lowercase canonical UUID.")
    return value


def _require_tz(value: datetime, field_name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValidationAppError(f"{field_name} must be a timezone-aware datetime.")
    return value.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class ToolSlotPlan:
    """Validated per-tool execution plan entry inside an AssessmentRun."""

    slot_index: int
    tool_id: str
    tool_version: str
    tool_config: Mapping[str, Any]
    timeout_seconds: int = 300
    tool_profile_id: str | None = None
    tool_environment_id: str | None = None
    tool_commit_sha: str | None = None
    llm_provider_id: str | None = None
    llm_model_id: str | None = None

    def __post_init__(self) -> None:
        if (
            isinstance(self.slot_index, bool)
            or not isinstance(self.slot_index, int)
            or self.slot_index < 0
            or self.slot_index >= MAX_RUN_TOOL_SLOTS
        ):
            raise ValidationAppError(
                f"slot_index must be an integer within [0, {MAX_RUN_TOOL_SLOTS - 1}]."
            )
        if not isinstance(self.tool_id, str) or not self.tool_id.strip():
            raise ValidationAppError("tool_id must be a non-empty string.")
        if not isinstance(self.tool_version, str) or not self.tool_version.strip():
            raise ValidationAppError("tool_version must be a non-empty string.")
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, int)
            or self.timeout_seconds < 1
            or self.timeout_seconds > 1800
        ):
            raise ValidationAppError("timeout_seconds must be within [1, 1800].")
        for opt_uuid_name in ("tool_profile_id", "tool_environment_id", "llm_provider_id"):
            val = getattr(self, opt_uuid_name)
            if val is not None:
                _require_uuid(val, opt_uuid_name)
        if not isinstance(self.tool_config, MappingProxyType):
            object.__setattr__(self, "tool_config", MappingProxyType(dict(self.tool_config)))

    def to_plan_dict(self) -> dict[str, Any]:
        return {
            "slot_index": self.slot_index,
            "tool_id": self.tool_id,
            "tool_version": self.tool_version,
            "tool_config": dict(self.tool_config),
            "timeout_seconds": self.timeout_seconds,
            "tool_profile_id": self.tool_profile_id,
            "tool_environment_id": self.tool_environment_id,
            "tool_commit_sha": self.tool_commit_sha,
            "llm_provider_id": self.llm_provider_id,
            "llm_model_id": self.llm_model_id,
        }


@dataclass(frozen=True, slots=True)
class AssessmentRunRecord:
    """Immutable parent orchestration record for a multi-tool assessment run."""

    id: str
    assessment_id: str
    engagement_id: str
    target_id: str
    execution_mode: RunExecutionMode
    max_concurrency: int
    status: RunStatus
    selected_tools: tuple[Mapping[str, Any], ...]
    total_children: int
    completed_children: int
    failed_children: int
    cancelled_children: int
    blocked_children: int
    cancellation_requested_at: datetime | None
    cancellation_reason: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    updated_at: datetime
    preparation_state: RunPreparationState = RunPreparationState.READY
    execution_class: ExecutionClass = ExecutionClass.UNCLASSIFIED

    def __post_init__(self) -> None:
        if not isinstance(self.execution_class, ExecutionClass):
            raise ValidationAppError("Run execution_class must be an ExecutionClass.")
        _require_uuid(self.id, "id")
        _require_uuid(self.assessment_id, "assessment_id")
        _require_uuid(self.engagement_id, "engagement_id")
        _require_uuid(self.target_id, "target_id")
        if not isinstance(self.execution_mode, RunExecutionMode):
            raise ValidationAppError("execution_mode must be a RunExecutionMode.")
        if (
            isinstance(self.max_concurrency, bool)
            or not isinstance(self.max_concurrency, int)
            or self.max_concurrency < 1
            or self.max_concurrency > MAX_CONTROLLED_CONCURRENCY
        ):
            raise ValidationAppError(
                f"max_concurrency must be within [1, {MAX_CONTROLLED_CONCURRENCY}]."
            )
        if self.execution_mode is RunExecutionMode.SEQUENTIAL and self.max_concurrency != 1:
            raise ValidationAppError("Sequential execution mode requires max_concurrency=1.")
        if not isinstance(self.status, RunStatus):
            raise ValidationAppError("status must be a RunStatus.")
        if not isinstance(self.preparation_state, RunPreparationState):
            raise ValidationAppError("preparation_state must be a RunPreparationState.")
        if self.total_children < 1 or self.total_children > MAX_RUN_TOOL_SLOTS:
            raise ValidationAppError(f"total_children must be within [1, {MAX_RUN_TOOL_SLOTS}].")
        _require_tz(self.created_at, "created_at")
        _require_tz(self.updated_at, "updated_at")
        if self.cancellation_requested_at is not None:
            _require_tz(self.cancellation_requested_at, "cancellation_requested_at")
        if self.started_at is not None:
            _require_tz(self.started_at, "started_at")
        if self.finished_at is not None:
            _require_tz(self.finished_at, "finished_at")


def derive_run_aggregate(
    child_statuses: Sequence[ExecutionStatus],
    *,
    cancel_requested: bool = False,
) -> tuple[RunStatus, int, int, int, int]:
    """Deterministically compute `(status, completed, failed, cancelled, blocked)` from children.

    Rules:
    - Any child in `PREPARING`/`RUNNING`/`CANCELLING` or `QUEUED` means the run is still active:
      - If `cancel_requested` is True and any child is still active -> `CANCELLING`.
      - Else if any child is `PREPARING`/`RUNNING`/`CANCELLING`, or at least one child has
        already finished while others remain `QUEUED` -> `RUNNING`.
      - Else (all children are `QUEUED`) -> `QUEUED`.
    - Once all children are terminal:
      - All `COMPLETED` -> `COMPLETED`.
      - At least one `COMPLETED` and at least one non-completed sibling -> `PARTIAL_SUCCESS`
        (successful results are never erased by sibling failure/cancellation/policy block).
      - Zero `COMPLETED`, and at least one `CANCELLED` (or `cancel_requested` with all
        remaining children cancelled/blocked) -> `CANCELLED` if all non-blocked are cancelled,
        otherwise `FAILED`.
      - Zero `COMPLETED` and zero `CANCELLED` -> `FAILED`.
    """
    if not child_statuses:
        raise ValidationAppError("AssessmentRun requires at least one child execution.")

    completed = sum(1 for s in child_statuses if s is ExecutionStatus.COMPLETED)
    failed = sum(
        1 for s in child_statuses if s in (ExecutionStatus.FAILED, ExecutionStatus.TIMED_OUT)
    )
    cancelled = sum(1 for s in child_statuses if s is ExecutionStatus.CANCELLED)
    blocked = sum(1 for s in child_statuses if s is ExecutionStatus.POLICY_BLOCKED)
    active = [s for s in child_statuses if s in ACTIVE_EXECUTION_STATUSES]

    if active:
        if cancel_requested:
            return RunStatus.CANCELLING, completed, failed, cancelled, blocked
        if any(s is not ExecutionStatus.QUEUED for s in active) or (
            completed + failed + cancelled + blocked > 0
        ):
            return RunStatus.RUNNING, completed, failed, cancelled, blocked
        return RunStatus.QUEUED, completed, failed, cancelled, blocked

    # All children are terminal.
    total = len(child_statuses)
    if completed == total:
        return RunStatus.COMPLETED, completed, failed, cancelled, blocked
    if completed > 0:
        return RunStatus.PARTIAL_SUCCESS, completed, failed, cancelled, blocked
    if cancelled > 0 and failed == 0:
        return RunStatus.CANCELLED, completed, failed, cancelled, blocked
    return RunStatus.FAILED, completed, failed, cancelled, blocked
