"""Pure domain models and fail-closed readiness lifecycle for Tool Profiles (Milestone 1).

Security invariants:
- Pure domain models with zero network, Git, filesystem, Docker, or database coupling.
- Implements the full ADR-013 Tool Library readiness lifecycle while strictly prohibiting
  transitions into `preparing_environment`, `validating_environment`, or `ready` during
  Milestone 1 (environment preparation belongs to Milestone 2).
- `is_executable` is unconditionally `False` in Milestone 1: static analysis alone never
  marks a tool executable or ready for assessment.
- Manual metadata overrides are stored separately from analyzer-derived fields so
  operator edits remain distinguishable and can never erase security warnings or bypass
  readiness gates.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any
from uuid import UUID

from app.core.exceptions import ConflictError, ValidationAppError

MAX_TOOL_NAME_LEN = 160
MAX_TOOL_DESCRIPTION_LEN = 2000
MAX_OPERATOR_NOTES_LEN = 2000
MAX_REPO_URL_LEN = 512
MAX_REF_LEN = 128
MAX_ERROR_MESSAGE_LEN = 1000

_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_SAFE_WORKSPACE_RELPATH_RE = re.compile(r"^[0-9a-f\-]{36}/repo$")


class ToolReadinessStatus(StrEnum):
    """ADR-013 Tool Library readiness lifecycle statuses."""

    IMPORTED = "imported"
    ANALYZING = "analyzing"
    ANALYSIS_COMPLETED = "analysis_completed"
    CONFIGURATION_REQUIRED = "configuration_required"
    PREPARING_ENVIRONMENT = "preparing_environment"
    VALIDATING_ENVIRONMENT = "validating_environment"
    READY = "ready"
    NEEDS_ATTENTION = "needs_attention"
    FAILED = "failed"
    DISABLED = "disabled"
    REMOVED = "removed"


# Statuses reserved for Milestone 2+ (environment preparation / execution readiness).
MILESTONE2_RESERVED_STATUSES: frozenset[ToolReadinessStatus] = frozenset(
    {
        ToolReadinessStatus.PREPARING_ENVIRONMENT,
        ToolReadinessStatus.VALIDATING_ENVIRONMENT,
        ToolReadinessStatus.READY,
    }
)

ACTIVE_IMPORT_STATUSES: frozenset[ToolReadinessStatus] = frozenset(
    {
        ToolReadinessStatus.IMPORTED,
        ToolReadinessStatus.ANALYZING,
    }
)

ALLOWED_MILESTONE1_TRANSITIONS: Mapping[ToolReadinessStatus, frozenset[ToolReadinessStatus]] = (
    MappingProxyType(
        {
            ToolReadinessStatus.IMPORTED: frozenset(
                {
                    ToolReadinessStatus.ANALYZING,
                    ToolReadinessStatus.FAILED,
                    ToolReadinessStatus.DISABLED,
                    ToolReadinessStatus.REMOVED,
                }
            ),
            ToolReadinessStatus.ANALYZING: frozenset(
                {
                    ToolReadinessStatus.ANALYSIS_COMPLETED,
                    ToolReadinessStatus.CONFIGURATION_REQUIRED,
                    ToolReadinessStatus.NEEDS_ATTENTION,
                    ToolReadinessStatus.FAILED,
                    ToolReadinessStatus.REMOVED,
                }
            ),
            ToolReadinessStatus.ANALYSIS_COMPLETED: frozenset(
                {
                    ToolReadinessStatus.CONFIGURATION_REQUIRED,
                    ToolReadinessStatus.NEEDS_ATTENTION,
                    ToolReadinessStatus.DISABLED,
                    ToolReadinessStatus.REMOVED,
                }
            ),
            ToolReadinessStatus.CONFIGURATION_REQUIRED: frozenset(
                {
                    ToolReadinessStatus.ANALYSIS_COMPLETED,
                    ToolReadinessStatus.NEEDS_ATTENTION,
                    ToolReadinessStatus.DISABLED,
                    ToolReadinessStatus.REMOVED,
                }
            ),
            ToolReadinessStatus.NEEDS_ATTENTION: frozenset(
                {
                    ToolReadinessStatus.ANALYSIS_COMPLETED,
                    ToolReadinessStatus.CONFIGURATION_REQUIRED,
                    ToolReadinessStatus.DISABLED,
                    ToolReadinessStatus.REMOVED,
                }
            ),
            ToolReadinessStatus.FAILED: frozenset(
                {
                    ToolReadinessStatus.IMPORTED,
                    ToolReadinessStatus.DISABLED,
                    ToolReadinessStatus.REMOVED,
                }
            ),
            ToolReadinessStatus.DISABLED: frozenset(
                {
                    ToolReadinessStatus.ANALYSIS_COMPLETED,
                    ToolReadinessStatus.CONFIGURATION_REQUIRED,
                    ToolReadinessStatus.NEEDS_ATTENTION,
                    ToolReadinessStatus.FAILED,
                    ToolReadinessStatus.REMOVED,
                }
            ),
            ToolReadinessStatus.REMOVED: frozenset(),
            # Reserved Milestone 2 statuses cannot transition in Milestone 1.
            ToolReadinessStatus.PREPARING_ENVIRONMENT: frozenset(),
            ToolReadinessStatus.VALIDATING_ENVIRONMENT: frozenset(),
            ToolReadinessStatus.READY: frozenset(),
        }
    )
)


class EvidenceProvenanceKind(StrEnum):
    """Epistemic classification distinguishing claims, facts, inferences, and unknowns."""

    AUTHOR_CLAIM = "author_claim"
    OBSERVED_FACT = "observed_fact"
    INFERENCE = "inference"
    UNKNOWN = "unknown"


class ConfidenceLevel(StrEnum):
    """Confidence indicator for extracted tool characteristics."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class RiskSeverity(StrEnum):
    """Severity levels for statically detected repository security/operational risks."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class OperatingModel(StrEnum):
    """Identified operating model of an imported security tool."""

    AUTONOMOUS_AI = "autonomous_ai"
    AI_ASSISTED = "ai_assisted"
    TRADITIONAL_AUTOMATED = "traditional_automated"
    MANUAL_SEMI_AUTOMATED = "manual_semi_automated"
    UNKNOWN = "unknown"


class LLMRequirementLevel(StrEnum):
    """Whether the imported tool requires an LLM."""

    REQUIRED = "required"
    OPTIONAL = "optional"
    NOT_IDENTIFIED = "not_identified"
    UNKNOWN = "unknown"


class TestingApproach(StrEnum):
    """Black/grey/white-box testing knowledge assumptions (distinct from authorization)."""

    BLACK_BOX = "black_box"
    GREY_BOX = "grey_box"
    WHITE_BOX = "white_box"
    MIXED = "mixed"
    UNKNOWN = "unknown"


class DuplicateImportStrategy(StrEnum):
    """Explicit operator choice when importing a repository URL already in the Tool Library."""

    REJECT = "reject"
    REUSE = "reuse"
    NEW_VERSION = "new_version"


ALLOWED_ENVIRONMENT_TRANSITIONS: Mapping[ToolReadinessStatus, frozenset[ToolReadinessStatus]] = (
    MappingProxyType(
        {
            ToolReadinessStatus.ANALYSIS_COMPLETED: frozenset(
                {ToolReadinessStatus.PREPARING_ENVIRONMENT}
            ),
            ToolReadinessStatus.CONFIGURATION_REQUIRED: frozenset(
                {ToolReadinessStatus.PREPARING_ENVIRONMENT}
            ),
            ToolReadinessStatus.NEEDS_ATTENTION: frozenset(
                {ToolReadinessStatus.PREPARING_ENVIRONMENT}
            ),
            ToolReadinessStatus.FAILED: frozenset({ToolReadinessStatus.PREPARING_ENVIRONMENT}),
            ToolReadinessStatus.PREPARING_ENVIRONMENT: frozenset(
                {
                    ToolReadinessStatus.VALIDATING_ENVIRONMENT,
                    ToolReadinessStatus.FAILED,
                    ToolReadinessStatus.NEEDS_ATTENTION,
                }
            ),
            ToolReadinessStatus.VALIDATING_ENVIRONMENT: frozenset(
                {
                    ToolReadinessStatus.READY,
                    ToolReadinessStatus.FAILED,
                    ToolReadinessStatus.NEEDS_ATTENTION,
                }
            ),
            ToolReadinessStatus.READY: frozenset(
                {
                    ToolReadinessStatus.CONFIGURATION_REQUIRED,
                    ToolReadinessStatus.PREPARING_ENVIRONMENT,
                    ToolReadinessStatus.NEEDS_ATTENTION,
                    ToolReadinessStatus.DISABLED,
                    ToolReadinessStatus.REMOVED,
                }
            ),
        }
    )
)


def validate_tool_transition(
    current: ToolReadinessStatus,
    target: ToolReadinessStatus,
    *,
    allow_environment_transitions: bool = False,
) -> None:
    """Validate a tool lifecycle transition or fail closed."""
    if allow_environment_transitions:
        env_allowed = ALLOWED_ENVIRONMENT_TRANSITIONS.get(current, frozenset())
        if target in env_allowed:
            return
    if target in MILESTONE2_RESERVED_STATUSES:
        raise ConflictError(
            f"Transition to '{target.value}' is not permitted directly; "
            "it requires the validated environment preparation pipeline."
        )
    allowed = ALLOWED_MILESTONE1_TRANSITIONS.get(current, frozenset())
    if target not in allowed:
        raise ConflictError(
            f"Invalid tool lifecycle transition from '{current.value}' to '{target.value}'."
        )


def _require_uuid(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationAppError(f"{field_name} must be a canonical UUID string.")
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise ValidationAppError(f"{field_name} must be a canonical UUID string.") from exc
    if str(parsed) != value:
        raise ValidationAppError(f"{field_name} must be lowercase canonical UUID.")
    return value


def _require_tz(value: datetime, field_name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValidationAppError(f"{field_name} must be a timezone-aware datetime.")
    return value.astimezone(UTC)


@dataclass(frozen=True, slots=True)
class ToolManualOverrides:
    """Operator-supplied metadata edits kept strictly separate from analyzer findings."""

    display_name: str | None = None
    description: str | None = None
    operator_notes: str | None = None
    marked_for_manual_review: bool = False
    updated_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.display_name is not None:
            cleaned = self.display_name.strip()
            if not cleaned or len(cleaned) > MAX_TOOL_NAME_LEN:
                raise ValidationAppError(f"display_name must be 1..{MAX_TOOL_NAME_LEN} characters.")
        if (
            self.description is not None
            and len(self.description.strip()) > MAX_TOOL_DESCRIPTION_LEN
        ):
            raise ValidationAppError(
                f"description must not exceed {MAX_TOOL_DESCRIPTION_LEN} characters."
            )
        if (
            self.operator_notes is not None
            and len(self.operator_notes.strip()) > MAX_OPERATOR_NOTES_LEN
        ):
            raise ValidationAppError(
                f"operator_notes must not exceed {MAX_OPERATOR_NOTES_LEN} characters."
            )
        if not isinstance(self.marked_for_manual_review, bool):
            raise ValidationAppError("marked_for_manual_review must be a boolean.")
        if self.updated_at is not None:
            _require_tz(self.updated_at, "manual_overrides.updated_at")

    def to_dict(self) -> dict[str, Any]:
        return {
            "display_name": self.display_name,
            "description": self.description,
            "operator_notes": self.operator_notes,
            "marked_for_manual_review": self.marked_for_manual_review,
            "updated_at": self.updated_at.isoformat() if self.updated_at is not None else None,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> ToolManualOverrides:
        if not data:
            return cls()
        raw_updated = data.get("updated_at")
        parsed_updated = (
            datetime.fromisoformat(raw_updated).astimezone(UTC)
            if isinstance(raw_updated, str) and raw_updated.strip()
            else None
        )
        return cls(
            display_name=data.get("display_name"),
            description=data.get("description"),
            operator_notes=data.get("operator_notes"),
            marked_for_manual_review=bool(data.get("marked_for_manual_review", False)),
            updated_at=parsed_updated,
        )


@dataclass(frozen=True, slots=True)
class ToolProfileRecord:
    """Persisted domain representation of an imported third-party security tool."""

    id: str
    name: str
    description: str | None
    canonical_repo_url: str
    original_repo_url: str
    repo_host: str
    repo_owner: str
    repo_name: str
    requested_ref: str | None
    pinned_commit_sha: str | None
    detected_version: str | None
    license_spdx: str | None
    status: ToolReadinessStatus
    previous_status_before_disable: ToolReadinessStatus | None
    workspace_relpath: str | None
    analysis: Mapping[str, Any]
    manual_overrides: ToolManualOverrides
    error_message: str | None
    is_executable: bool
    imported_at: datetime | None
    analyzed_at: datetime | None
    created_at: datetime
    updated_at: datetime
    disabled_at: datetime | None = None
    removed_at: datetime | None = None

    def __post_init__(self) -> None:
        _require_uuid(self.id, "id")
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValidationAppError("Tool profile name must be non-empty.")
        if len(self.name) > MAX_TOOL_NAME_LEN:
            raise ValidationAppError(f"Tool profile name exceeds {MAX_TOOL_NAME_LEN} characters.")
        if not isinstance(self.canonical_repo_url, str) or not self.canonical_repo_url.startswith(
            "https://"
        ):
            raise ValidationAppError("canonical_repo_url must be a canonical HTTPS URL.")
        if self.pinned_commit_sha is not None and not _COMMIT_SHA_RE.match(self.pinned_commit_sha):
            raise ValidationAppError("pinned_commit_sha must be 40 lowercase hex characters.")
        if self.workspace_relpath is not None and not _SAFE_WORKSPACE_RELPATH_RE.match(
            self.workspace_relpath
        ):
            raise ValidationAppError("workspace_relpath must be a safe UUID-scoped repo path.")
        if self.is_executable is not False:
            raise ValidationAppError(
                "is_executable must remain False until Milestone 3 execution orchestration."
            )
        _require_tz(self.created_at, "created_at")
        _require_tz(self.updated_at, "updated_at")
        if self.imported_at is not None:
            _require_tz(self.imported_at, "imported_at")
        if self.analyzed_at is not None:
            _require_tz(self.analyzed_at, "analyzed_at")
        if self.disabled_at is not None:
            _require_tz(self.disabled_at, "disabled_at")
        if self.removed_at is not None:
            _require_tz(self.removed_at, "removed_at")

    @property
    def effective_name(self) -> str:
        """Display name preferring explicit manual override over analyzer-derived name."""
        if self.manual_overrides.display_name:
            return self.manual_overrides.display_name
        return self.name

    @property
    def effective_description(self) -> str | None:
        """Description preferring explicit manual override over analyzer-derived description."""
        if self.manual_overrides.description is not None:
            return self.manual_overrides.description
        return self.description
