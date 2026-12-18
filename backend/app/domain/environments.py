"""Pure domain models for Tool Configuration and Environment Preparation (Milestone 2)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from app.core.exceptions import ValidationAppError

_IMAGE_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")


class BuilderIsolationMode(StrEnum):
    """Observed host container builder trust boundary."""

    ROOTLESS_DOCKER = "rootless_docker"
    ROOTFUL_DOCKER_CONSTRAINED = "rootful_docker_constrained"
    UNAVAILABLE = "unavailable"


class EnvironmentBuildStatus(StrEnum):
    """Lifecycle status of an individual environment preparation attempt."""

    PENDING = "pending"
    PREPARING = "preparing"
    VALIDATING = "validating"
    READY = "ready"
    FAILED = "failed"
    CANCELLED = "cancelled"


def _require_uuid(value: str, field_name: str) -> str:
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise ValidationAppError(f"{field_name} must be a canonical UUID.") from exc
    if str(parsed) != value:
        raise ValidationAppError(f"{field_name} must be a lowercase canonical UUID.")
    return value


@dataclass(frozen=True, slots=True)
class ToolConfigFieldSpec:
    """Evidence-derived tool configuration field (never invented)."""

    name: str
    required: bool
    is_secret: bool
    default_value: str | None
    evidence_path: str
    uncertain: bool
    description: str


@dataclass(frozen=True, slots=True)
class PreparationPlan:
    """Operator-reviewable environment preparation plan derived from static analysis."""

    tool_profile_id: str
    pinned_commit_sha: str | None
    compatible: bool
    compatibility_reason: str
    build_method: str
    dockerfile_path: str | None
    base_images: tuple[str, ...]
    mutable_dependency_risks: tuple[str, ...]
    blocking_security_findings: tuple[str, ...]
    config_fields: tuple[ToolConfigFieldSpec, ...]
    llm_required: bool
    llm_providers_detected: tuple[str, ...]
    builder_isolation_mode: BuilderIsolationMode
    builder_isolation_note: str
    can_prepare: bool


@dataclass(frozen=True, slots=True)
class ToolConfigurationRecord:
    """Persisted per-tool configuration profile (zero plaintext secrets in DB)."""

    id: str
    tool_profile_id: str
    non_secret_values: Mapping[str, str]
    secret_field_refs: Mapping[str, str]
    llm_provider_id: str | None
    llm_model: str | None
    operator_approved: bool
    approved_at: datetime | None
    created_at: datetime
    updated_at: datetime

    def __post_init__(self) -> None:
        _require_uuid(self.id, "id")
        _require_uuid(self.tool_profile_id, "tool_profile_id")
        if self.llm_provider_id is not None:
            _require_uuid(self.llm_provider_id, "llm_provider_id")
        for key in (*self.non_secret_values.keys(), *self.secret_field_refs.keys()):
            if not _ENV_KEY_RE.match(key):
                raise ValidationAppError(f"Invalid configuration key: {key!r}.")


@dataclass(frozen=True, slots=True)
class ToolEnvironmentRecord:
    """Persisted isolated environment preparation attempt and validation record."""

    id: str
    tool_profile_id: str
    pinned_commit_sha: str
    build_method: str
    builder_isolation_mode: BuilderIsolationMode
    status: EnvironmentBuildStatus
    operator_approved: bool
    base_images: tuple[str, ...]
    mutable_dependency_risks: tuple[str, ...]
    image_ref: str | None
    image_digest: str | None
    health_check_passed: bool
    health_check_detail: str | None
    cleanup_verified: bool
    build_logs_excerpt: str | None
    troubleshooting_advice: str | None
    error_message: str | None
    metadata: Mapping[str, Any]
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    updated_at: datetime

    def __post_init__(self) -> None:
        _require_uuid(self.id, "id")
        _require_uuid(self.tool_profile_id, "tool_profile_id")
        if not _COMMIT_SHA_RE.match(self.pinned_commit_sha):
            raise ValidationAppError("pinned_commit_sha must be 40 lowercase hex chars.")
        if self.image_digest is not None and not _IMAGE_DIGEST_RE.match(self.image_digest):
            raise ValidationAppError("image_digest must be a valid sha256:<64-hex> digest.")
        if self.status is EnvironmentBuildStatus.READY:
            if not self.operator_approved:
                raise ValidationAppError("Environment cannot be READY without operator approval.")
            if self.image_digest is None:
                raise ValidationAppError("Environment cannot be READY without pinned image_digest.")
            if not self.health_check_passed or not self.cleanup_verified:
                raise ValidationAppError(
                    "Environment cannot be READY without verified health check and cleanup."
                )
