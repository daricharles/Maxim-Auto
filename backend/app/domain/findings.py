"""Pure domain models for structured findings and hashed execution evidence (Gate D)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from app.core.exceptions import ValidationAppError
from app.domain.scanners import FindingSeverity

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_RELPATH_RE = re.compile(r"^[0-9a-f\-]{36}/[0-9a-f\-]{36}\.(json|txt|log|sarif|md)$")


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
    return value


@dataclass(frozen=True, slots=True)
class EvidenceArtifactRecord:
    """Immutable metadata for a persisted raw execution evidence artifact."""

    id: str
    execution_id: str
    assessment_id: str
    engagement_id: str
    artifact_kind: str
    content_type: str
    size_bytes: int
    hash_algorithm: str
    sha256_digest: str
    storage_relpath: str
    created_at: datetime

    def __post_init__(self) -> None:
        _require_uuid(self.id, "id")
        _require_uuid(self.execution_id, "execution_id")
        _require_uuid(self.assessment_id, "assessment_id")
        _require_uuid(self.engagement_id, "engagement_id")
        if self.artifact_kind not in ("stdout_raw", "stderr_raw", "structured_output"):
            raise ValidationAppError(f"Unsupported artifact_kind: {self.artifact_kind!r}.")
        if not isinstance(self.content_type, str) or not self.content_type.strip():
            raise ValidationAppError("content_type must be a non-empty string.")
        if (
            isinstance(self.size_bytes, bool)
            or not isinstance(self.size_bytes, int)
            or (self.size_bytes < 0)
        ):
            raise ValidationAppError("size_bytes must be a non-negative integer.")
        if self.hash_algorithm != "sha256":
            raise ValidationAppError("Only 'sha256' hash_algorithm is supported.")
        if not isinstance(self.sha256_digest, str) or not _SHA256_RE.match(self.sha256_digest):
            raise ValidationAppError("sha256_digest must be 64 lowercase hexadecimal characters.")
        if not isinstance(self.storage_relpath, str) or not _SAFE_RELPATH_RE.match(
            self.storage_relpath
        ):
            raise ValidationAppError("storage_relpath must be a safe UUID-scoped relative path.")
        _require_tz(self.created_at, "created_at")


@dataclass(frozen=True, slots=True)
class FindingRecord:
    """Immutable structured finding linked to an execution, assessment, and optional evidence."""

    id: str
    stable_key: str
    execution_id: str
    assessment_id: str
    engagement_id: str
    target_id: str
    scanner_id: str
    scanner_version: str
    title: str
    description: str
    severity: FindingSeverity
    affected_asset: str
    is_simulated: bool
    evidence_id: str | None
    metadata: Mapping[str, Any]
    created_at: datetime

    def __post_init__(self) -> None:
        _require_uuid(self.id, "id")
        _require_uuid(self.execution_id, "execution_id")
        _require_uuid(self.assessment_id, "assessment_id")
        _require_uuid(self.engagement_id, "engagement_id")
        _require_uuid(self.target_id, "target_id")
        if self.evidence_id is not None:
            _require_uuid(self.evidence_id, "evidence_id")
        if not isinstance(self.stable_key, str) or not self.stable_key.strip():
            raise ValidationAppError("Finding stable_key must be non-empty.")
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValidationAppError("Finding title must be non-empty.")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValidationAppError("Finding description must be non-empty.")
        if not isinstance(self.severity, FindingSeverity):
            raise ValidationAppError("Finding severity must be a FindingSeverity enum.")
        if not isinstance(self.is_simulated, bool):
            raise ValidationAppError("Finding is_simulated must be a boolean.")
        _require_tz(self.created_at, "created_at")
