"""Pydantic request and response schemas for Tool Library API (Milestone 1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.domain.tools import (
    MAX_OPERATOR_NOTES_LEN,
    MAX_REF_LEN,
    MAX_REPO_URL_LEN,
    MAX_TOOL_DESCRIPTION_LEN,
    MAX_TOOL_NAME_LEN,
    DuplicateImportStrategy,
    ToolProfileRecord,
    ToolReadinessStatus,
)


class ToolImportRequest(BaseModel):
    """Request payload to import and statically analyze a Git repository."""

    model_config = ConfigDict(extra="forbid")

    repository_url: str = Field(..., min_length=1, max_length=MAX_REPO_URL_LEN)
    requested_ref: str | None = Field(default=None, max_length=MAX_REF_LEN)
    duplicate_strategy: DuplicateImportStrategy = Field(default=DuplicateImportStrategy.REJECT)
    run_async: bool = Field(default=True)


class ToolMetadataUpdateRequest(BaseModel):
    """Manual operator metadata overrides and review flags."""

    model_config = ConfigDict(extra="forbid")

    display_name: str | None = Field(default=None, min_length=1, max_length=MAX_TOOL_NAME_LEN)
    description: str | None = Field(default=None, max_length=MAX_TOOL_DESCRIPTION_LEN)
    operator_notes: str | None = Field(default=None, max_length=MAX_OPERATOR_NOTES_LEN)
    marked_for_manual_review: bool | None = Field(default=None)


class ToolManualOverridesRead(BaseModel):
    """Serialized operator overrides kept distinct from analyzer findings."""

    display_name: str | None
    description: str | None
    operator_notes: str | None
    marked_for_manual_review: bool
    updated_at: datetime | None


class ToolProfileRead(BaseModel):
    """Serialized Tool Profile returned by authenticated REST endpoints."""

    id: str
    name: str
    effective_name: str
    description: str | None
    effective_description: str | None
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
    is_executable: bool
    error_message: str | None
    analysis: dict[str, Any]
    manual_overrides: ToolManualOverridesRead
    imported_at: datetime | None
    analyzed_at: datetime | None
    created_at: datetime
    updated_at: datetime
    disabled_at: datetime | None
    removed_at: datetime | None

    @classmethod
    def from_domain(cls, record: ToolProfileRecord) -> ToolProfileRead:
        return cls(
            id=record.id,
            name=record.name,
            effective_name=record.effective_name,
            description=record.description,
            effective_description=record.effective_description,
            canonical_repo_url=record.canonical_repo_url,
            original_repo_url=record.original_repo_url,
            repo_host=record.repo_host,
            repo_owner=record.repo_owner,
            repo_name=record.repo_name,
            requested_ref=record.requested_ref,
            pinned_commit_sha=record.pinned_commit_sha,
            detected_version=record.detected_version,
            license_spdx=record.license_spdx,
            status=record.status,
            is_executable=record.is_executable,
            error_message=record.error_message,
            analysis=dict(record.analysis),
            manual_overrides=ToolManualOverridesRead(
                display_name=record.manual_overrides.display_name,
                description=record.manual_overrides.description,
                operator_notes=record.manual_overrides.operator_notes,
                marked_for_manual_review=record.manual_overrides.marked_for_manual_review,
                updated_at=record.manual_overrides.updated_at,
            ),
            imported_at=record.imported_at,
            analyzed_at=record.analyzed_at,
            created_at=record.created_at,
            updated_at=record.updated_at,
            disabled_at=record.disabled_at,
            removed_at=record.removed_at,
        )


class ToolProfileListResponse(BaseModel):
    """Paginated list of Tool Profiles."""

    items: list[ToolProfileRead]
    total: int
    limit: int
    offset: int
