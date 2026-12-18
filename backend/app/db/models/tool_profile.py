"""SQLAlchemy ORM model for Tool Library profiles (Milestone 1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import JSON, Boolean, CheckConstraint, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime


class ToolProfileModel(Base):
    """Persisted repository-backed tool profile and static analysis metadata."""

    __tablename__ = "tool_profiles"
    __table_args__ = (
        CheckConstraint(
            "status IN ('imported', 'analyzing', 'analysis_completed', "
            "'configuration_required', 'preparing_environment', "
            "'validating_environment', 'ready', 'needs_attention', "
            "'failed', 'disabled', 'removed')",
            name="valid_tool_readiness_status",
        ),
        CheckConstraint(
            "previous_status_before_disable IS NULL OR previous_status_before_disable IN "
            "('imported', 'analyzing', 'analysis_completed', 'configuration_required', "
            "'needs_attention', 'failed')",
            name="valid_previous_status_before_disable",
        ),
        CheckConstraint(
            "is_executable = 0",
            name="milestone1_tool_not_executable",
        ),
        CheckConstraint(
            "length(trim(name)) > 0",
            name="non_empty_tool_name",
        ),
        CheckConstraint(
            "canonical_repo_url LIKE 'https://%'",
            name="https_only_canonical_repo_url",
        ),
        CheckConstraint(
            "pinned_commit_sha IS NULL OR length(pinned_commit_sha) = 40",
            name="valid_pinned_commit_sha_length",
        ),
        Index("ix_tool_profiles_canonical_url", "canonical_repo_url"),
        Index("ix_tool_profiles_status_updated", "status", "updated_at"),
        Index(
            "uq_tool_profiles_active_url_commit",
            "canonical_repo_url",
            "pinned_commit_sha",
            unique=True,
            sqlite_where=text("status != 'removed' AND pinned_commit_sha IS NOT NULL"),
            postgresql_where=text("status != 'removed' AND pinned_commit_sha IS NOT NULL"),
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    canonical_repo_url: Mapped[str] = mapped_column(String(512), nullable=False)
    original_repo_url: Mapped[str] = mapped_column(String(512), nullable=False)
    repo_host: Mapped[str] = mapped_column(String(255), nullable=False)
    repo_owner: Mapped[str] = mapped_column(String(160), nullable=False)
    repo_name: Mapped[str] = mapped_column(String(160), nullable=False)
    requested_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    pinned_commit_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)
    detected_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    license_spdx: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="imported")
    previous_status_before_disable: Mapped[str | None] = mapped_column(String(32), nullable=True)
    workspace_relpath: Mapped[str | None] = mapped_column(String(128), nullable=True)
    analysis_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    manual_overrides_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_executable: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("0"),
    )
    imported_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    analyzed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    disabled_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    removed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
