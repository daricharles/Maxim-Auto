"""SQLAlchemy ORM models for LLM Providers, Tool Configurations & Environments (Milestone 2)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import JSON, Boolean, CheckConstraint, ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime


class LLMProviderModel(Base):
    """Persisted non-secret LLM provider configuration (secrets live in OS keyring / dev env)."""

    __tablename__ = "llm_providers"
    __table_args__ = (
        CheckConstraint(
            "provider_kind IN ('openai_compatible', 'gemini', 'claude_proxy')",
            name="valid_llm_provider_kind",
        ),
        CheckConstraint(
            "locality IN ('local', 'external_cloud')",
            name="valid_llm_provider_locality",
        ),
        CheckConstraint(
            "last_health_status IN ('unknown', 'ok', 'connection_failed', 'auth_failed', "
            "'unsupported_model', 'quota_exceeded', 'consent_required', 'invalid_config')",
            name="valid_llm_health_status",
        ),
        CheckConstraint("length(trim(name)) > 0", name="non_empty_llm_provider_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    name: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    provider_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    locality: Mapped[str] = mapped_column(String(32), nullable=False)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    default_model: Mapped[str] = mapped_column(String(128), nullable=False)
    credential_ref: Mapped[str | None] = mapped_column(String(128), nullable=True)
    credential_configured: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )
    is_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("1")
    )
    last_health_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="unknown", server_default=text("'unknown'")
    )
    last_health_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class ToolConfigurationModel(Base):
    """Persisted per-tool configuration profile (zero plaintext secrets)."""

    __tablename__ = "tool_configurations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tool_profile_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("tool_profiles.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    non_secret_values_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    secret_field_refs_json: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    llm_provider_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("llm_providers.id", ondelete="SET NULL"),
        nullable=True,
    )
    llm_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    operator_approved: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )
    approved_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class ToolEnvironmentModel(Base):
    """Persisted isolated environment preparation attempt and validation provenance."""

    __tablename__ = "tool_environments"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'preparing', 'validating', 'ready', 'failed', 'cancelled')",
            name="valid_tool_env_status",
        ),
        CheckConstraint(
            "builder_isolation_mode IN "
            "('rootless_docker', 'rootful_docker_constrained', 'unavailable')",
            name="valid_builder_isolation_mode",
        ),
        CheckConstraint(
            "length(pinned_commit_sha) = 40",
            name="valid_env_commit_sha_len",
        ),
        CheckConstraint(
            "status != 'ready' OR "
            "(operator_approved = 1 AND image_digest IS NOT NULL "
            "AND health_check_passed = 1 AND cleanup_verified = 1)",
            name="ready_env_requires_approval_digest_health_cleanup",
        ),
        Index("ix_tool_environments_tool_created", "tool_profile_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tool_profile_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("tool_profiles.id", ondelete="CASCADE"),
        nullable=False,
    )
    pinned_commit_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    build_method: Mapped[str] = mapped_column(String(64), nullable=False)
    builder_isolation_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    operator_approved: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )
    base_images_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    mutable_dependency_risks_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=list
    )
    image_ref: Mapped[str | None] = mapped_column(String(256), nullable=True)
    image_digest: Mapped[str | None] = mapped_column(String(128), nullable=True)
    health_check_passed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )
    health_check_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    cleanup_verified: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )
    build_logs_excerpt: Mapped[str | None] = mapped_column(Text, nullable=True)
    troubleshooting_advice: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
