"""Add llm_providers, tool_configurations, and tool_environments tables (Milestone 2).

Revision ID: 20261218_0014
Revises: 20261218_0013
Create Date: 2026-12-18 15:35:00+00:00

Forward-only migration preserving migrations 0001-0013 untouched.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0014"
down_revision: str | None = "20261218_0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "llm_providers",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False, unique=True),
        sa.Column("provider_kind", sa.String(length=32), nullable=False),
        sa.Column("locality", sa.String(length=32), nullable=False),
        sa.Column("base_url", sa.String(length=512), nullable=False),
        sa.Column("default_model", sa.String(length=128), nullable=False),
        sa.Column("credential_ref", sa.String(length=128), nullable=True),
        sa.Column(
            "credential_configured",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "is_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "last_health_status",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'unknown'"),
        ),
        sa.Column("last_health_error", sa.Text(), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "provider_kind IN ('openai_compatible', 'gemini', 'claude_proxy')",
            name="ck_llm_providers_valid_llm_provider_kind",
        ),
        sa.CheckConstraint(
            "locality IN ('local', 'external_cloud')",
            name="ck_llm_providers_valid_llm_provider_locality",
        ),
        sa.CheckConstraint(
            "last_health_status IN ('unknown', 'ok', 'connection_failed', 'auth_failed', "
            "'unsupported_model', 'quota_exceeded', 'consent_required', 'invalid_config')",
            name="ck_llm_providers_valid_llm_health_status",
        ),
        sa.CheckConstraint(
            "length(trim(name)) > 0",
            name="ck_llm_providers_non_empty_llm_provider_name",
        ),
    )

    op.create_table(
        "tool_configurations",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "tool_profile_id",
            sa.String(length=36),
            sa.ForeignKey("tool_profiles.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column("non_secret_values_json", sa.JSON(), nullable=False),
        sa.Column("secret_field_refs_json", sa.JSON(), nullable=False),
        sa.Column(
            "llm_provider_id",
            sa.String(length=36),
            sa.ForeignKey("llm_providers.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("llm_model", sa.String(length=128), nullable=True),
        sa.Column(
            "operator_approved",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_tool_configurations_tool_profile_id",
        "tool_configurations",
        ["tool_profile_id"],
        unique=True,
    )

    op.create_table(
        "tool_environments",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "tool_profile_id",
            sa.String(length=36),
            sa.ForeignKey("tool_profiles.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("pinned_commit_sha", sa.String(length=40), nullable=False),
        sa.Column("build_method", sa.String(length=64), nullable=False),
        sa.Column("builder_isolation_mode", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column(
            "operator_approved",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("base_images_json", sa.JSON(), nullable=False),
        sa.Column("mutable_dependency_risks_json", sa.JSON(), nullable=False),
        sa.Column("image_ref", sa.String(length=256), nullable=True),
        sa.Column("image_digest", sa.String(length=128), nullable=True),
        sa.Column(
            "health_check_passed",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("health_check_detail", sa.Text(), nullable=True),
        sa.Column(
            "cleanup_verified",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("build_logs_excerpt", sa.Text(), nullable=True),
        sa.Column("troubleshooting_advice", sa.Text(), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'preparing', 'validating', 'ready', 'failed', 'cancelled')",
            name="ck_tool_environments_valid_tool_env_status",
        ),
        sa.CheckConstraint(
            "builder_isolation_mode IN "
            "('rootless_docker', 'rootful_docker_constrained', 'unavailable')",
            name="ck_tool_environments_valid_builder_isolation_mode",
        ),
        sa.CheckConstraint(
            "length(pinned_commit_sha) = 40",
            name="ck_tool_environments_valid_env_commit_sha_len",
        ),
        sa.CheckConstraint(
            "status != 'ready' OR "
            "(operator_approved = 1 AND image_digest IS NOT NULL "
            "AND health_check_passed = 1 AND cleanup_verified = 1)",
            name="ck_tool_environments_ready_requires_approval_digest_health_cleanup",
        ),
    )
    op.create_index(
        "ix_tool_environments_tool_created",
        "tool_environments",
        ["tool_profile_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_tool_environments_tool_created", table_name="tool_environments")
    op.drop_table("tool_environments")
    op.drop_index("ix_tool_configurations_tool_profile_id", table_name="tool_configurations")
    op.drop_table("tool_configurations")
    op.drop_table("llm_providers")
