"""Add tool_profiles table for Milestone 1 Tool Intelligence & Repository Management.

Revision ID: 20261218_0013
Revises: 20261218_0012
Create Date: 2026-12-18 14:55:00+00:00

Forward-only migration introducing persistence for imported third-party security
tool repositories, pinned commit identities, static analysis profiles, manual
metadata overrides, and ADR-013 readiness lifecycle states. Preserves migrations
0001-0012 untouched.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0013"
down_revision: str | None = "20261218_0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "tool_profiles",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("canonical_repo_url", sa.String(length=512), nullable=False),
        sa.Column("original_repo_url", sa.String(length=512), nullable=False),
        sa.Column("repo_host", sa.String(length=255), nullable=False),
        sa.Column("repo_owner", sa.String(length=160), nullable=False),
        sa.Column("repo_name", sa.String(length=160), nullable=False),
        sa.Column("requested_ref", sa.String(length=128), nullable=True),
        sa.Column("pinned_commit_sha", sa.String(length=40), nullable=True),
        sa.Column("detected_version", sa.String(length=64), nullable=True),
        sa.Column("license_spdx", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("previous_status_before_disable", sa.String(length=32), nullable=True),
        sa.Column("workspace_relpath", sa.String(length=128), nullable=True),
        sa.Column("analysis_json", sa.JSON(), nullable=False),
        sa.Column("manual_overrides_json", sa.JSON(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column(
            "is_executable",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("analyzed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("disabled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("removed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('imported', 'analyzing', 'analysis_completed', "
            "'configuration_required', 'preparing_environment', "
            "'validating_environment', 'ready', 'needs_attention', "
            "'failed', 'disabled', 'removed')",
            name="ck_tool_profiles_valid_tool_readiness_status",
        ),
        sa.CheckConstraint(
            "previous_status_before_disable IS NULL OR previous_status_before_disable IN "
            "('imported', 'analyzing', 'analysis_completed', 'configuration_required', "
            "'needs_attention', 'failed')",
            name="ck_tool_profiles_valid_previous_status_before_disable",
        ),
        sa.CheckConstraint(
            "is_executable = 0",
            name="ck_tool_profiles_milestone1_tool_not_executable",
        ),
        sa.CheckConstraint(
            "length(trim(name)) > 0",
            name="ck_tool_profiles_non_empty_tool_name",
        ),
        sa.CheckConstraint(
            "canonical_repo_url LIKE 'https://%'",
            name="ck_tool_profiles_https_only_canonical_repo_url",
        ),
        sa.CheckConstraint(
            "pinned_commit_sha IS NULL OR length(pinned_commit_sha) = 40",
            name="ck_tool_profiles_valid_pinned_commit_sha_length",
        ),
    )

    op.create_index("ix_tool_profiles_canonical_url", "tool_profiles", ["canonical_repo_url"])
    op.create_index("ix_tool_profiles_status_updated", "tool_profiles", ["status", "updated_at"])
    op.create_index(
        "uq_tool_profiles_active_url_commit",
        "tool_profiles",
        ["canonical_repo_url", "pinned_commit_sha"],
        unique=True,
        sqlite_where=sa.text("status != 'removed' AND pinned_commit_sha IS NOT NULL"),
        postgresql_where=sa.text("status != 'removed' AND pinned_commit_sha IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("uq_tool_profiles_active_url_commit", table_name="tool_profiles")
    op.drop_index("ix_tool_profiles_status_updated", table_name="tool_profiles")
    op.drop_index("ix_tool_profiles_canonical_url", table_name="tool_profiles")
    op.drop_table("tool_profiles")
