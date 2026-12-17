"""Add engagements, targets, and authorization_records tables (Phase 3A.1).

Revision ID: 20261217_0003
Revises: 20261217_0002
Create Date: 2026-12-17 21:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "20261217_0003"
down_revision: str | None = "20261217_0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "engagements",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="draft"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('draft', 'active', 'completed', 'archived')",
            name=op.f("ck_engagements_valid_status"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_engagements")),
    )
    op.create_index(
        op.f("ix_engagements_created_at"),
        "engagements",
        ["created_at"],
        unique=False,
    )
    op.create_index(
        "ix_engagements_status_created",
        "engagements",
        ["status", "created_at"],
        unique=False,
    )

    op.create_table(
        "targets",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("target_type", sa.String(length=16), nullable=False),
        sa.Column("value", sa.String(length=2048), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "target_type IN ('hostname', 'ip', 'cidr', 'url')",
            name=op.f("ck_targets_valid_target_type"),
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_targets_engagement_id_engagements"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_targets")),
        sa.UniqueConstraint(
            "engagement_id",
            "target_type",
            "value",
            name="uq_targets_engagement_type_value",
        ),
    )
    op.create_index(
        op.f("ix_targets_engagement_id"),
        "targets",
        ["engagement_id"],
        unique=False,
    )
    op.create_index(
        "ix_targets_engagement_created",
        "targets",
        ["engagement_id", "created_at"],
        unique=False,
    )

    op.create_table(
        "authorization_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("authorization_reference", sa.String(length=256), nullable=True),
        sa.Column("authorized_by", sa.String(length=256), nullable=True),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_authorization_records_engagement_id_engagements"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_authorization_records")),
    )
    op.create_index(
        op.f("ix_authorization_records_engagement_id"),
        "authorization_records",
        ["engagement_id"],
        unique=False,
    )
    op.create_index(
        "ix_authorization_records_engagement_created",
        "authorization_records",
        ["engagement_id", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_authorization_records_engagement_created", table_name="authorization_records")
    op.drop_index(
        op.f("ix_authorization_records_engagement_id"), table_name="authorization_records"
    )
    op.drop_table("authorization_records")

    op.drop_index("ix_targets_engagement_created", table_name="targets")
    op.drop_index(op.f("ix_targets_engagement_id"), table_name="targets")
    op.drop_table("targets")

    op.drop_index("ix_engagements_status_created", table_name="engagements")
    op.drop_index(op.f("ix_engagements_created_at"), table_name="engagements")
    op.drop_table("engagements")
