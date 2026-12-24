"""Add the report destination setting (product track: report export)

Revision ID: 20261224_0024
Revises: 20261224_0023
Create Date: 2026-12-24

A single-row table holding the user's chosen report directory. `NULL` means "use the
operating system's Desktop folder when it can be resolved". Only a path is stored, never
report content or credentials. Downgrade drops the table (it holds a user preference only).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.db.migration_guard import require_nothing_to_lose

revision = "20261224_0024"
down_revision = "20261224_0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "report_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("report_directory", sa.String(4096), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint("id = 1", name="report_settings_singleton"),
        sa.CheckConstraint(
            "report_directory IS NULL OR length(trim(report_directory)) > 0",
            name="report_directory_not_blank",
        ),
    )


def downgrade() -> None:
    require_nothing_to_lose(op.get_bind())
    op.drop_table("report_settings")
