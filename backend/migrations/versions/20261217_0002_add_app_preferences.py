"""Add typed singleton app_preferences table for durable local preferences.

Revision ID: 20261217_0002
Revises: 20261217_0001
Create Date: 2026-12-17 20:10:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "20261217_0002"
down_revision: str | None = "20261217_0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "app_preferences",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("theme", sa.String(length=16), nullable=False, server_default="system"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("id = 1", name=op.f("ck_app_preferences_singleton_id")),
        sa.CheckConstraint(
            "theme IN ('system', 'light', 'dark')",
            name=op.f("ck_app_preferences_valid_theme"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_app_preferences")),
    )


def downgrade() -> None:
    op.drop_table("app_preferences")
