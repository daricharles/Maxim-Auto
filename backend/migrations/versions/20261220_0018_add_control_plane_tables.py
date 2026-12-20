"""Add the emergency-stop latch, controlling session, request ledger and unverified work

Revision ID: 20261220_0018
Revises: 20261220_0017
Create Date: 2026-12-20

New tables only; no existing table is rebuilt or rewritten.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.db.migration_guard import require_nothing_to_lose

revision = "20261220_0018"
down_revision = "20261220_0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "control_state",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("stop_latched", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("stop_requested_at", sa.DateTime(), nullable=True),
        sa.Column("stop_reason", sa.String(512), nullable=True),
        sa.CheckConstraint("id = 1", name="single_control_state"),
    )
    op.create_table(
        "control_session",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("session_id", sa.String(36), nullable=False),
        sa.Column("epoch", sa.Integer(), nullable=False),
        sa.Column("secret_sha256", sa.String(64), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint("id = 1", name="single_control_session"),
        sa.CheckConstraint(
            "state IN ('active', 'recovering', 'expired', 'released')", name="valid_session_state"
        ),
    )
    op.create_table(
        "request_ledger",
        sa.Column("key", sa.String(36), primary_key=True),
        sa.Column("method", sa.String(8), nullable=False),
        sa.Column("path", sa.String(512), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("resource_id", sa.String(64), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.CheckConstraint(
            "state IN ('in_progress', 'completed', 'rejected', 'outcome_unknown')",
            name="valid_request_state",
        ),
    )
    op.create_table(
        "unverified_work",
        sa.Column("kind", sa.String(32), primary_key=True),
        sa.Column("item_id", sa.String(36), primary_key=True),
        sa.Column("reason", sa.String(512), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("resolved_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    require_nothing_to_lose(op.get_bind())
    for table in ("unverified_work", "request_ledger", "control_session", "control_state"):
        op.drop_table(table)
