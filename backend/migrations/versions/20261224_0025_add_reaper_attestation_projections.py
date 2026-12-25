"""Add append-only reaper attestation projections (ADR-017 §7)

Revision ID: 20261224_0025
Revises: 20261224_0024
Create Date: 2026-12-25

One row per accepted, signature-verified reaper attestation. Rows are immutable and cannot
be deleted; the unique key makes a replayed attestation a constraint violation as well as a
service-level rejection. The cleanup task row remains the live state; this table is the
evidence for why it holds the state it does. Downgrade refuses while any cleanup is
unverified (the existing guard), then drops the table.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.db.migration_guard import require_nothing_to_lose

revision = "20261224_0025"
down_revision = "20261224_0024"
branch_labels = None
depends_on = None

_STATES = "'registered', 'pending', 'failed', 'ownership_unknown', 'verified'"
_TRIGGERS = {
    "trg_reaper_projections_no_update": """
        BEFORE UPDATE ON reaper_attestation_projections
        BEGIN
            SELECT RAISE(ABORT, 'Reaper attestation projections are immutable');
        END
    """,
    "trg_reaper_projections_no_delete": """
        BEFORE DELETE ON reaper_attestation_projections
        BEGIN
            SELECT RAISE(ABORT, 'Reaper attestation projections cannot be deleted');
        END
    """,
}


def upgrade() -> None:
    op.create_table(
        "reaper_attestation_projections",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "execution_id",
            sa.String(36),
            sa.ForeignKey("assessment_executions.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("installation_id", sa.String(128), nullable=False),
        sa.Column("ledger_epoch", sa.String(128), nullable=False),
        sa.Column("attestation_seq", sa.Integer(), nullable=False),
        sa.Column("attested_state", sa.String(32), nullable=False),
        sa.Column("reason", sa.String(128), nullable=False),
        sa.Column("witnesses", sa.JSON(), nullable=False),
        sa.Column("ledger_head_hash", sa.String(64), nullable=False),
        sa.Column("key_id", sa.String(64), nullable=False),
        sa.Column("issued_boot_id", sa.String(64), nullable=False),
        sa.Column("record_hash", sa.String(64), nullable=False),
        sa.Column("previous_state", sa.String(32), nullable=False),
        sa.Column("projected_state", sa.String(32), nullable=False),
        sa.Column("received_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            "execution_id",
            "installation_id",
            "ledger_epoch",
            "attestation_seq",
            name="uq_reaper_projection_seq",
        ),
        sa.CheckConstraint(f"attested_state IN ({_STATES})", name="valid_attested_state"),
        sa.CheckConstraint(f"projected_state IN ({_STATES})", name="valid_projected_state"),
        sa.CheckConstraint("attestation_seq >= 1", name="valid_attestation_seq"),
    )
    op.create_index(
        "ix_reaper_projections_execution", "reaper_attestation_projections", ["execution_id"]
    )
    if op.get_bind().dialect.name == "sqlite":
        for name, body in _TRIGGERS.items():
            op.execute(f"CREATE TRIGGER {name} {body}")


def downgrade() -> None:
    require_nothing_to_lose(op.get_bind())
    if op.get_bind().dialect.name == "sqlite":
        for name in _TRIGGERS:
            op.execute(f"DROP TRIGGER IF EXISTS {name}")
    op.drop_index("ix_reaper_projections_execution", table_name="reaper_attestation_projections")
    op.drop_table("reaper_attestation_projections")
