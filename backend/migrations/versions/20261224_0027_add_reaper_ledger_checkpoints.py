"""Add the persisted reaper ledger checkpoint (ADR-020 §22.18)

Revision ID: 20261224_0027
Revises: 20261224_0026
Create Date: 2026-12-28

One row per (installation, ledger epoch): the last ledger position (sequence and head hash) the
backend accepted from the reaper. The backend echoes it in ``hello`` so a reaper whose ledger was
restored from an older copy is detected (ADR-017 rollback suspicion). The row advances in place and
only forward; the triggers are the backstop for the service's own checks:

* an update may only raise ``seq`` or re-observe the identical ``(seq, head_hash)``;
* a lower ``seq``, or the same ``seq`` with a different head, aborts;
* the installation and epoch never change, and rows are never deleted (the row is the memory that
  makes a rollback detectable; a deliberate new ledger is a new epoch, hence a new row).

Downgrade drops the table and its triggers, and is refused while any cleanup is unverified (the
existing guard), because it silently turns rollback detection off.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.db.migration_guard import require_nothing_to_lose

revision = "20261224_0027"
down_revision = "20261224_0026"
branch_labels = None
depends_on = None

_TRIGGERS = {
    "trg_reaper_checkpoints_forward_only": """
        BEFORE UPDATE ON reaper_ledger_checkpoints
        WHEN NEW.installation_id != OLD.installation_id
            OR NEW.ledger_epoch != OLD.ledger_epoch
            OR NEW.seq < OLD.seq
            OR (NEW.seq = OLD.seq AND NEW.head_hash != OLD.head_hash)
        BEGIN
            SELECT RAISE(ABORT, 'A reaper ledger checkpoint only moves forward');
        END
    """,
    "trg_reaper_checkpoints_no_delete": """
        BEFORE DELETE ON reaper_ledger_checkpoints
        BEGIN
            SELECT RAISE(ABORT, 'Reaper ledger checkpoints cannot be deleted');
        END
    """,
}


def upgrade() -> None:
    op.create_table(
        "reaper_ledger_checkpoints",
        sa.Column("installation_id", sa.String(128), nullable=False),
        sa.Column("ledger_epoch", sa.String(128), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("head_hash", sa.String(64), nullable=False),
        sa.Column("reaper_boot_id", sa.String(64), nullable=False),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("installation_id", "ledger_epoch"),
        sa.CheckConstraint("seq >= 0", name="valid_checkpoint_seq"),
        sa.CheckConstraint(
            "length(head_hash) = 64 AND head_hash NOT GLOB '*[^0-9a-f]*'",
            name="valid_checkpoint_head_hash",
        ),
        sa.CheckConstraint("ledger_epoch = lower(ledger_epoch)", name="valid_checkpoint_epoch"),
    )
    if op.get_bind().dialect.name == "sqlite":
        for name, body in _TRIGGERS.items():
            op.execute(f"CREATE TRIGGER {name} {body}")


def downgrade() -> None:
    require_nothing_to_lose(op.get_bind())
    if op.get_bind().dialect.name == "sqlite":
        for name in _TRIGGERS:
            op.execute(f"DROP TRIGGER IF EXISTS {name}")
    op.drop_table("reaper_ledger_checkpoints")
