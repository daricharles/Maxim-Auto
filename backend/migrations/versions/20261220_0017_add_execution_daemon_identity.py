"""Add immutable daemon identity to assessment executions

Revision ID: 20261220_0017
Revises: 20261220_0016
Create Date: 2026-12-20

Adds `assessment_executions.daemon_id`, the engine ID of the daemon an execution is
frozen to. A plain `ADD COLUMN`, so the 0008/0015 table and its integrity triggers are
not rebuilt. Existing rows stay NULL: their daemon was never recorded and must not be
guessed, so their resources can never be reported as verified cleaned.
"""

from __future__ import annotations

from alembic import op

from app.db.migration_guard import require_nothing_to_lose

revision = "20261220_0017"
down_revision = "20261220_0016"
branch_labels = None
depends_on = None

# Assignable once, and only before any resource can exist.
_TRIGGER = "trg_executions_daemon_id_write_once"
_TRIGGER_BODY = """
    BEFORE UPDATE OF daemon_id ON assessment_executions
    WHEN NEW.daemon_id IS NOT OLD.daemon_id
         AND (OLD.daemon_id IS NOT NULL OR OLD.status != 'queued')
    BEGIN
        SELECT RAISE(ABORT, 'Execution daemon_id is write-once');
    END
"""


def upgrade() -> None:
    op.execute(
        "ALTER TABLE assessment_executions ADD COLUMN daemon_id VARCHAR(128) "
        "CHECK (daemon_id IS NULL OR runtime_kind IS NOT NULL)"
    )
    if op.get_bind().dialect.name == "sqlite":
        op.execute(f"CREATE TRIGGER {_TRIGGER} {_TRIGGER_BODY}")


def downgrade() -> None:
    require_nothing_to_lose(op.get_bind())
    if op.get_bind().dialect.name == "sqlite":
        op.execute(f"DROP TRIGGER IF EXISTS {_TRIGGER}")
    op.execute("ALTER TABLE assessment_executions DROP COLUMN daemon_id")
