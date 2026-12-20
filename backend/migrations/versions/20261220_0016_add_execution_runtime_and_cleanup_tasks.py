"""Record the owning container runtime and durable cleanup state (Milestone 4).

Revision ID: 20261220_0016
Revises: 20261218_0015
Create Date: 2026-12-20

Adds `assessment_executions.runtime_kind` (NULL means legacy rootful) with a plain
`ADD COLUMN`, so no table rebuild drops the existing integrity triggers. Cleanup
progress lives in its own table because terminal executions are immutable.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_guard import require_nothing_to_lose

revision: str = "20261220_0016"
down_revision: str | None = "20261218_0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TRIGGERS = {
    # Assignable only while leaving QUEUED, before any resource can exist, and only once.
    "trg_executions_runtime_kind_write_once": """
        BEFORE UPDATE OF runtime_kind ON assessment_executions
        WHEN NEW.runtime_kind IS NOT OLD.runtime_kind
             AND (OLD.runtime_kind IS NOT NULL OR OLD.status != 'queued')
        BEGIN
            SELECT RAISE(ABORT, 'Execution runtime_kind is write-once');
        END
    """,
    "trg_cleanup_tasks_identity_immutable": """
        BEFORE UPDATE ON execution_cleanup_tasks
        WHEN NEW.execution_id != OLD.execution_id OR NEW.runtime_kind != OLD.runtime_kind
        BEGIN
            SELECT RAISE(ABORT, 'Cleanup task identity is immutable');
        END
    """,
    "trg_cleanup_tasks_verified_final": """
        BEFORE UPDATE ON execution_cleanup_tasks
        WHEN OLD.state = 'verified'
        BEGIN
            SELECT RAISE(ABORT, 'Verified cleanup is final');
        END
    """,
    "trg_cleanup_tasks_no_delete": """
        BEFORE DELETE ON execution_cleanup_tasks
        BEGIN
            SELECT RAISE(ABORT, 'Cleanup tasks cannot be deleted');
        END
    """,
}


def upgrade() -> None:
    op.execute(
        "ALTER TABLE assessment_executions ADD COLUMN runtime_kind VARCHAR(16) "
        "CHECK (runtime_kind IS NULL OR runtime_kind IN ('rootful', 'rootless'))"
    )
    op.create_table(
        "execution_cleanup_tasks",
        sa.Column(
            "execution_id",
            sa.String(length=36),
            sa.ForeignKey("assessment_executions.id", ondelete="RESTRICT"),
            primary_key=True,
            nullable=False,
        ),
        sa.Column("runtime_kind", sa.String(length=16), nullable=False),
        sa.Column("state", sa.String(length=32), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("last_error", sa.String(length=1024), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("runtime_kind IN ('rootful', 'rootless')", name="valid_task_runtime"),
        sa.CheckConstraint(
            "state IN ('pending', 'verified', 'failed', 'ownership_unknown')",
            name="valid_task_state",
        ),
    )
    op.create_index("ix_execution_cleanup_tasks_state", "execution_cleanup_tasks", ["state"])
    # Unverified cleanups that predate this table ran on the rootful daemon.
    op.execute(
        "INSERT INTO execution_cleanup_tasks "
        "(execution_id, runtime_kind, state, attempts, created_at, updated_at) "
        "SELECT id, 'rootful', 'pending', 0, updated_at, updated_at "
        "FROM assessment_executions WHERE cleanup_status IN ('pending', 'failed')"
    )
    if op.get_bind().dialect.name == "sqlite":
        for name, body in _TRIGGERS.items():
            op.execute(f"CREATE TRIGGER {name} {body}")


def downgrade() -> None:
    require_nothing_to_lose(op.get_bind())
    if op.get_bind().dialect.name == "sqlite":
        for name in _TRIGGERS:
            op.execute(f"DROP TRIGGER IF EXISTS {name}")
    op.drop_index("ix_execution_cleanup_tasks_state", table_name="execution_cleanup_tasks")
    op.drop_table("execution_cleanup_tasks")
    op.execute("ALTER TABLE assessment_executions DROP COLUMN runtime_kind")
