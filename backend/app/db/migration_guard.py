"""Refuse downgrades that would discard safety state (ADR-016). There is no force option."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import context
from sqlalchemy.engine import Connection

from app.core.database_guard import DatabaseGuardError

# (table, rows that must not be lost, what they are). Table names are constants.
_CHECKS = (
    ("control_state", "stop_latched", "the emergency stop is latched"),
    ("unverified_work", "resolved_at IS NULL", "interrupted work is unverified"),
    (
        "assessment_executions",
        "status IN ('queued', 'preparing', 'running', 'cancelling')",
        "executions have not finished",
    ),
    ("execution_cleanup_tasks", "state != 'verified'", "container cleanup is unverified"),
)


def require_nothing_to_lose(connection: Connection) -> None:
    """Call first in a `downgrade()` that drops or could orphan safety state."""
    if context.is_offline_mode():
        raise DatabaseGuardError("This downgrade cannot be scripted: it must inspect the database.")
    tables = set(sa.inspect(connection).get_table_names())
    problems = [
        description
        for table, condition, description in _CHECKS
        if table in tables
        and connection.execute(
            sa.text(f"SELECT COUNT(*) FROM {table} WHERE {condition}")  # noqa: S608
        ).scalar_one()
    ]
    if problems:
        raise DatabaseGuardError(f"Downgrade refused because {'; '.join(problems)}.")
