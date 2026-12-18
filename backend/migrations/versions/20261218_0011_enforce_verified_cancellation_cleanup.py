"""Enforce verified cleanup on CANCELLING -> CANCELLED at SQLite trigger level (Phase 3D.2.2.1).

Revision ID: 20261218_0011
Revises: 20261218_0010
Create Date: 2026-12-18 12:00:00+00:00

Remediates Phase 3D.2.2 audit finding L-1 without modifying migrations 0001-0010.

Replaces `trg_executions_runtime_invariants_update` to preserve every existing
0008 check while additionally enforcing at the SQLite database layer:
- `CANCELLING -> CANCELLED` requires `NEW.cleanup_status = 'verified'`,
  `NEW.finished_at IS NOT NULL`, and `NEW.cancellation_requested_at IS NOT NULL`.
- `QUEUED -> CANCELLED` requires `NEW.cleanup_status = 'not_started'`,
  `NEW.finished_at IS NOT NULL`, and `NEW.cancellation_requested_at IS NOT NULL`.

Downgrade restores the exact 20261218_0008 trigger definition.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0011"
down_revision: str | None = "20261218_0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        return

    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_runtime_invariants_update;"))
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_runtime_invariants_update
            BEFORE UPDATE ON assessment_executions
            BEGIN
                SELECT CASE
                    WHEN NEW.status = 'queued'
                     AND (NEW.exit_code IS NOT NULL OR NEW.cleanup_status != 'not_started')
                    THEN RAISE(ABORT, 'QUEUED execution requires NULL exit_code and not_started cleanup')
                    WHEN NEW.status IN ('preparing', 'running')
                     AND (
                         NEW.exit_code IS NOT NULL
                         OR NEW.cleanup_status = 'verified'
                         OR NEW.cancellation_requested_at IS NOT NULL
                         OR NEW.cancellation_reason IS NOT NULL
                     )
                    THEN RAISE(ABORT, 'PREPARING/RUNNING execution violates runtime or cancellation invariants')
                    WHEN NEW.status = 'cancelling'
                     AND (NEW.exit_code IS NOT NULL OR NEW.cleanup_status = 'verified')
                    THEN RAISE(ABORT, 'CANCELLING execution cannot have exit_code or verified cleanup')
                    WHEN NEW.status = 'completed'
                     AND (NEW.cancellation_requested_at IS NOT NULL OR NEW.cancellation_reason IS NOT NULL)
                    THEN RAISE(ABORT, 'COMPLETED execution cannot have cancellation-request metadata')
                    WHEN OLD.status = 'cancelling'
                     AND NEW.status = 'cancelled'
                     AND (
                         NEW.cleanup_status != 'verified'
                         OR NEW.finished_at IS NULL
                         OR NEW.cancellation_requested_at IS NULL
                     )
                    THEN RAISE(ABORT, 'CANCELLING -> CANCELLED requires verified cleanup, finished_at, and cancellation_requested_at')
                    WHEN OLD.status = 'queued'
                     AND NEW.status = 'cancelled'
                     AND (
                         NEW.cleanup_status != 'not_started'
                         OR NEW.finished_at IS NULL
                         OR NEW.cancellation_requested_at IS NULL
                     )
                    THEN RAISE(ABORT, 'QUEUED -> CANCELLED requires not_started cleanup, finished_at, and cancellation_requested_at')
                    WHEN NEW.started_at IS NOT NULL
                     AND NEW.finished_at IS NOT NULL
                     AND (
                         julianday(NEW.started_at) IS NULL
                         OR julianday(NEW.finished_at) IS NULL
                         OR julianday(NEW.finished_at) < julianday(NEW.started_at)
                     )
                    THEN RAISE(ABORT, 'Execution finished_at must not precede started_at')
                END;
            END;
            """
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        return

    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_runtime_invariants_update;"))
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_runtime_invariants_update
            BEFORE UPDATE ON assessment_executions
            BEGIN
                SELECT CASE
                    WHEN NEW.status = 'queued'
                     AND (NEW.exit_code IS NOT NULL OR NEW.cleanup_status != 'not_started')
                    THEN RAISE(ABORT, 'QUEUED execution requires NULL exit_code and not_started cleanup')
                    WHEN NEW.status IN ('preparing', 'running')
                     AND (
                         NEW.exit_code IS NOT NULL
                         OR NEW.cleanup_status = 'verified'
                         OR NEW.cancellation_requested_at IS NOT NULL
                         OR NEW.cancellation_reason IS NOT NULL
                     )
                    THEN RAISE(ABORT, 'PREPARING/RUNNING execution violates runtime or cancellation invariants')
                    WHEN NEW.status = 'cancelling'
                     AND (NEW.exit_code IS NOT NULL OR NEW.cleanup_status = 'verified')
                    THEN RAISE(ABORT, 'CANCELLING execution cannot have exit_code or verified cleanup')
                    WHEN NEW.status = 'completed'
                     AND (NEW.cancellation_requested_at IS NOT NULL OR NEW.cancellation_reason IS NOT NULL)
                    THEN RAISE(ABORT, 'COMPLETED execution cannot have cancellation-request metadata')
                    WHEN NEW.started_at IS NOT NULL
                     AND NEW.finished_at IS NOT NULL
                     AND (
                         julianday(NEW.started_at) IS NULL
                         OR julianday(NEW.finished_at) IS NULL
                         OR julianday(NEW.finished_at) < julianday(NEW.started_at)
                     )
                    THEN RAISE(ABORT, 'Execution finished_at must not precede started_at')
                END;
            END;
            """
        )
    )
