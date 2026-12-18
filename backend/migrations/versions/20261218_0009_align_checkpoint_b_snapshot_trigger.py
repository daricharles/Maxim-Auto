"""Align Checkpoint B snapshot trigger with Schema v1.0 offline decision semantics (Phase 3D.2.1).

Revision ID: 20261218_0009
Revises: 20261218_0008
Create Date: 2026-12-18 11:30:00+00:00

In Snapshot Schema v1.0, `EngagementPolicyEvaluator` always returns
`PolicyOutcome.INDETERMINATE` (with `SCOPE_MATCHED_OFFLINE`) for passing offline
evaluations and `PolicyOutcome.DENY` for offline denials; it never returns
`PolicyOutcome.ALLOW`. `PolicyCheckpointService.evaluate_checkpoint_b()` then
composes `PolicyOutcome.ALLOW` from an offline non-DENY (`INDETERMINATE` +
`SCOPE_MATCHED_OFFLINE`) snapshot combined with valid DNS validation (or a
non-DNS target).

Migration 0008's `trg_executions_snap_b_belongs_to_context` checked
`decision_outcome = 'allow'`, which rejected every genuine Checkpoint B `ALLOW`
snapshot produced by `PolicySnapshotService`. This forward-only migration
updates the trigger to require `decision_outcome != 'deny'` whenever
`NEW.checkpoint_b_outcome = 'allow'`, preserving the prohibition against
forging an `ALLOW` execution from an offline `DENY` snapshot while leaving
migrations 0001-0008 untouched.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0009"
down_revision: str | None = "20261218_0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        return

    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_snap_b_belongs_to_context;"))
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_snap_b_belongs_to_context
            BEFORE INSERT ON assessment_executions
            WHEN NOT EXISTS (
                SELECT 1 FROM policy_snapshots
                WHERE id = NEW.checkpoint_b_snapshot_id
                  AND engagement_id = NEW.engagement_id
                  AND target_id = NEW.target_id
                  AND checkpoint = 'pre_execution'
                  AND (NEW.checkpoint_b_outcome != 'allow' OR decision_outcome != 'deny')
            )
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Execution checkpoint_b_snapshot_id must match context, pre_execution, and allow outcome consistency'
                );
            END;
            """
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        return

    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_snap_b_belongs_to_context;"))
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_snap_b_belongs_to_context
            BEFORE INSERT ON assessment_executions
            WHEN NOT EXISTS (
                SELECT 1 FROM policy_snapshots
                WHERE id = NEW.checkpoint_b_snapshot_id
                  AND engagement_id = NEW.engagement_id
                  AND target_id = NEW.target_id
                  AND checkpoint = 'pre_execution'
                  AND (NEW.checkpoint_b_outcome != 'allow' OR decision_outcome = 'allow')
            )
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Execution checkpoint_b_snapshot_id must match context, pre_execution, and allow outcome consistency'
                );
            END;
            """
        )
    )
