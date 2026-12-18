"""Harden assessment_executions integrity triggers (Phase 3D.1.2).

Revision ID: 20261218_0008
Revises: 20261218_0007
Create Date: 2026-12-18 10:55:00+00:00

Remediates Phase 3D.1.1 audit findings on SQLite without rewriting migration 0007
or modifying existing rows:
- M-1: Rejects exit_code on active states and cleanup_status='verified' on active states
  (and non-'not_started' cleanup_status on QUEUED).
- M-2: Requires referenced Checkpoint B snapshot `decision_outcome = 'allow'` whenever
  `NEW.checkpoint_b_outcome = 'allow'` (while still allowing POLICY_BLOCKED executions
  to reference an offline ALLOW snapshot downgraded by DNS validation).
- L-1: Rejects cancellation_requested_at / cancellation_reason on PREPARING, RUNNING,
  and COMPLETED rows.
- L-2: Protects created_at, checkpoint_b_reason_codes_json, tool_config_json, and
  timeout_seconds from post-insert mutation and enforces finished_at >= started_at.
- L-3: Requires parent Assessment status='policy_verified' on INSERT for every
  execution status other than POLICY_BLOCKED.

PostgreSQL parity note:
These triggers are SQLite-specific; equivalent PostgreSQL PL/pgSQL triggers and
CHECK constraints will be added when PostgreSQL deployment mode is enabled.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0008"
down_revision: str | None = "20261218_0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        return

    # Replace triggers from 0007 with hardened versions (preserving all table data).
    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_matches_assessment_and_snap_a;"))
    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_snap_b_belongs_to_context;"))
    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_immutable_and_transitions_update;"))

    # L-3: Parent assessment must match context & Checkpoint A snapshot, and must be
    # policy_verified for any non-policy_blocked execution.
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_matches_assessment_and_snap_a
            BEFORE INSERT ON assessment_executions
            WHEN NOT EXISTS (
                SELECT 1 FROM assessments
                WHERE id = NEW.assessment_id
                  AND engagement_id = NEW.engagement_id
                  AND target_id = NEW.target_id
                  AND checkpoint_a_snapshot_id = NEW.checkpoint_a_snapshot_id
                  AND (NEW.status = 'policy_blocked' OR status = 'policy_verified')
            )
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Execution must match parent Assessment context, Checkpoint A snapshot, and policy_verified status'
                );
            END;
            """
        )
    )

    # M-2: Checkpoint B snapshot must match engagement, target, pre_execution checkpoint,
    # and have decision_outcome='allow' whenever checkpoint_b_outcome='allow'.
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

    # M-1, L-1, L-2 (timestamp ordering) on INSERT.
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_runtime_invariants_insert
            BEFORE INSERT ON assessment_executions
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

    # M-1, L-1, L-2 (timestamp ordering) on UPDATE.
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

    # L-2: Hardened immutability (adds created_at, checkpoint_b_reason_codes_json,
    # tool_config_json, timeout_seconds) + terminal immutability + transition matrix.
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_immutable_and_transitions_update
            BEFORE UPDATE ON assessment_executions
            BEGIN
                SELECT CASE
                    WHEN NEW.id != OLD.id
                      OR NEW.assessment_id != OLD.assessment_id
                      OR NEW.engagement_id != OLD.engagement_id
                      OR NEW.target_id != OLD.target_id
                      OR NEW.attempt_number != OLD.attempt_number
                      OR NEW.checkpoint_a_snapshot_id != OLD.checkpoint_a_snapshot_id
                      OR NEW.checkpoint_b_snapshot_id != OLD.checkpoint_b_snapshot_id
                      OR NEW.checkpoint_b_outcome != OLD.checkpoint_b_outcome
                      OR NEW.checkpoint_b_reason_codes_json != OLD.checkpoint_b_reason_codes_json
                      OR NEW.tool_id != OLD.tool_id
                      OR NEW.tool_version != OLD.tool_version
                      OR (
                          (NEW.tool_image_digest IS NULL) != (OLD.tool_image_digest IS NULL)
                          OR (NEW.tool_image_digest IS NOT NULL AND NEW.tool_image_digest != OLD.tool_image_digest)
                      )
                      OR NEW.tool_config_json != OLD.tool_config_json
                      OR NEW.timeout_seconds != OLD.timeout_seconds
                      OR NEW.created_at != OLD.created_at
                      OR NEW.allows_execution != 0
                    THEN RAISE(
                        ABORT,
                        'Execution identity, provenance, config, created_at, and allows_execution=0 are immutable'
                    )
                    WHEN OLD.status IN ('policy_blocked', 'completed', 'failed', 'cancelled', 'timed_out')
                    THEN RAISE(ABORT, 'Execution in terminal status is immutable')
                    WHEN OLD.status = 'queued'
                     AND NEW.status NOT IN ('queued', 'preparing', 'cancelled', 'failed')
                    THEN RAISE(ABORT, 'Invalid execution transition from queued')
                    WHEN OLD.status = 'preparing'
                     AND NEW.status NOT IN ('preparing', 'running', 'cancelling', 'failed', 'timed_out')
                    THEN RAISE(ABORT, 'Invalid execution transition from preparing')
                    WHEN OLD.status = 'running'
                     AND NEW.status NOT IN ('running', 'completed', 'cancelling', 'failed', 'timed_out')
                    THEN RAISE(ABORT, 'Invalid execution transition from running')
                    WHEN OLD.status = 'cancelling'
                     AND NEW.status NOT IN ('cancelling', 'cancelled', 'failed')
                    THEN RAISE(ABORT, 'Invalid execution transition from cancelling')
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
    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_runtime_invariants_insert;"))
    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_immutable_and_transitions_update;"))
    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_snap_b_belongs_to_context;"))
    op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_matches_assessment_and_snap_a;"))

    # Restore exact 0007 triggers.
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_matches_assessment_and_snap_a
            BEFORE INSERT ON assessment_executions
            WHEN NOT EXISTS (
                SELECT 1 FROM assessments
                WHERE id = NEW.assessment_id
                  AND engagement_id = NEW.engagement_id
                  AND target_id = NEW.target_id
                  AND checkpoint_a_snapshot_id = NEW.checkpoint_a_snapshot_id
            )
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Execution engagement_id, target_id, and checkpoint_a_snapshot_id must match parent Assessment'
                );
            END;
            """
        )
    )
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
            )
            BEGIN
                SELECT RAISE(
                    ABORT,
                    'Execution checkpoint_b_snapshot_id must match engagement, target, and pre_execution'
                );
            END;
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_executions_immutable_and_transitions_update
            BEFORE UPDATE ON assessment_executions
            BEGIN
                SELECT CASE
                    WHEN NEW.id != OLD.id
                      OR NEW.assessment_id != OLD.assessment_id
                      OR NEW.engagement_id != OLD.engagement_id
                      OR NEW.target_id != OLD.target_id
                      OR NEW.attempt_number != OLD.attempt_number
                      OR NEW.checkpoint_a_snapshot_id != OLD.checkpoint_a_snapshot_id
                      OR NEW.checkpoint_b_snapshot_id != OLD.checkpoint_b_snapshot_id
                      OR NEW.checkpoint_b_outcome != OLD.checkpoint_b_outcome
                      OR NEW.tool_id != OLD.tool_id
                      OR NEW.tool_version != OLD.tool_version
                      OR (
                          (NEW.tool_image_digest IS NULL) != (OLD.tool_image_digest IS NULL)
                          OR (NEW.tool_image_digest IS NOT NULL AND NEW.tool_image_digest != OLD.tool_image_digest)
                      )
                      OR NEW.allows_execution != 0
                    THEN RAISE(
                        ABORT,
                        'Execution identity, provenance, tool metadata, and allows_execution=0 are immutable'
                    )
                    WHEN OLD.status IN ('policy_blocked', 'completed', 'failed', 'cancelled', 'timed_out')
                    THEN RAISE(ABORT, 'Execution in terminal status is immutable')
                    WHEN OLD.status = 'queued'
                     AND NEW.status NOT IN ('queued', 'preparing', 'cancelled', 'failed')
                    THEN RAISE(ABORT, 'Invalid execution transition from queued')
                    WHEN OLD.status = 'preparing'
                     AND NEW.status NOT IN ('preparing', 'running', 'cancelling', 'failed', 'timed_out')
                    THEN RAISE(ABORT, 'Invalid execution transition from preparing')
                    WHEN OLD.status = 'running'
                     AND NEW.status NOT IN ('running', 'completed', 'cancelling', 'failed', 'timed_out')
                    THEN RAISE(ABORT, 'Invalid execution transition from running')
                    WHEN OLD.status = 'cancelling'
                     AND NEW.status NOT IN ('cancelling', 'cancelled', 'failed')
                    THEN RAISE(ABORT, 'Invalid execution transition from cancelling')
                END;
            END;
            """
        )
    )
