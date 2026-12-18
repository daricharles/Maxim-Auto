"""Add assessment_executions table with SQLite integrity triggers (Phase 3D.1).

Revision ID: 20261218_0007
Revises: 20261218_0006
Create Date: 2026-12-18 10:45:00+00:00

Note on database portability:
- Standard CHECK constraints, foreign keys (ON DELETE RESTRICT), unique attempt numbering,
  and the partial unique active-execution index apply on both SQLite and PostgreSQL.
- The cross-table provenance, terminal-immutability, transition-matrix, and no-delete
  triggers below are SQLite-specific. Equivalent PostgreSQL PL/pgSQL BEFORE INSERT/UPDATE/DELETE
  triggers will be required when PostgreSQL deployment mode is enabled.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0007"
down_revision: str | None = "20261218_0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ACTIVE_STATUSES_SQL = "status IN ('queued', 'preparing', 'running', 'cancelling')"


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.create_table(
        "assessment_executions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("assessment_id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("checkpoint_a_snapshot_id", sa.String(length=36), nullable=False),
        sa.Column("checkpoint_b_snapshot_id", sa.String(length=36), nullable=False),
        sa.Column("checkpoint_b_outcome", sa.String(length=32), nullable=False),
        sa.Column("checkpoint_b_reason_codes_json", sa.JSON(), nullable=False),
        sa.Column(
            "allows_execution",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("tool_id", sa.String(length=128), nullable=False),
        sa.Column("tool_version", sa.String(length=64), nullable=False),
        sa.Column("tool_image_digest", sa.String(length=128), nullable=True),
        sa.Column("tool_config_json", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("worker_id", sa.String(length=128), nullable=True),
        sa.Column("container_id", sa.String(length=128), nullable=True),
        sa.Column("network_id", sa.String(length=128), nullable=True),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column(
            "cleanup_status",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'not_started'"),
        ),
        sa.Column(
            "timeout_seconds",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("300"),
        ),
        sa.Column("cancellation_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancellation_reason", sa.String(length=512), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('policy_blocked', 'queued', 'preparing', 'running', "
            "'cancelling', 'completed', 'failed', 'cancelled', 'timed_out')",
            name=op.f("ck_assessment_executions_valid_execution_status"),
        ),
        sa.CheckConstraint(
            "checkpoint_b_outcome IN ('allow', 'deny', 'indeterminate')",
            name=op.f("ck_assessment_executions_valid_checkpoint_b_outcome"),
        ),
        sa.CheckConstraint(
            "cleanup_status IN ('not_started', 'pending', 'verified', 'failed')",
            name=op.f("ck_assessment_executions_valid_cleanup_status"),
        ),
        sa.CheckConstraint(
            "attempt_number >= 1",
            name=op.f("ck_assessment_executions_positive_attempt_number"),
        ),
        sa.CheckConstraint(
            "timeout_seconds >= 1 AND timeout_seconds <= 1800",
            name=op.f("ck_assessment_executions_bounded_timeout_seconds"),
        ),
        sa.CheckConstraint(
            "allows_execution = 0",
            name=op.f("ck_assessment_executions_execution_disabled_phase_3d1"),
        ),
        sa.CheckConstraint(
            "("
            "(status = 'policy_blocked' "
            "AND checkpoint_b_outcome IN ('deny', 'indeterminate') "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND cleanup_status = 'not_started' "
            "AND worker_id IS NULL AND container_id IS NULL AND network_id IS NULL "
            "AND exit_code IS NULL AND started_at IS NULL AND heartbeat_at IS NULL "
            "AND cancellation_requested_at IS NULL AND cancellation_reason IS NULL) "
            "OR (status = 'queued' "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND container_id IS NULL AND network_id IS NULL AND exit_code IS NULL "
            "AND started_at IS NULL AND finished_at IS NULL "
            "AND cancellation_requested_at IS NULL AND cancellation_reason IS NULL) "
            "OR (status IN ('preparing', 'running') "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND finished_at IS NULL) "
            "OR (status = 'cancelling' "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND cancellation_requested_at IS NOT NULL AND finished_at IS NULL) "
            "OR (status IN ('completed', 'failed', 'timed_out') "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND finished_at IS NOT NULL) "
            "OR (status = 'cancelled' "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND cancellation_requested_at IS NOT NULL AND finished_at IS NOT NULL)"
            ")",
            name=op.f("ck_assessment_executions_valid_execution_cross_field_invariants"),
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"],
            ["assessments.id"],
            name=op.f("fk_assessment_executions_assessment_id_assessments"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_assessment_executions_engagement_id_engagements"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name=op.f("fk_assessment_executions_target_id_targets"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["checkpoint_a_snapshot_id"],
            ["policy_snapshots.id"],
            name=op.f("fk_assessment_executions_checkpoint_a_snapshot_id_policy_snapshots"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["checkpoint_b_snapshot_id"],
            ["policy_snapshots.id"],
            name=op.f("fk_assessment_executions_checkpoint_b_snapshot_id_policy_snapshots"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assessment_executions")),
        sa.UniqueConstraint(
            "assessment_id",
            "attempt_number",
            name="uq_assessment_executions_attempt",
        ),
    )

    op.create_index(
        op.f("ix_assessment_executions_assessment_id"),
        "assessment_executions",
        ["assessment_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_assessment_executions_engagement_id"),
        "assessment_executions",
        ["engagement_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_assessment_executions_target_id"),
        "assessment_executions",
        ["target_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_assessment_executions_checkpoint_a_snapshot_id"),
        "assessment_executions",
        ["checkpoint_a_snapshot_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_assessment_executions_checkpoint_b_snapshot_id"),
        "assessment_executions",
        ["checkpoint_b_snapshot_id"],
        unique=False,
    )
    op.create_index(
        "ix_assessment_executions_assessment_created",
        "assessment_executions",
        ["assessment_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_assessment_executions_status",
        "assessment_executions",
        ["status"],
        unique=False,
    )
    op.create_index(
        "uq_assessment_executions_one_active",
        "assessment_executions",
        ["assessment_id"],
        unique=True,
        sqlite_where=sa.text(ACTIVE_STATUSES_SQL),
        postgresql_where=sa.text(ACTIVE_STATUSES_SQL),
    )

    if is_sqlite:
        # 1) Execution must match parent Assessment's engagement, target, and Checkpoint A snapshot.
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
        # 2) Checkpoint B snapshot must belong to the same engagement & target and have checkpoint='pre_execution'.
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
        # 3) Immutable provenance, immutable terminal states, and strict transition matrix on UPDATE.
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
        # 4) Execution history is append-only; deletion is prohibited.
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_executions_no_delete
                BEFORE DELETE ON assessment_executions
                BEGIN
                    SELECT RAISE(ABORT, 'Assessment executions cannot be deleted');
                END;
                """
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_no_delete;"))
        op.execute(
            sa.text("DROP TRIGGER IF EXISTS trg_executions_immutable_and_transitions_update;")
        )
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_snap_b_belongs_to_context;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_matches_assessment_and_snap_a;"))

    op.drop_index("uq_assessment_executions_one_active", table_name="assessment_executions")
    op.drop_index("ix_assessment_executions_status", table_name="assessment_executions")
    op.drop_index(
        "ix_assessment_executions_assessment_created",
        table_name="assessment_executions",
    )
    op.drop_index(
        op.f("ix_assessment_executions_checkpoint_b_snapshot_id"),
        table_name="assessment_executions",
    )
    op.drop_index(
        op.f("ix_assessment_executions_checkpoint_a_snapshot_id"),
        table_name="assessment_executions",
    )
    op.drop_index(
        op.f("ix_assessment_executions_target_id"),
        table_name="assessment_executions",
    )
    op.drop_index(
        op.f("ix_assessment_executions_engagement_id"),
        table_name="assessment_executions",
    )
    op.drop_index(
        op.f("ix_assessment_executions_assessment_id"),
        table_name="assessment_executions",
    )
    op.drop_table("assessment_executions")
