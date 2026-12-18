"""Add assessment_runs table and multi-tool child columns on assessment_executions (Milestone 3).

Revision ID: 20261218_0015
Revises: 20261218_0014
Create Date: 2026-12-18 16:20:00+00:00

Forward-only migration preserving migrations 0001-0014 untouched.
Evolves `uq_assessment_executions_one_active` into standalone + per-run-slot
partial unique indexes so multiple child executions can coexist under one
`AssessmentRun` (ADR-013) while preserving single-tool standalone semantics.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0015"
down_revision: str | None = "20261218_0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_ACTIVE_RUN_SQL = "status IN ('queued', 'running', 'cancelling')"
_ACTIVE_EXEC_SQL = "status IN ('queued', 'preparing', 'running', 'cancelling')"


def upgrade() -> None:
    op.create_table(
        "assessment_runs",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "assessment_id",
            sa.String(length=36),
            sa.ForeignKey("assessments.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "engagement_id",
            sa.String(length=36),
            sa.ForeignKey("engagements.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "target_id",
            sa.String(length=36),
            sa.ForeignKey("targets.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "execution_mode",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'sequential'"),
        ),
        sa.Column(
            "max_concurrency",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("selected_tools_json", sa.JSON(), nullable=False),
        sa.Column("total_children", sa.Integer(), nullable=False),
        sa.Column(
            "completed_children",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "failed_children",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "cancelled_children",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "blocked_children",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("cancellation_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancellation_reason", sa.String(length=512), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "execution_mode IN ('sequential', 'controlled_parallel')",
            name="ck_assessment_runs_valid_run_execution_mode",
        ),
        sa.CheckConstraint(
            "max_concurrency >= 1 AND max_concurrency <= 2",
            name="ck_assessment_runs_bounded_run_concurrency",
        ),
        sa.CheckConstraint(
            "execution_mode != 'sequential' OR max_concurrency = 1",
            name="ck_assessment_runs_sequential_run_concurrency_one",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'cancelling', 'completed', "
            "'partial_success', 'failed', 'cancelled')",
            name="ck_assessment_runs_valid_run_status",
        ),
        sa.CheckConstraint(
            "total_children >= 1 AND total_children <= 8",
            name="ck_assessment_runs_bounded_run_children",
        ),
        sa.CheckConstraint(
            "completed_children >= 0",
            name="ck_assessment_runs_nonneg_completed_children",
        ),
        sa.CheckConstraint(
            "failed_children >= 0",
            name="ck_assessment_runs_nonneg_failed_children",
        ),
        sa.CheckConstraint(
            "cancelled_children >= 0",
            name="ck_assessment_runs_nonneg_cancelled_children",
        ),
        sa.CheckConstraint(
            "blocked_children >= 0",
            name="ck_assessment_runs_nonneg_blocked_children",
        ),
    )
    op.create_index(
        "uq_assessment_runs_one_active",
        "assessment_runs",
        ["assessment_id"],
        unique=True,
        sqlite_where=sa.text(_ACTIVE_RUN_SQL),
        postgresql_where=sa.text(_ACTIVE_RUN_SQL),
    )
    op.create_index(
        "ix_assessment_runs_assessment_created",
        "assessment_runs",
        ["assessment_id", "created_at"],
    )
    op.create_index("ix_assessment_runs_status", "assessment_runs", ["status"])

    # Extend assessment_executions with nullable multi-tool run columns.
    op.add_column("assessment_executions", sa.Column("run_id", sa.String(length=36), nullable=True))
    op.add_column(
        "assessment_executions", sa.Column("tool_slot_index", sa.Integer(), nullable=True)
    )
    op.add_column(
        "assessment_executions", sa.Column("tool_profile_id", sa.String(length=36), nullable=True)
    )
    op.add_column(
        "assessment_executions",
        sa.Column("tool_environment_id", sa.String(length=36), nullable=True),
    )
    op.add_column(
        "assessment_executions", sa.Column("tool_commit_sha", sa.String(length=64), nullable=True)
    )
    op.add_column(
        "assessment_executions", sa.Column("llm_provider_id", sa.String(length=36), nullable=True)
    )
    op.add_column(
        "assessment_executions", sa.Column("llm_model_id", sa.String(length=128), nullable=True)
    )

    op.drop_index("uq_assessment_executions_one_active", table_name="assessment_executions")
    op.create_index(
        "uq_assessment_executions_one_active_standalone",
        "assessment_executions",
        ["assessment_id"],
        unique=True,
        sqlite_where=sa.text(f"run_id IS NULL AND {_ACTIVE_EXEC_SQL}"),
        postgresql_where=sa.text(f"run_id IS NULL AND {_ACTIVE_EXEC_SQL}"),
    )
    op.create_index(
        "uq_assessment_executions_one_active_per_slot",
        "assessment_executions",
        ["run_id", "tool_slot_index"],
        unique=True,
        sqlite_where=sa.text(f"run_id IS NOT NULL AND {_ACTIVE_EXEC_SQL}"),
        postgresql_where=sa.text(f"run_id IS NOT NULL AND {_ACTIVE_EXEC_SQL}"),
    )
    op.create_index(
        "ix_assessment_executions_run_slot",
        "assessment_executions",
        ["run_id", "tool_slot_index"],
    )

    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        op.execute(
            """
            CREATE TRIGGER trg_assessment_runs_no_delete
            BEFORE DELETE ON assessment_runs
            BEGIN
                SELECT RAISE(ABORT, 'assessment_runs records cannot be deleted');
            END;
            """
        )
        op.execute(
            """
            CREATE TRIGGER trg_assessment_executions_run_slot_insert
            BEFORE INSERT ON assessment_executions
            BEGIN
                SELECT CASE
                    WHEN NEW.run_id IS NOT NULL AND (NEW.tool_slot_index IS NULL OR NEW.tool_slot_index < 0) THEN
                        RAISE(ABORT, 'tool_slot_index must be >= 0 when run_id is set')
                    WHEN NEW.run_id IS NULL AND NEW.tool_slot_index IS NOT NULL THEN
                        RAISE(ABORT, 'tool_slot_index requires run_id')
                    WHEN NEW.run_id IS NOT NULL AND NOT EXISTS (
                        SELECT 1 FROM assessment_runs r
                        WHERE r.id = NEW.run_id AND r.assessment_id = NEW.assessment_id
                    ) THEN
                        RAISE(ABORT, 'execution run_id must belong to the same assessment')
                END;
            END;
            """
        )
        op.execute(
            """
            CREATE TRIGGER trg_assessment_executions_run_slot_update
            BEFORE UPDATE ON assessment_executions
            BEGIN
                SELECT CASE
                    WHEN OLD.run_id IS NOT NEW.run_id OR OLD.tool_slot_index IS NOT NEW.tool_slot_index THEN
                        RAISE(ABORT, 'execution run_id and tool_slot_index are immutable')
                END;
            END;
            """
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS trg_assessment_executions_run_slot_update")
        op.execute("DROP TRIGGER IF EXISTS trg_assessment_executions_run_slot_insert")
        op.execute("DROP TRIGGER IF EXISTS trg_assessment_runs_no_delete")

    op.drop_index("ix_assessment_executions_run_slot", table_name="assessment_executions")
    op.drop_index(
        "uq_assessment_executions_one_active_per_slot", table_name="assessment_executions"
    )
    op.drop_index(
        "uq_assessment_executions_one_active_standalone", table_name="assessment_executions"
    )
    op.create_index(
        "uq_assessment_executions_one_active",
        "assessment_executions",
        ["assessment_id"],
        unique=True,
        sqlite_where=sa.text(_ACTIVE_EXEC_SQL),
        postgresql_where=sa.text(_ACTIVE_EXEC_SQL),
    )

    for col in (
        "llm_model_id",
        "llm_provider_id",
        "tool_commit_sha",
        "tool_environment_id",
        "tool_profile_id",
        "tool_slot_index",
        "run_id",
    ):
        op.drop_column("assessment_executions", col)

    op.drop_index("ix_assessment_runs_status", table_name="assessment_runs")
    op.drop_index("ix_assessment_runs_assessment_created", table_name="assessment_runs")
    op.drop_index("uq_assessment_runs_one_active", table_name="assessment_runs")
    op.drop_table("assessment_runs")
