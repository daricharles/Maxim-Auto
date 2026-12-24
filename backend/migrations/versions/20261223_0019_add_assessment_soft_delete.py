"""Add soft-deletion timestamp, run preparation state, and SQLite integrity triggers.

Revision ID: 20261223_0019
Revises: 20261220_0018
Create Date: 2026-12-23 23:35:00+00:00

Schema changes:
- Adds nullable `assessments.deleted_at` and index `ix_assessments_engagement_deleted_created`.
- Adds `assessment_runs.preparation_state` (`'preparing'`, `'ready'`, `'failed'`,
  `'cancelled'`, default `'ready'`) to persist multi-tool slot preparation state.

Hard-delete vs. soft-delete protections:
- Physical `DELETE` on `assessments` remains independently prohibited by
  `trg_assessments_no_delete` (created in migration `20261218_0006`).
- Soft-deletion concurrency and invariants are enforced by `AssessmentService.delete_assessment()`
  acquiring SQLite `BEGIN IMMEDIATE` write serialization together with the six SQLite triggers
  created in this migration:
  - `trg_assessments_no_deleted_insert`: rejects inserting an assessment already marked deleted.
  - `trg_assessments_immutable_invariants_update`: prevents altering fields other than
    `deleted_at`/`updated_at` on soft delete, prevents modifying or undeleting a deleted row,
    and blocks soft deletion while any execution is active, any multi-tool run is active or
    still preparing tool slots, or any execution cleanup is unresolved.
  - `trg_executions_block_deleted_assessment_insert`: blocks inserting executions for a
    soft-deleted assessment.
  - `trg_executions_block_stopped_run_insert`: blocks queuing a child execution for a
    multi-tool run that is cancelling, cancelled, failed, completed, partial_success, has
    `cancellation_requested_at` set, or is no longer in `preparation_state='preparing'`.
  - `trg_assessment_runs_block_deleted_assessment_insert`: blocks inserting multi-tool runs
    for a soft-deleted assessment.
  - `trg_assessment_runs_lifecycle_invariants_update`: makes run identity immutable, blocks
    terminal `status` changes/regressions, and enforces one-way `preparation_state`
    transitions out of `'preparing'`.

Non-SQLite dialects:
- On non-SQLite dialects (such as PostgreSQL), `upgrade()` adds only the columns and index
  without creating SQLite triggers. `AssessmentService.delete_assessment()` therefore fails
  closed with `ServiceUnavailableError` (HTTP 503, `unsupported_database_dialect`) because
  coordinated write serialization and equivalent database-level triggers are not implemented
  or tested for non-SQLite dialects.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from app.db.migration_guard import require_nothing_to_lose

revision: str = "20261223_0019"
down_revision: str | None = "20261220_0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.add_column(
        "assessments",
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_assessments_engagement_deleted_created",
        "assessments",
        ["engagement_id", "deleted_at", "created_at"],
        unique=False,
    )
    op.execute(
        "ALTER TABLE assessment_runs ADD COLUMN preparation_state VARCHAR(16) "
        "NOT NULL DEFAULT 'ready' "
        "CHECK (preparation_state IN ('preparing', 'ready', 'failed', 'cancelled'))"
    )

    if is_sqlite:
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_assessments_no_deleted_insert
                BEFORE INSERT ON assessments
                WHEN NEW.deleted_at IS NOT NULL
                BEGIN
                    SELECT RAISE(ABORT, 'Assessments cannot be inserted already deleted');
                END;
                """
            )
        )
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_assessments_immutable_invariants_update;"))
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_assessments_immutable_invariants_update
                BEFORE UPDATE ON assessments
                BEGIN
                    SELECT CASE
                        WHEN NEW.id != OLD.id
                          OR NEW.engagement_id != OLD.engagement_id
                          OR NEW.target_id != OLD.target_id
                          OR (
                              (NEW.checkpoint_a_snapshot_id IS NULL) != (OLD.checkpoint_a_snapshot_id IS NULL)
                              OR (NEW.checkpoint_a_snapshot_id IS NOT NULL AND NEW.checkpoint_a_snapshot_id != OLD.checkpoint_a_snapshot_id)
                          )
                          OR NEW.allows_execution != 0
                        THEN RAISE(ABORT, 'Assessment identity, references, and allows_execution=0 are immutable')
                        WHEN NEW.cancelled_at IS NOT NULL
                         AND julianday(NEW.cancelled_at) IS NULL
                        THEN RAISE(ABORT, 'Assessment cancelled_at must be a valid timestamp')
                        WHEN OLD.deleted_at IS NOT NULL
                        THEN RAISE(ABORT, 'Deleted assessment is immutable')
                        WHEN NEW.deleted_at IS NOT NULL
                         AND julianday(NEW.deleted_at) IS NULL
                        THEN RAISE(ABORT, 'Assessment deleted_at must be a valid timestamp')
                        WHEN OLD.deleted_at IS NULL
                         AND NEW.deleted_at IS NOT NULL
                         AND (
                             NEW.name != OLD.name
                             OR NEW.description IS NOT OLD.description
                             OR NEW.status != OLD.status
                             OR NEW.checkpoint_a_outcome != OLD.checkpoint_a_outcome
                             OR NEW.checkpoint_a_reason_codes_json != OLD.checkpoint_a_reason_codes_json
                             OR NEW.cancelled_at IS NOT OLD.cancelled_at
                             OR NEW.cancellation_reason IS NOT OLD.cancellation_reason
                             OR NEW.created_at != OLD.created_at
                         )
                        THEN RAISE(ABORT, 'Soft-deleting an assessment may only set deleted_at and updated_at')
                        WHEN OLD.deleted_at IS NULL
                         AND NEW.deleted_at IS NOT NULL
                         AND EXISTS (
                             SELECT 1 FROM assessment_executions
                             WHERE assessment_id = OLD.id
                               AND status IN ('queued', 'preparing', 'running', 'cancelling')
                         )
                        THEN RAISE(ABORT, 'Assessment cannot be deleted while an execution is active')
                        WHEN OLD.deleted_at IS NULL
                         AND NEW.deleted_at IS NOT NULL
                         AND EXISTS (
                             SELECT 1 FROM assessment_runs
                             WHERE assessment_id = OLD.id
                               AND (
                                   status IN ('queued', 'running', 'cancelling')
                                   OR preparation_state = 'preparing'
                               )
                         )
                        THEN RAISE(ABORT, 'Assessment cannot be deleted while a multi-tool run is active')
                        WHEN OLD.deleted_at IS NULL
                         AND NEW.deleted_at IS NOT NULL
                         AND EXISTS (
                             SELECT 1
                             FROM assessment_executions ae
                             LEFT JOIN execution_cleanup_tasks ct ON ct.execution_id = ae.id
                             WHERE ae.assessment_id = OLD.id
                               AND (
                                   (ct.execution_id IS NOT NULL AND ct.state != 'verified')
                                   OR (ct.execution_id IS NULL AND ae.cleanup_status IN ('pending', 'failed'))
                               )
                         )
                        THEN RAISE(ABORT, 'Assessment cannot be deleted while execution cleanup is unresolved')
                        WHEN OLD.deleted_at IS NULL
                         AND NEW.deleted_at IS NULL
                         AND OLD.status IN ('policy_denied', 'policy_indeterminate', 'cancelled')
                        THEN RAISE(ABORT, 'Assessment in terminal status is immutable')
                        WHEN OLD.deleted_at IS NULL
                         AND NEW.deleted_at IS NULL
                         AND OLD.status = 'policy_verified'
                         AND NEW.status NOT IN ('cancelled', 'policy_indeterminate')
                        THEN RAISE(ABORT, 'POLICY_VERIFIED assessment may transition only to cancelled or policy_indeterminate')
                    END;
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_executions_block_deleted_assessment_insert
                BEFORE INSERT ON assessment_executions
                WHEN EXISTS (
                    SELECT 1 FROM assessments
                    WHERE id = NEW.assessment_id
                      AND deleted_at IS NOT NULL
                )
                BEGIN
                    SELECT RAISE(ABORT, 'Cannot create execution for a deleted assessment');
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_assessment_runs_block_deleted_assessment_insert
                BEFORE INSERT ON assessment_runs
                WHEN EXISTS (
                    SELECT 1 FROM assessments
                    WHERE id = NEW.assessment_id
                      AND deleted_at IS NOT NULL
                )
                BEGIN
                    SELECT RAISE(ABORT, 'Cannot create assessment run for a deleted assessment');
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_executions_block_stopped_run_insert
                BEFORE INSERT ON assessment_executions
                WHEN NEW.run_id IS NOT NULL
                 AND NEW.status = 'queued'
                 AND NOT EXISTS (
                     SELECT 1 FROM assessment_runs
                     WHERE id = NEW.run_id
                       AND status IN ('queued', 'running')
                       AND cancellation_requested_at IS NULL
                       AND preparation_state = 'preparing'
                 )
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'Cannot queue child execution for a cancelled, failed, or non-preparing run'
                    );
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_assessment_runs_lifecycle_invariants_update
                BEFORE UPDATE ON assessment_runs
                BEGIN
                    SELECT CASE
                        WHEN NEW.id != OLD.id
                          OR NEW.assessment_id != OLD.assessment_id
                          OR NEW.engagement_id != OLD.engagement_id
                          OR NEW.target_id != OLD.target_id
                        THEN RAISE(ABORT, 'Assessment run identity and references are immutable')
                        WHEN OLD.status IN ('completed', 'partial_success', 'failed', 'cancelled')
                         AND NEW.status != OLD.status
                        THEN RAISE(ABORT, 'Terminal assessment run status cannot change or regress')
                        WHEN OLD.preparation_state IN ('ready', 'failed', 'cancelled')
                         AND NEW.preparation_state != OLD.preparation_state
                        THEN RAISE(ABORT, 'Finalized assessment run preparation_state is immutable')
                    END;
                END;
                """
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    require_nothing_to_lose(bind)
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        op.execute(
            sa.text("DROP TRIGGER IF EXISTS trg_assessment_runs_lifecycle_invariants_update;")
        )
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_executions_block_stopped_run_insert;"))
        op.execute(
            sa.text("DROP TRIGGER IF EXISTS trg_assessment_runs_block_deleted_assessment_insert;")
        )
        op.execute(
            sa.text("DROP TRIGGER IF EXISTS trg_executions_block_deleted_assessment_insert;")
        )
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_assessments_no_deleted_insert;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_assessments_immutable_invariants_update;"))
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_assessments_immutable_invariants_update
                BEFORE UPDATE ON assessments
                BEGIN
                    SELECT CASE
                        WHEN NEW.id != OLD.id
                          OR NEW.engagement_id != OLD.engagement_id
                          OR NEW.target_id != OLD.target_id
                          OR (
                              (NEW.checkpoint_a_snapshot_id IS NULL) != (OLD.checkpoint_a_snapshot_id IS NULL)
                              OR (NEW.checkpoint_a_snapshot_id IS NOT NULL AND NEW.checkpoint_a_snapshot_id != OLD.checkpoint_a_snapshot_id)
                          )
                          OR NEW.allows_execution != 0
                        THEN RAISE(ABORT, 'Assessment identity, references, and allows_execution=0 are immutable')
                        WHEN NEW.cancelled_at IS NOT NULL
                         AND julianday(NEW.cancelled_at) IS NULL
                        THEN RAISE(ABORT, 'Assessment cancelled_at must be a valid timestamp')
                        WHEN OLD.status IN ('policy_denied', 'policy_indeterminate', 'cancelled')
                        THEN RAISE(ABORT, 'Assessment in terminal status is immutable')
                        WHEN OLD.status = 'policy_verified'
                         AND NEW.status NOT IN ('cancelled', 'policy_indeterminate')
                        THEN RAISE(ABORT, 'POLICY_VERIFIED assessment may transition only to cancelled or policy_indeterminate')
                    END;
                END;
                """
            )
        )

    op.execute("ALTER TABLE assessment_runs DROP COLUMN preparation_state")
    op.drop_index("ix_assessments_engagement_deleted_created", table_name="assessments")
    op.drop_column("assessments", "deleted_at")
