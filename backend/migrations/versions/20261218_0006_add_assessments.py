"""Add policy-gated assessments table with SQLite integrity triggers (Phase 3C.1).

Revision ID: 20261218_0006
Revises: 20261218_0005
Create Date: 2026-12-18 09:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0006"
down_revision: str | None = "20261218_0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.create_table(
        "assessments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("checkpoint_a_outcome", sa.String(length=32), nullable=False),
        sa.Column("checkpoint_a_reason_codes_json", sa.JSON(), nullable=False),
        sa.Column("checkpoint_a_snapshot_id", sa.String(length=36), nullable=True),
        sa.Column(
            "allows_execution",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancellation_reason", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('policy_verified', 'policy_denied', 'policy_indeterminate', 'cancelled')",
            name=op.f("ck_assessments_valid_assessment_status"),
        ),
        sa.CheckConstraint(
            "checkpoint_a_outcome IN ('allow', 'deny', 'indeterminate')",
            name=op.f("ck_assessments_valid_checkpoint_a_outcome"),
        ),
        sa.CheckConstraint(
            "allows_execution = 0",
            name=op.f("ck_assessments_execution_disabled_phase_3c"),
        ),
        sa.CheckConstraint(
            "("
            "(status = 'policy_verified' AND checkpoint_a_outcome = 'allow' "
            "AND checkpoint_a_snapshot_id IS NOT NULL "
            "AND cancelled_at IS NULL AND cancellation_reason IS NULL) "
            "OR (status = 'policy_denied' AND checkpoint_a_outcome = 'deny' "
            "AND cancelled_at IS NULL AND cancellation_reason IS NULL) "
            "OR (status = 'policy_indeterminate' AND checkpoint_a_outcome = 'indeterminate' "
            "AND cancelled_at IS NULL AND cancellation_reason IS NULL) "
            "OR (status = 'cancelled' AND checkpoint_a_outcome = 'allow' "
            "AND checkpoint_a_snapshot_id IS NOT NULL AND cancelled_at IS NOT NULL)"
            ")",
            name=op.f("ck_assessments_valid_assessment_cross_field_invariants"),
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_assessments_engagement_id_engagements"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name=op.f("fk_assessments_target_id_targets"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["checkpoint_a_snapshot_id"],
            ["policy_snapshots.id"],
            name=op.f("fk_assessments_checkpoint_a_snapshot_id_policy_snapshots"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assessments")),
    )
    op.create_index(
        op.f("ix_assessments_engagement_id"),
        "assessments",
        ["engagement_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_assessments_target_id"),
        "assessments",
        ["target_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_assessments_checkpoint_a_snapshot_id"),
        "assessments",
        ["checkpoint_a_snapshot_id"],
        unique=False,
    )
    op.create_index(
        "ix_assessments_engagement_created",
        "assessments",
        ["engagement_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_assessments_engagement_status",
        "assessments",
        ["engagement_id", "status"],
        unique=False,
    )

    if is_sqlite:
        # Defense-in-depth SQLite-specific integrity triggers:
        # 1) Target must belong to the assessment's engagement on INSERT.
        # 2) Optional Checkpoint A snapshot must belong to the same engagement & target and
        #    have checkpoint = 'assessment_create' on INSERT.
        # 3) Engagement, target, snapshot references and allows_execution=0 are immutable on
        #    UPDATE; terminal statuses (policy_denied, policy_indeterminate, cancelled) are
        #    immutable; policy_verified may transition only to cancelled or policy_indeterminate.
        # 4) Assessments cannot be deleted (append-only history preservation).
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_assessments_target_belongs_to_engagement
                BEFORE INSERT ON assessments
                WHEN NOT EXISTS (
                    SELECT 1 FROM targets
                    WHERE id = NEW.target_id AND engagement_id = NEW.engagement_id
                )
                BEGIN
                    SELECT RAISE(ABORT, 'Assessment target_id must belong to engagement_id');
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_assessments_snapshot_a_belongs_to_context
                BEFORE INSERT ON assessments
                WHEN NEW.checkpoint_a_snapshot_id IS NOT NULL
                 AND NOT EXISTS (
                    SELECT 1 FROM policy_snapshots
                    WHERE id = NEW.checkpoint_a_snapshot_id
                      AND engagement_id = NEW.engagement_id
                      AND target_id = NEW.target_id
                      AND checkpoint = 'assessment_create'
                )
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'Assessment checkpoint_a_snapshot_id must match engagement, target, and assessment_create'
                    );
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_assessments_valid_cancelled_at_insert
                BEFORE INSERT ON assessments
                WHEN NEW.cancelled_at IS NOT NULL
                 AND julianday(NEW.cancelled_at) IS NULL
                BEGIN
                    SELECT RAISE(ABORT, 'Assessment cancelled_at must be a valid timestamp');
                END;
                """
            )
        )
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
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_assessments_no_delete
                BEFORE DELETE ON assessments
                BEGIN
                    SELECT RAISE(ABORT, 'Assessments cannot be deleted');
                END;
                """
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_assessments_no_delete;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_assessments_immutable_invariants_update;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_assessments_valid_cancelled_at_insert;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_assessments_snapshot_a_belongs_to_context;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_assessments_target_belongs_to_engagement;"))

    op.drop_index("ix_assessments_engagement_status", table_name="assessments")
    op.drop_index("ix_assessments_engagement_created", table_name="assessments")
    op.drop_index(op.f("ix_assessments_checkpoint_a_snapshot_id"), table_name="assessments")
    op.drop_index(op.f("ix_assessments_target_id"), table_name="assessments")
    op.drop_index(op.f("ix_assessments_engagement_id"), table_name="assessments")
    op.drop_table("assessments")
