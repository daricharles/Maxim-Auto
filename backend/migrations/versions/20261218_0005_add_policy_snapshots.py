"""Add append-only policy_snapshots table with immutability triggers (Phase 3B.4).

Revision ID: 20261218_0005
Revises: 20261217_0004
Create Date: 2026-12-18 00:30:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0005"
down_revision: str | None = "20261217_0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.create_table(
        "policy_snapshots",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("engagement_id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("checkpoint", sa.String(length=32), nullable=False),
        sa.Column("schema_version", sa.String(length=32), nullable=False),
        sa.Column("policy_engine_version", sa.String(length=32), nullable=False),
        sa.Column("scope_matcher_version", sa.String(length=32), nullable=False),
        sa.Column("address_classifier_version", sa.String(length=32), nullable=False),
        sa.Column("dns_policy_version", sa.String(length=32), nullable=True),
        sa.Column("resolver_version", sa.String(length=64), nullable=True),
        sa.Column("decision_outcome", sa.String(length=32), nullable=False),
        sa.Column(
            "allows_execution",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("canonical_json", sa.Text(), nullable=False),
        sa.Column("sha256_digest", sa.String(length=64), nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "length(sha256_digest) = 64",
            name=op.f("ck_policy_snapshots_valid_sha256_digest_length"),
        ),
        sa.CheckConstraint(
            "decision_outcome IN ('allow', 'deny', 'indeterminate')",
            name=op.f("ck_policy_snapshots_valid_decision_outcome"),
        ),
        sa.CheckConstraint(
            "checkpoint IN ('assessment_create', 'pre_execution', 'redirect_hop')",
            name=op.f("ck_policy_snapshots_valid_checkpoint"),
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagements.id"],
            name=op.f("fk_policy_snapshots_engagement_id_engagements"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name=op.f("fk_policy_snapshots_target_id_targets"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_snapshots")),
    )
    op.create_index(
        op.f("ix_policy_snapshots_engagement_id"),
        "policy_snapshots",
        ["engagement_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_policy_snapshots_target_id"),
        "policy_snapshots",
        ["target_id"],
        unique=False,
    )
    op.create_index(
        "ix_policy_snapshots_engagement_captured",
        "policy_snapshots",
        ["engagement_id", "captured_at"],
        unique=False,
    )
    op.create_index(
        "ix_policy_snapshots_target_captured",
        "policy_snapshots",
        ["target_id", "captured_at"],
        unique=False,
    )

    if is_sqlite:
        # Defense-in-depth SQLite-specific triggers:
        # 1) Composite engagement/target ownership enforcement on INSERT (SQLite lacks a
        #    composite FK to targets(id, engagement_id) without altering targets' unique index).
        # 2) Append-only immutability on UPDATE and DELETE.
        # Note: SQLite-specific only; does not protect against a privileged attacker who
        # drops triggers directly.
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_policy_snapshots_target_belongs_to_engagement
                BEFORE INSERT ON policy_snapshots
                WHEN NOT EXISTS (
                    SELECT 1 FROM targets
                    WHERE id = NEW.target_id AND engagement_id = NEW.engagement_id
                )
                BEGIN
                    SELECT RAISE(ABORT, 'Snapshot target_id must belong to engagement_id');
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_policy_snapshots_no_update
                BEFORE UPDATE ON policy_snapshots
                BEGIN
                    SELECT RAISE(ABORT, 'Policy snapshots are immutable and cannot be updated');
                END;
                """
            )
        )
        op.execute(
            sa.text(
                """
                CREATE TRIGGER trg_policy_snapshots_no_delete
                BEFORE DELETE ON policy_snapshots
                BEGIN
                    SELECT RAISE(ABORT, 'Policy snapshots are append-only and cannot be deleted');
                END;
                """
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_policy_snapshots_no_delete;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_policy_snapshots_no_update;"))
        op.execute(
            sa.text("DROP TRIGGER IF EXISTS trg_policy_snapshots_target_belongs_to_engagement;")
        )

    op.drop_index("ix_policy_snapshots_target_captured", table_name="policy_snapshots")
    op.drop_index("ix_policy_snapshots_engagement_captured", table_name="policy_snapshots")
    op.drop_index(op.f("ix_policy_snapshots_target_id"), table_name="policy_snapshots")
    op.drop_index(op.f("ix_policy_snapshots_engagement_id"), table_name="policy_snapshots")
    op.drop_table("policy_snapshots")
