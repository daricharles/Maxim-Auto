"""Add execution_evidence and execution_findings tables (Phase 3D.3-3D.6 Gate D).

Revision ID: 20261218_0012
Revises: 20261218_0011
Create Date: 2026-12-18 12:15:00+00:00

Forward-only migration introducing persistence for hashed execution evidence
artifacts and structured findings with SQLite context-ownership and no-delete
integrity triggers. Preserves migrations 0001-0011 untouched.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261218_0012"
down_revision: str | None = "20261218_0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "execution_evidence",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column(
            "execution_id",
            sa.String(length=36),
            sa.ForeignKey("assessment_executions.id", ondelete="RESTRICT"),
            nullable=False,
        ),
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
        sa.Column("artifact_kind", sa.String(length=32), nullable=False),
        sa.Column("content_type", sa.String(length=128), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column(
            "hash_algorithm",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'sha256'"),
        ),
        sa.Column("sha256_digest", sa.String(length=64), nullable=False),
        sa.Column("storage_relpath", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "artifact_kind IN ('stdout_raw', 'stderr_raw', 'structured_output')",
            name="ck_execution_evidence_valid_evidence_artifact_kind",
        ),
        sa.CheckConstraint("size_bytes >= 0", name="ck_execution_evidence_valid_size_bytes"),
        sa.CheckConstraint(
            "hash_algorithm = 'sha256'",
            name="ck_execution_evidence_valid_hash_algorithm",
        ),
        sa.CheckConstraint(
            "length(sha256_digest) = 64",
            name="ck_execution_evidence_valid_sha256_length",
        ),
    )
    op.create_index(
        "ix_execution_evidence_execution",
        "execution_evidence",
        ["execution_id", "created_at"],
    )
    op.create_index(
        "ix_execution_evidence_assessment",
        "execution_evidence",
        ["assessment_id", "created_at"],
    )

    op.create_table(
        "execution_findings",
        sa.Column("id", sa.String(length=36), primary_key=True, nullable=False),
        sa.Column("stable_key", sa.String(length=128), nullable=False),
        sa.Column(
            "execution_id",
            sa.String(length=36),
            sa.ForeignKey("assessment_executions.id", ondelete="RESTRICT"),
            nullable=False,
        ),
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
        sa.Column("scanner_id", sa.String(length=128), nullable=False),
        sa.Column("scanner_version", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=256), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("affected_asset", sa.String(length=512), nullable=False),
        sa.Column(
            "is_simulated",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "evidence_id",
            sa.String(length=36),
            sa.ForeignKey("execution_evidence.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_execution_findings_valid_finding_severity",
        ),
    )
    op.create_index(
        "ix_execution_findings_execution",
        "execution_findings",
        ["execution_id", "created_at"],
    )
    op.create_index(
        "ix_execution_findings_assessment",
        "execution_findings",
        ["assessment_id", "created_at"],
    )

    bind = op.get_bind()
    if bind.dialect.name != "sqlite":
        return

    # SQLite ownership & append-only triggers
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_evidence_matches_execution_context
            BEFORE INSERT ON execution_evidence
            WHEN NOT EXISTS (
                SELECT 1 FROM assessment_executions
                WHERE id = NEW.execution_id
                  AND assessment_id = NEW.assessment_id
                  AND engagement_id = NEW.engagement_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'Evidence must match parent execution assessment and engagement');
            END;
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_evidence_no_delete
            BEFORE DELETE ON execution_evidence
            BEGIN
                SELECT RAISE(ABORT, 'Evidence metadata records are append-only and cannot be deleted');
            END;
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_findings_matches_execution_context
            BEFORE INSERT ON execution_findings
            WHEN NOT EXISTS (
                SELECT 1 FROM assessment_executions
                WHERE id = NEW.execution_id
                  AND assessment_id = NEW.assessment_id
                  AND engagement_id = NEW.engagement_id
                  AND target_id = NEW.target_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'Finding must match parent execution assessment, engagement, and target');
            END;
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_findings_evidence_belongs_to_execution
            BEFORE INSERT ON execution_findings
            WHEN NEW.evidence_id IS NOT NULL
             AND NOT EXISTS (
                SELECT 1 FROM execution_evidence
                WHERE id = NEW.evidence_id
                  AND execution_id = NEW.execution_id
            )
            BEGIN
                SELECT RAISE(ABORT, 'Finding evidence_id must belong to the same execution');
            END;
            """
        )
    )
    op.execute(
        sa.text(
            """
            CREATE TRIGGER trg_findings_no_delete
            BEFORE DELETE ON execution_findings
            BEGIN
                SELECT RAISE(ABORT, 'Finding records are append-only and cannot be deleted');
            END;
            """
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_findings_no_delete;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_findings_evidence_belongs_to_execution;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_findings_matches_execution_context;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_evidence_no_delete;"))
        op.execute(sa.text("DROP TRIGGER IF EXISTS trg_evidence_matches_execution_context;"))

    op.drop_index("ix_execution_findings_assessment", table_name="execution_findings")
    op.drop_index("ix_execution_findings_execution", table_name="execution_findings")
    op.drop_table("execution_findings")

    op.drop_index("ix_execution_evidence_assessment", table_name="execution_evidence")
    op.drop_index("ix_execution_evidence_execution", table_name="execution_evidence")
    op.drop_table("execution_evidence")
