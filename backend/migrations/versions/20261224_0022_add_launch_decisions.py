"""Add append-only launch decisions and artifacts (ADR-020, milestone M2 / Stage 3)

Revision ID: 20261224_0022
Revises: 20261224_0021
Create Date: 2026-12-24

New tables only (`execution_launch_decisions`, `execution_launch_artifacts`); no existing
table is rebuilt or rewritten. Integrity is enforced by SQLite triggers: both tables are
append-only, a row can only be inserted for a matching execution that is `preparing`, and an
authorizing decision must bind the stored `provision_request` artifact hash and a policy
snapshot belonging to the same engagement and target.

Deferred to the fence stage (a later migration, so this one is complete for what it ships):
`assessment_executions.launch_decision_id`, its partial unique index, the
`PREPARING -> RUNNING` binding trigger and the fence-only decision columns. Until then a
`provision_authorized` decision is **not** permission to start anything.

Downgrade refuses while any decision or artifact row exists (SQLite only; fail closed).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.core.database_guard import DatabaseGuardError
from app.db.migration_guard import require_nothing_to_lose

revision = "20261224_0022"
down_revision = "20261224_0021"
branch_labels = None
depends_on = None

_EXEC_MATCH = (
    "SELECT 1 FROM assessment_executions e "
    "WHERE e.id = NEW.execution_id AND e.assessment_id = NEW.assessment_id "
    "AND e.engagement_id = NEW.engagement_id AND e.target_id = NEW.target_id "
    "AND e.status = 'preparing'"
)

_TRIGGERS: dict[str, str] = {
    "trg_launch_decisions_append_only_update": """
        BEFORE UPDATE ON execution_launch_decisions
        BEGIN SELECT RAISE(ABORT, 'Launch decisions are append-only'); END
    """,
    "trg_launch_decisions_append_only_delete": """
        BEFORE DELETE ON execution_launch_decisions
        BEGIN SELECT RAISE(ABORT, 'Launch decisions are append-only'); END
    """,
    "trg_launch_artifacts_append_only_update": """
        BEFORE UPDATE ON execution_launch_artifacts
        BEGIN SELECT RAISE(ABORT, 'Launch artifacts are append-only'); END
    """,
    "trg_launch_artifacts_append_only_delete": """
        BEFORE DELETE ON execution_launch_artifacts
        BEGIN SELECT RAISE(ABORT, 'Launch artifacts are append-only'); END
    """,
    "trg_launch_decisions_match_execution_insert": f"""
        BEFORE INSERT ON execution_launch_decisions
        WHEN NOT EXISTS (
            {_EXEC_MATCH}
            AND e.run_id IS NEW.run_id
            AND e.execution_class = NEW.execution_class
            AND e.network_mode = NEW.network_mode
            AND e.tool_id = NEW.adapter_id
            AND e.tool_version = NEW.adapter_version
            AND e.runtime_kind IS NEW.runtime_kind
            AND e.daemon_id IS NEW.daemon_id
        )
        BEGIN
            SELECT RAISE(ABORT, 'Launch decision must match its preparing execution');
        END
    """,
    "trg_launch_decisions_no_launch_permitted_insert": """
        BEFORE INSERT ON execution_launch_decisions
        WHEN NEW.outcome = 'launch_permitted'
        BEGIN
            SELECT RAISE(ABORT, 'launch_permitted is not available until the fence stage exists');
        END
    """,
    "trg_launch_decisions_snapshot_belongs_insert": """
        BEFORE INSERT ON execution_launch_decisions
        WHEN NEW.policy_snapshot_id IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM policy_snapshots s
            WHERE s.id = NEW.policy_snapshot_id
              AND s.engagement_id = NEW.engagement_id
              AND s.target_id = NEW.target_id
              AND s.checkpoint = 'pre_execution'
              AND (NEW.outcome = 'denied' OR s.decision_outcome != 'deny')
        )
        BEGIN
            SELECT RAISE(ABORT,
                'Launch decision snapshot must belong to the execution context');
        END
    """,
    "trg_launch_decisions_request_hash_matches_artifact_insert": """
        BEFORE INSERT ON execution_launch_decisions
        WHEN NEW.outcome = 'provision_authorized' AND NOT EXISTS (
            SELECT 1 FROM execution_launch_artifacts a
            WHERE a.execution_id = NEW.execution_id
              AND a.kind = 'provision_request'
              AND a.sha256 = NEW.provision_request_hash
        )
        BEGIN
            SELECT RAISE(ABORT,
                'Authorizing decision must bind the stored provision request hash');
        END
    """,
    "trg_launch_artifacts_match_execution_insert": f"""
        BEFORE INSERT ON execution_launch_artifacts
        WHEN NOT EXISTS ({_EXEC_MATCH})
        BEGIN
            SELECT RAISE(ABORT,
                'Launch artifact must match its preparing execution');
        END
    """,
}


def _sqlite_only() -> None:
    if op.get_bind().dialect.name != "sqlite":
        raise DatabaseGuardError("Migration 20261224_0022 supports SQLite only (fail closed).")


def upgrade() -> None:
    _sqlite_only()
    op.create_table(
        "execution_launch_decisions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "execution_id",
            sa.String(36),
            sa.ForeignKey("assessment_executions.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("assessment_id", sa.String(36), nullable=False),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("target_id", sa.String(36), nullable=False),
        sa.Column("run_id", sa.String(36), nullable=True),
        sa.Column("stage", sa.String(16), nullable=False),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("reason_codes_json", sa.JSON(), nullable=False),
        sa.Column("execution_class", sa.String(16), nullable=False),
        sa.Column("adapter_id", sa.String(128), nullable=False),
        sa.Column("adapter_version", sa.String(64), nullable=False),
        sa.Column("network_mode", sa.String(24), nullable=False),
        sa.Column("runtime_kind", sa.String(16), nullable=True),
        sa.Column("daemon_id", sa.String(128), nullable=True),
        sa.Column("deployment_fingerprint", sa.String(64), nullable=False),
        sa.Column("controls_manifest_hash", sa.String(64), nullable=False),
        sa.Column("boot_id", sa.String(64), nullable=False),
        sa.Column("engagement_permitted_classes_json", sa.JSON(), nullable=False),
        sa.Column("policy_snapshot_id", sa.String(36), nullable=True),
        sa.Column("pinned_target_set_hash", sa.String(64), nullable=True),
        sa.Column("pins_valid_until_boot_ns", sa.BigInteger(), nullable=True),
        sa.Column("lifetime_deadline_boot_ns", sa.BigInteger(), nullable=False),
        sa.Column("authority_valid_until_boot_ns", sa.BigInteger(), nullable=False),
        sa.Column("hostname_scope_basis", sa.String(32), nullable=False),
        sa.Column("provision_request_hash", sa.String(64), nullable=True),
        sa.Column("envelope_hash", sa.String(64), nullable=True),
        sa.Column("resource_requirements_hash", sa.String(64), nullable=True),
        sa.Column("decided_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "(stage = 'prelaunch' AND outcome IN ('provision_authorized', 'denied')) "
            "OR (stage = 'fence' AND outcome IN ('launch_permitted', 'denied'))",
            name="valid_stage_outcome_pairing",
        ),
        sa.CheckConstraint(
            "execution_class IN ('simulation', 'real')", name="decision_recorded_class"
        ),
        sa.CheckConstraint(
            "network_mode IN ('none', 'internal_only', 'restricted_egress')",
            name="decision_recorded_network_mode",
        ),
        sa.CheckConstraint(
            "hostname_scope_basis IN ('http_host_header', 'tls_intercept', "
            "'attested_dedicated_ip', 'not_applicable_ip_target', "
            "'not_applicable_no_network', 'not_enforced')",
            name="valid_hostname_scope_basis",
        ),
        sa.CheckConstraint(
            "json_valid(reason_codes_json) AND json_type(reason_codes_json) = 'array'",
            name="reason_codes_is_array",
        ),
        sa.CheckConstraint(
            "json_valid(engagement_permitted_classes_json) "
            "AND json_type(engagement_permitted_classes_json) = 'array'",
            name="permitted_classes_is_array",
        ),
        sa.CheckConstraint(
            "outcome = 'denied' OR (provision_request_hash IS NOT NULL "
            "AND length(provision_request_hash) = 64)",
            name="authorizing_decision_binds_request",
        ),
        sa.CheckConstraint(
            "outcome = 'denied' OR (runtime_kind IS NOT NULL AND daemon_id IS NOT NULL "
            "AND policy_snapshot_id IS NOT NULL)",
            name="authorizing_decision_has_identity_and_snapshot",
        ),
        sa.UniqueConstraint("execution_id", "stage", name="uq_launch_decision_execution_stage"),
    )
    op.create_index("ix_launch_decisions_execution", "execution_launch_decisions", ["execution_id"])
    op.create_table(
        "execution_launch_artifacts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "execution_id",
            sa.String(36),
            sa.ForeignKey("assessment_executions.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("assessment_id", sa.String(36), nullable=False),
        sa.Column("engagement_id", sa.String(36), nullable=False),
        sa.Column("target_id", sa.String(36), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("canonical_json", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("boot_id", sa.String(64), nullable=False),
        sa.Column("signature", sa.Text(), nullable=True),
        sa.Column("signer_key_id", sa.String(128), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.CheckConstraint(
            "kind IN ('provision_request', 'provision_record', 'provision_receipt', "
            "'final_spec', 'launch_record')",
            name="valid_artifact_kind",
        ),
        sa.CheckConstraint("length(sha256) = 64", name="artifact_sha256_length"),
        sa.CheckConstraint("length(canonical_json) <= 65536", name="artifact_bounded_size"),
        sa.CheckConstraint("json_valid(canonical_json)", name="artifact_is_json"),
        sa.UniqueConstraint("execution_id", "kind", name="uq_launch_artifact_execution_kind"),
    )
    # Tables and indexes first, triggers last (ADR-020 section 8.4).
    for name, body in _TRIGGERS.items():
        op.execute(f"CREATE TRIGGER {name} {body}")


def downgrade() -> None:
    require_nothing_to_lose(op.get_bind())
    _sqlite_only()
    connection = op.get_bind()
    for table in ("execution_launch_decisions", "execution_launch_artifacts"):
        count = connection.execute(sa.text(f"SELECT COUNT(*) FROM {table}")).scalar_one()  # noqa: S608
        if count:
            raise DatabaseGuardError(
                "Downgrade refused because launch decisions or artifacts exist "
                "(they are append-only audit evidence)."
            )
    for name in _TRIGGERS:
        op.execute(f"DROP TRIGGER IF EXISTS {name}")
    op.drop_index("ix_launch_decisions_execution", table_name="execution_launch_decisions")
    op.drop_table("execution_launch_artifacts")
    op.drop_table("execution_launch_decisions")
