"""Add the launch fence: launch binding and fence decision columns (ADR-020, M2 / Stage 4)

Revision ID: 20261224_0023
Revises: 20261224_0022
Create Date: 2026-12-24

Adds `assessment_executions.launch_decision_id` (with a partial unique index) and the
fence-only columns on `execution_launch_decisions`. New triggers enforce, over stored values:

* a `fence` decision requires an authorizing `prelaunch` decision of the same execution and,
  when it permits a launch, may not widen it (class, adapter, runtime identity, deployment,
  boot, request hashes, deadline and pins are equal; authority can only shrink; permitted
  classes can only narrow and must still contain the execution's class) and must bind a stored
  `final_spec` artifact;
* `PREPARING -> RUNNING` requires `launch_decision_id` to point at such a permitting decision
  of the same execution, in the same UPDATE, and the id can never change afterwards.

The triggers defend against buggy writers. They cannot see live state, so a trigger-valid row
is never evidence that live authorization was repeated; the fence evaluator does that.

Replaces the Stage 3 placeholder trigger that blocked every `launch_permitted` row. Downgrade
refuses while any execution is bound to a decision or any fence decision exists (SQLite only).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.core.database_guard import DatabaseGuardError
from app.db.migration_guard import require_nothing_to_lose

revision = "20261224_0023"
down_revision = "20261224_0022"
branch_labels = None
depends_on = None

_PLACEHOLDER = "trg_launch_decisions_no_launch_permitted_insert"
_PLACEHOLDER_SQL = """
    BEFORE INSERT ON execution_launch_decisions
    WHEN NEW.outcome = 'launch_permitted'
    BEGIN
        SELECT RAISE(ABORT, 'launch_permitted is not available until the fence stage exists');
    END
"""

# A prelaunch row `p` that a fence row `NEW` may rely on and not widen.
_NOT_WIDER_THAN_PRELAUNCH = """
    SELECT 1 FROM execution_launch_decisions p
    WHERE p.id = NEW.provision_decision_id
      AND p.execution_id = NEW.execution_id
      AND p.stage = 'prelaunch' AND p.outcome = 'provision_authorized'
      AND p.assessment_id = NEW.assessment_id
      AND p.engagement_id = NEW.engagement_id
      AND p.target_id = NEW.target_id
      AND p.run_id IS NEW.run_id
      AND p.execution_class = NEW.execution_class
      AND p.adapter_id = NEW.adapter_id
      AND p.adapter_version = NEW.adapter_version
      AND p.network_mode = NEW.network_mode
      AND p.runtime_kind IS NEW.runtime_kind
      AND p.daemon_id IS NEW.daemon_id
      AND p.deployment_fingerprint = NEW.deployment_fingerprint
      AND p.controls_manifest_hash = NEW.controls_manifest_hash
      AND p.boot_id = NEW.boot_id
      AND p.policy_snapshot_id IS NEW.policy_snapshot_id
      AND p.pinned_target_set_hash IS NEW.pinned_target_set_hash
      AND p.pins_valid_until_boot_ns IS NEW.pins_valid_until_boot_ns
      AND p.lifetime_deadline_boot_ns = NEW.lifetime_deadline_boot_ns
      AND p.hostname_scope_basis = NEW.hostname_scope_basis
      AND p.provision_request_hash IS NEW.provision_request_hash
      AND p.envelope_hash IS NEW.envelope_hash
      AND p.resource_requirements_hash IS NEW.resource_requirements_hash
      AND NEW.authority_valid_until_boot_ns <= p.authority_valid_until_boot_ns
      AND NOT EXISTS (
          SELECT 1 FROM json_each(NEW.engagement_permitted_classes_json) f
          WHERE f.value NOT IN (SELECT value FROM json_each(p.engagement_permitted_classes_json))
      )
      AND EXISTS (
          SELECT 1 FROM json_each(NEW.engagement_permitted_classes_json) f
          WHERE f.value = NEW.execution_class
      )
"""

_TRIGGERS: dict[str, str] = {
    "trg_launch_decisions_fence_requires_prelaunch_insert": """
        BEFORE INSERT ON execution_launch_decisions
        WHEN NEW.stage = 'fence' AND NOT EXISTS (
            SELECT 1 FROM execution_launch_decisions p
            WHERE p.execution_id = NEW.execution_id
              AND p.stage = 'prelaunch' AND p.outcome = 'provision_authorized'
        )
        BEGIN
            SELECT RAISE(ABORT, 'A fence decision requires an authorizing prelaunch decision');
        END
    """,
    "trg_launch_decisions_fence_not_wider_insert": f"""
        BEFORE INSERT ON execution_launch_decisions
        WHEN NEW.outcome = 'launch_permitted' AND NOT EXISTS ({_NOT_WIDER_THAN_PRELAUNCH})
        BEGIN
            SELECT RAISE(ABORT, 'A permitting fence decision must not widen its prelaunch decision');
        END
    """,
    "trg_launch_decisions_fence_binds_final_spec_insert": """
        BEFORE INSERT ON execution_launch_decisions
        WHEN NEW.outcome = 'launch_permitted' AND (
            NEW.final_spec_hash IS NULL
            OR NOT EXISTS (
                SELECT 1 FROM execution_launch_artifacts a
                WHERE a.execution_id = NEW.execution_id
                  AND a.kind = 'final_spec' AND a.sha256 = NEW.final_spec_hash
            )
            OR (NEW.execution_class != 'simulation'
                AND (NEW.provision_receipt_hash IS NULL OR NEW.reaper_intent_ack_id IS NULL))
        )
        BEGIN
            SELECT RAISE(ABORT, 'A permitting fence decision must bind its stored final spec');
        END
    """,
    "trg_executions_launch_binding_update": """
        BEFORE UPDATE ON assessment_executions
        WHEN (
            OLD.status = 'preparing' AND NEW.status = 'running'
            AND (
                NEW.launch_decision_id IS NULL
                OR NOT EXISTS (
                    SELECT 1 FROM execution_launch_decisions d
                    WHERE d.id = NEW.launch_decision_id
                      AND d.execution_id = NEW.id
                      AND d.stage = 'fence' AND d.outcome = 'launch_permitted'
                      AND d.execution_class = NEW.execution_class
                      AND d.network_mode = NEW.network_mode
                      AND d.runtime_kind IS NEW.runtime_kind
                      AND d.daemon_id IS NEW.daemon_id
                      AND d.run_id IS NEW.run_id
                      AND EXISTS (
                          SELECT 1 FROM execution_launch_artifacts a
                          WHERE a.execution_id = NEW.id AND a.kind = 'final_spec'
                            AND a.sha256 = d.final_spec_hash
                      )
                )
            )
        )
        OR (
            NEW.launch_decision_id IS NOT OLD.launch_decision_id
            AND NOT (OLD.launch_decision_id IS NULL AND OLD.status = 'preparing'
                     AND NEW.status = 'running')
        )
        BEGIN
            SELECT RAISE(ABORT, 'Running requires a launch decision bound in the same update');
        END
    """,
}


def _sqlite_only() -> None:
    if op.get_bind().dialect.name != "sqlite":
        raise DatabaseGuardError("Migration 20261224_0023 supports SQLite only (fail closed).")


def upgrade() -> None:
    _sqlite_only()
    op.execute(f"DROP TRIGGER IF EXISTS {_PLACEHOLDER}")
    with op.batch_alter_table("execution_launch_decisions", recreate="never") as batch:
        batch.add_column(sa.Column("provision_decision_id", sa.String(36), nullable=True))
        batch.add_column(sa.Column("provision_receipt_hash", sa.String(64), nullable=True))
        batch.add_column(sa.Column("final_spec_hash", sa.String(64), nullable=True))
        batch.add_column(sa.Column("reaper_intent_ack_id", sa.String(64), nullable=True))
    with op.batch_alter_table("assessment_executions", recreate="never") as batch:
        batch.add_column(sa.Column("launch_decision_id", sa.String(36), nullable=True))
    op.execute(
        "CREATE UNIQUE INDEX uq_assessment_executions_launch_decision "
        "ON assessment_executions (launch_decision_id) WHERE launch_decision_id IS NOT NULL"
    )
    for name, body in _TRIGGERS.items():
        op.execute(f"CREATE TRIGGER {name} {body}")


def downgrade() -> None:
    require_nothing_to_lose(op.get_bind())
    _sqlite_only()
    connection = op.get_bind()
    bound = connection.execute(
        sa.text("SELECT COUNT(*) FROM assessment_executions WHERE launch_decision_id IS NOT NULL")
    ).scalar_one()
    fence = connection.execute(
        sa.text("SELECT COUNT(*) FROM execution_launch_decisions WHERE stage = 'fence'")
    ).scalar_one()
    if bound or fence:
        raise DatabaseGuardError(
            "Downgrade refused because launch fence decisions or launch bindings exist "
            "(they are append-only audit evidence)."
        )
    for name in _TRIGGERS:
        op.execute(f"DROP TRIGGER IF EXISTS {name}")
    op.execute("DROP INDEX IF EXISTS uq_assessment_executions_launch_decision")
    with op.batch_alter_table("assessment_executions", recreate="never") as batch:
        batch.drop_column("launch_decision_id")
    with op.batch_alter_table("execution_launch_decisions", recreate="never") as batch:
        batch.drop_column("reaper_intent_ack_id")
        batch.drop_column("final_spec_hash")
        batch.drop_column("provision_receipt_hash")
        batch.drop_column("provision_decision_id")
    op.execute(f"CREATE TRIGGER {_PLACEHOLDER} {_PLACEHOLDER_SQL}")
