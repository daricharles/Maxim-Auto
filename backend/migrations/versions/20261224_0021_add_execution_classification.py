"""Add execution class and network mode (ADR-020, milestone M1 / Stage 1)

Revision ID: 20261224_0021
Revises: 20261224_0020
Create Date: 2026-12-24

Adds classification columns and the M1 integrity triggers of ADR-020 section 8.3
(items 1, 2, 3 and 5). Plain `ADD COLUMN` with constant defaults, following 0016/0017, so
the large cross-field table CHECKs and the existing triggers are neither rebuilt nor
recreated, and no existing row is rewritten.

Columns:
- `assessment_executions.execution_class` (default `unclassified`) and `network_mode`
  (default `unrecorded`).
- `assessment_runs.execution_class` (default `unclassified`).
- `engagements.permitted_execution_classes_json` (default `["simulation"]`). Stored only;
  nothing consults it in this milestone.

Legacy rows keep `unclassified` / `unrecorded` and there is no path from there to any other
class: the class is strictly immutable (trigger), including from `unclassified`.

None of this is launch authority. `allows_execution` and its CHECK/trigger are untouched.

Downgrade refuses (via `require_nothing_to_lose`, plus the checks below) while any `real`
execution or run exists or any engagement's permitted classes differ from the default.
SQLite only: other dialects fail closed.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.core.database_guard import DatabaseGuardError
from app.db.migration_guard import require_nothing_to_lose

revision = "20261224_0021"
down_revision = "20261224_0020"
branch_labels = None
depends_on = None

_CLASSES = "('unclassified', 'simulation', 'real')"
_NETWORK_MODES = "('unrecorded', 'none', 'internal_only', 'restricted_egress')"

_TRIGGERS: dict[str, str] = {
    # 1. Reject new rows that are not classified (executions and runs).
    "trg_executions_class_required_insert": """
        BEFORE INSERT ON assessment_executions
        WHEN NEW.execution_class = 'unclassified' OR NEW.network_mode = 'unrecorded'
        BEGIN
            SELECT RAISE(ABORT, 'New executions must have a recorded class and network mode');
        END
    """,
    "trg_assessment_runs_class_required_insert": """
        BEFORE INSERT ON assessment_runs
        WHEN NEW.execution_class = 'unclassified'
        BEGIN
            SELECT RAISE(ABORT, 'New runs must have a recorded execution class');
        END
    """,
    # 2. Strictly immutable after insert, with no exception (including from unclassified).
    "trg_executions_class_immutable_update": """
        BEFORE UPDATE OF execution_class, network_mode ON assessment_executions
        WHEN NEW.execution_class IS NOT OLD.execution_class
             OR NEW.network_mode IS NOT OLD.network_mode
        BEGIN
            SELECT RAISE(ABORT, 'Execution class and network mode are immutable');
        END
    """,
    # 3. A simulation execution never has a network.
    "trg_executions_simulation_network_none_insert": """
        BEFORE INSERT ON assessment_executions
        WHEN NEW.execution_class = 'simulation' AND NEW.network_mode != 'none'
        BEGIN
            SELECT RAISE(ABORT, 'A simulation execution requires network mode none');
        END
    """,
    # 5. Run class: immutable; a child's class equals its run's; unclassified runs get no children.
    "trg_assessment_runs_class_immutable_update": """
        BEFORE UPDATE OF execution_class ON assessment_runs
        WHEN NEW.execution_class IS NOT OLD.execution_class
        BEGIN
            SELECT RAISE(ABORT, 'Run execution class is immutable');
        END
    """,
    "trg_executions_child_class_matches_run_insert": """
        BEFORE INSERT ON assessment_executions
        WHEN NEW.run_id IS NOT NULL
             AND NOT EXISTS (
                 SELECT 1 FROM assessment_runs r
                 WHERE r.id = NEW.run_id
                   AND r.execution_class != 'unclassified'
                   AND r.execution_class = NEW.execution_class
             )
        BEGIN
            SELECT RAISE(ABORT, 'Child execution class must equal its run class');
        END
    """,
}


def _is_sqlite() -> bool:
    return op.get_bind().dialect.name == "sqlite"


def upgrade() -> None:
    if not _is_sqlite():
        raise DatabaseGuardError("Migration 20261224_0021 supports SQLite only (fail closed).")
    # Columns first, triggers last, so the defaults never fire a trigger (ADR-020 section 8.4).
    op.execute(
        "ALTER TABLE assessment_executions ADD COLUMN execution_class VARCHAR(16) "
        f"NOT NULL DEFAULT 'unclassified' CHECK (execution_class IN {_CLASSES})"
    )
    op.execute(
        "ALTER TABLE assessment_executions ADD COLUMN network_mode VARCHAR(24) "
        f"NOT NULL DEFAULT 'unrecorded' CHECK (network_mode IN {_NETWORK_MODES})"
    )
    op.execute(
        "ALTER TABLE assessment_runs ADD COLUMN execution_class VARCHAR(16) "
        f"NOT NULL DEFAULT 'unclassified' CHECK (execution_class IN {_CLASSES})"
    )
    op.execute(
        "ALTER TABLE engagements ADD COLUMN permitted_execution_classes_json JSON "
        "NOT NULL DEFAULT '[\"simulation\"]' "
        "CHECK (json_valid(permitted_execution_classes_json) "
        "AND json_type(permitted_execution_classes_json) = 'array')"
    )
    for name, body in _TRIGGERS.items():
        op.execute(f"CREATE TRIGGER {name} {body}")


def _count(sql: str) -> int:
    return int(op.get_bind().execute(sa.text(sql)).scalar_one())


def downgrade() -> None:
    require_nothing_to_lose(op.get_bind())
    if not _is_sqlite():
        raise DatabaseGuardError("Migration 20261224_0021 supports SQLite only (fail closed).")
    problems: list[str] = []
    if _count("SELECT COUNT(*) FROM assessment_executions WHERE execution_class = 'real'"):
        problems.append("real executions exist")
    if _count("SELECT COUNT(*) FROM assessment_runs WHERE execution_class = 'real'"):
        problems.append("real runs exist")
    if _count(
        "SELECT COUNT(*) FROM engagements "
        "WHERE permitted_execution_classes_json != '[\"simulation\"]'"
    ):
        problems.append("engagement execution-class permissions were changed")
    if problems:
        raise DatabaseGuardError(f"Downgrade refused because {'; '.join(problems)}.")
    # Triggers before columns (the 0017 precedent).
    for name in _TRIGGERS:
        op.execute(f"DROP TRIGGER IF EXISTS {name}")
    op.execute("ALTER TABLE engagements DROP COLUMN permitted_execution_classes_json")
    op.execute("ALTER TABLE assessment_runs DROP COLUMN execution_class")
    op.execute("ALTER TABLE assessment_executions DROP COLUMN network_mode")
    op.execute("ALTER TABLE assessment_executions DROP COLUMN execution_class")
