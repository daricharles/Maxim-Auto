"""Focused tests for corrective Alembic migration 20261224_0020 (repair_assessment_integrity)."""

from __future__ import annotations

import asyncio
import importlib.util
import sqlite3
from pathlib import Path
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from alembic import command
from sqlalchemy import text

from app.db.session import DatabaseManager
from tests.conftest import BACKEND_ROOT
from tests.test_scanning_engine import BASE_NOW, _alembic_config, _FakeDNSClient, _seed_and_queue

REV_0018 = "20261220_0018"
REV_0019 = "20261223_0019"
REV_0020 = "20261224_0020"
REV_0021 = "20261224_0028"  # current head (name kept from Stage 1)

EXPECTED_TRIGGERS = {
    "trg_assessments_no_deleted_insert",
    "trg_assessments_immutable_invariants_update",
    "trg_executions_block_deleted_assessment_insert",
    "trg_assessment_runs_block_deleted_assessment_insert",
    "trg_executions_block_stopped_run_insert",
    "trg_assessment_runs_lifecycle_invariants_update",
}

INDEX_NAME = "ix_assessments_engagement_deleted_created"

# Representative incomplete early-0019 trigger missing active/preparing run checks
# and unresolved execution cleanup checks.
EARLY_0019_INCOMPLETE_IMMUTABLE_TRIGGER = """
CREATE TRIGGER trg_assessments_immutable_invariants_update
BEFORE UPDATE ON assessments
BEGIN
    SELECT CASE
        WHEN NEW.id != OLD.id
          OR NEW.engagement_id != OLD.engagement_id
          OR NEW.target_id != OLD.target_id
          OR (
              (NEW.checkpoint_a_snapshot_id IS NULL) != (OLD.checkpoint_a_snapshot_id IS NULL)
              OR (
                  NEW.checkpoint_a_snapshot_id IS NOT NULL
                  AND NEW.checkpoint_a_snapshot_id != OLD.checkpoint_a_snapshot_id
              )
          )
          OR NEW.allows_execution != 0
        THEN RAISE(ABORT, 'Assessment identity, references, and allows_execution=0 are immutable')
        WHEN OLD.deleted_at IS NOT NULL
        THEN RAISE(ABORT, 'Deleted assessment is immutable')
        WHEN OLD.deleted_at IS NULL
         AND NEW.deleted_at IS NOT NULL
         AND EXISTS (
             SELECT 1 FROM assessment_executions
             WHERE assessment_id = OLD.id
               AND status IN ('queued', 'preparing', 'running', 'cancelling')
         )
        THEN RAISE(ABORT, 'Assessment cannot be deleted while an execution is active')
    END;
END;
"""


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _alembic_version(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT version_num FROM alembic_version").fetchone()
    assert row is not None
    return str(row[0])


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _table_indexes(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(row[1]) for row in conn.execute(f"PRAGMA index_list({table})").fetchall()}


def _triggers(conn: sqlite3.Connection) -> dict[str, str]:
    rows = conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND sql IS NOT NULL"
    ).fetchall()
    return {str(name): str(sql) for name, sql in rows}


_M1_TRIGGERS_0021 = (
    "trg_executions_class_required_insert",
    "trg_assessment_runs_class_required_insert",
    "trg_executions_class_immutable_update",
    "trg_executions_simulation_network_none_insert",
    "trg_assessment_runs_class_immutable_update",
    "trg_executions_child_class_matches_run_insert",
)


def _revert_to_0019_state(db_path: Path) -> None:
    """Turn a freshly seeded head database into a 0019-stamped one (temp databases only).

    The services write the 0021 class columns, so rows are seeded at head and the 0021
    objects are then removed (the 0020 revision itself changes nothing on a complete schema).
    """
    with _connect(db_path) as conn:
        # The 0022/0023 launch objects reference the 0021 columns, so they go first.
        for trg in (
            "trg_engagements_lab_flag_domain_insert",
            "trg_engagements_lab_flag_domain_update",
            "trg_engagements_lab_flag_draft_insert",
            "trg_engagements_lab_flag_locked_update",
        ):  # 0026
            conn.execute(f"DROP TRIGGER IF EXISTS {trg}")
        conn.execute("ALTER TABLE engagements DROP COLUMN lab_host_attested")
        conn.execute("DROP TRIGGER IF EXISTS trg_executions_launch_binding_update")
        conn.execute("DROP INDEX IF EXISTS uq_assessment_executions_launch_decision")
        conn.execute("ALTER TABLE assessment_executions DROP COLUMN launch_decision_id")
        for (name,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'trg_launch_%'"
        ).fetchall():
            conn.execute(f"DROP TRIGGER {name}")
        conn.execute("DROP TABLE IF EXISTS hostname_scope_attestations")  # 0028 (triggers go too)
        conn.execute("DROP TABLE IF EXISTS reaper_attestation_projections")
        conn.execute("DROP TABLE IF EXISTS reaper_ledger_checkpoints")  # 0027 (its triggers go too)
        conn.execute("DROP TABLE IF EXISTS report_settings")
        conn.execute("DROP TABLE IF EXISTS execution_launch_artifacts")
        conn.execute("DROP TABLE IF EXISTS execution_launch_decisions")
        for name in _M1_TRIGGERS_0021:
            conn.execute(f"DROP TRIGGER IF EXISTS {name}")
        conn.execute("ALTER TABLE engagements DROP COLUMN permitted_execution_classes_json")
        conn.execute("ALTER TABLE assessment_runs DROP COLUMN execution_class")
        conn.execute("ALTER TABLE assessment_executions DROP COLUMN network_mode")
        conn.execute("ALTER TABLE assessment_executions DROP COLUMN execution_class")
        conn.execute("UPDATE alembic_version SET version_num = ?", (REV_0019,))
        conn.commit()


def _load_migration_0020_module():  # type: ignore[no-untyped-def]
    path = BACKEND_ROOT / "migrations" / "versions" / "20261224_0020_repair_assessment_integrity.py"
    spec = importlib.util.spec_from_file_location("migration_20261224_0020", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.asyncio
async def test_0020_repairs_incomplete_0019_database_and_preserves_data(tmp_path: Path) -> None:
    db_path = tmp_path / "incomplete_0019.db"
    db_url = f"sqlite+aiosqlite:///{db_path}"
    cfg = _alembic_config(db_url)

    await asyncio.to_thread(command.upgrade, cfg, "head")

    # Seed valid engagement, target, authorization, snapshot, assessment, execution, and run.
    db = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    ts = BASE_NOW.isoformat()
    run_id = str(uuid4())
    try:
        async with db.session_factory() as s:
            assessment, snap_b_id, _, exec_id = await _seed_and_queue(s, dns)
            await s.execute(
                text(
                    "UPDATE assessment_executions "
                    "SET status = 'failed', cleanup_status = 'verified', "
                    "finished_at = :ts, updated_at = :ts "
                    "WHERE id = :eid"
                ),
                {"ts": ts, "eid": exec_id},
            )
            await s.execute(
                text(
                    """
                    INSERT INTO assessment_runs (
                        id, assessment_id, engagement_id, target_id,
                        execution_mode, max_concurrency, status, preparation_state,
                        selected_tools_json, total_children,
                        created_at, updated_at, execution_class
                    ) VALUES (
                        :id, :aid, :eid, :tid,
                        'sequential', 1, 'completed', 'ready',
                        '[]', 1, :ts, :ts, 'simulation'
                    )
                    """
                ),
                {
                    "id": run_id,
                    "aid": assessment.id,
                    "eid": assessment.engagement_id,
                    "tid": assessment.target_id,
                    "ts": ts,
                },
            )
            await s.commit()
            assessment_id = assessment.id
            engagement_id = assessment.engagement_id
            target_id = assessment.target_id
            snap_a_id = assessment.checkpoint_a_snapshot_id
    finally:
        await db.dispose()
    _revert_to_0019_state(db_path)

    # Deliberately degrade the schema while leaving alembic_version stamped at 20261223_0019.
    with _connect(db_path) as conn:
        # Drop triggers referencing preparation_state before dropping the column.
        conn.execute("DROP TRIGGER IF EXISTS trg_assessments_immutable_invariants_update")
        conn.execute("DROP TRIGGER IF EXISTS trg_executions_block_stopped_run_insert")
        conn.execute("DROP TRIGGER IF EXISTS trg_assessment_runs_lifecycle_invariants_update")
        conn.execute("DROP TRIGGER IF EXISTS trg_assessment_runs_block_deleted_assessment_insert")
        conn.execute("ALTER TABLE assessment_runs DROP COLUMN preparation_state")
        conn.execute(f"DROP INDEX IF EXISTS {INDEX_NAME}")
        conn.execute(EARLY_0019_INCOMPLETE_IMMUTABLE_TRIGGER)
        conn.commit()

        assert _alembic_version(conn) == REV_0019
        assert "preparation_state" not in _table_columns(conn, "assessment_runs")
        assert INDEX_NAME not in _table_indexes(conn, "assessments")
        before_triggers = _triggers(conn)
        assert "trg_executions_block_stopped_run_insert" not in before_triggers
        assert "trg_assessment_runs_lifecycle_invariants_update" not in before_triggers
        assert "trg_assessment_runs_block_deleted_assessment_insert" not in before_triggers
        assert (
            "cleanup is unresolved"
            not in before_triggers["trg_assessments_immutable_invariants_update"]
        )

    # Upgrade to head (20261224_0020) and verify full schema repair and data preservation.
    await asyncio.to_thread(command.upgrade, cfg, "head")

    with _connect(db_path) as conn:
        assert _alembic_version(conn) == REV_0021
        assert "preparation_state" in _table_columns(conn, "assessment_runs")
        assert INDEX_NAME in _table_indexes(conn, "assessments")

        repaired_triggers = _triggers(conn)
        assert EXPECTED_TRIGGERS.issubset(repaired_triggers.keys())
        assert (
            "cleanup is unresolved"
            in repaired_triggers["trg_assessments_immutable_invariants_update"]
        )
        assert (
            "preparation_state = 'preparing'"
            in repaired_triggers["trg_assessments_immutable_invariants_update"]
        )

        # Pre-existing records are preserved intact.
        a_row = conn.execute(
            "SELECT id, status, deleted_at FROM assessments WHERE id = ?",
            (assessment_id,),
        ).fetchone()
        assert a_row == (assessment_id, "policy_verified", None)

        e_row = conn.execute(
            "SELECT id, status, cleanup_status FROM assessment_executions WHERE id = ?",
            (exec_id,),
        ).fetchone()
        assert e_row == (exec_id, "failed", "verified")

        r_row = conn.execute(
            "SELECT id, status, preparation_state FROM assessment_runs WHERE id = ?",
            (run_id,),
        ).fetchone()
        assert r_row == (run_id, "completed", "ready")

        # 1. CHECK constraint rejects invalid preparation_state.
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO assessment_runs (
                    id, assessment_id, engagement_id, target_id,
                    execution_mode, max_concurrency, status, preparation_state,
                    selected_tools_json, total_children,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'sequential', 1, 'queued', 'bogus', '[]', 1, ?, ?)
                """,
                (str(uuid4()), assessment_id, engagement_id, target_id, ts, ts),
            )
        conn.rollback()

        # 2. trg_assessments_no_deleted_insert rejects inserting an already-deleted assessment.
        with pytest.raises(sqlite3.IntegrityError, match="already deleted"):
            conn.execute(
                """
                INSERT INTO assessments (
                    id, engagement_id, target_id, name, status,
                    checkpoint_a_outcome, checkpoint_a_reason_codes_json,
                    checkpoint_a_snapshot_id, allows_execution,
                    deleted_at, created_at, updated_at
                ) VALUES (?, ?, ?, 'Pre-deleted', 'policy_denied', 'deny', '[]', NULL, 0, ?, ?, ?)
                """,
                (str(uuid4()), engagement_id, target_id, ts, ts, ts),
            )
        conn.rollback()

        # 3. trg_assessments_immutable_invariants_update blocks soft delete during preparing run.
        preparing_run_id = str(uuid4())
        conn.execute(
            """
            INSERT INTO assessment_runs (
                id, assessment_id, engagement_id, target_id,
                execution_mode, max_concurrency, status, preparation_state,
                selected_tools_json, total_children,
                created_at, updated_at, execution_class
            ) VALUES (?, ?, ?, ?, 'sequential', 1, 'queued', 'preparing', '[]', 2, ?, ?,
                'simulation')
            """,
            (preparing_run_id, assessment_id, engagement_id, target_id, ts, ts),
        )
        conn.commit()
        with pytest.raises(sqlite3.IntegrityError, match="multi-tool run is active"):
            conn.execute(
                "UPDATE assessments SET deleted_at = ?, updated_at = ? WHERE id = ?",
                (ts, ts, assessment_id),
            )
        conn.rollback()

        # 4. trg_assessment_runs_lifecycle_invariants_update rejects terminal status regression.
        with pytest.raises(sqlite3.IntegrityError, match="Terminal assessment run status"):
            conn.execute(
                "UPDATE assessment_runs SET status = 'running' WHERE id = ?",
                (run_id,),
            )
        conn.rollback()

        # 5. Lifecycle trigger rejects changing a finalized preparation_state.
        with pytest.raises(sqlite3.IntegrityError, match="Finalized assessment run"):
            conn.execute(
                "UPDATE assessment_runs SET preparation_state = 'preparing' WHERE id = ?",
                (run_id,),
            )
        conn.rollback()

        # 6. Stopped-run trigger rejects queuing a child on a non-preparing/stopped run.
        # The seeded run predates the 0021 columns (legacy, unclassified, and 0021 rightly
        # accepts no children for it), so use a freshly classified failed run.
        classified_failed_run_id = str(uuid4())
        conn.execute(
            """
            INSERT INTO assessment_runs (
                id, assessment_id, engagement_id, target_id,
                execution_mode, max_concurrency, status, preparation_state,
                selected_tools_json, total_children,
                created_at, updated_at, execution_class
            ) VALUES (?, ?, ?, ?, 'sequential', 1, 'failed', 'failed', '[]', 1, ?, ?, 'simulation')
            """,
            (classified_failed_run_id, assessment_id, engagement_id, target_id, ts, ts),
        )
        conn.commit()
        with pytest.raises(sqlite3.IntegrityError, match="cancelled, failed, or non-preparing run"):
            conn.execute(
                """
                INSERT INTO assessment_executions (execution_class, network_mode,
                    id, assessment_id, engagement_id, target_id, attempt_number,
                    checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                    checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                    allows_execution, tool_id, tool_version, tool_config_json,
                    status, cleanup_status, timeout_seconds,
                    run_id, tool_slot_index, created_at, updated_at
                ) VALUES ('simulation', 'none',
                    ?, ?, ?, ?, 2,
                    ?, ?, 'allow', '["SCOPE_MATCHED_OFFLINE"]',
                    0, 'mock-scanner', '1.0.0', '{}',
                    'queued', 'not_started', 60,
                    ?, 0, ?, ?
                )
                """,
                (
                    str(uuid4()),
                    assessment_id,
                    engagement_id,
                    target_id,
                    snap_a_id,
                    snap_b_id,
                    classified_failed_run_id,
                    ts,
                    ts,
                ),
            )
        conn.rollback()

        # Mark the preparing run terminal so we can test unresolved cleanup check and soft delete.
        conn.execute(
            "UPDATE assessment_runs SET status = 'cancelled', preparation_state = 'cancelled' "
            "WHERE id = ?",
            (preparing_run_id,),
        )
        conn.execute(
            """
            INSERT INTO execution_cleanup_tasks (
                execution_id, runtime_kind, state, attempts, created_at, updated_at
            ) VALUES (?, 'rootless', 'pending', 1, ?, ?)
            """,
            (exec_id, ts, ts),
        )
        conn.commit()

        # 7. Immutable trigger blocks soft delete while execution cleanup is unresolved.
        with pytest.raises(sqlite3.IntegrityError, match="cleanup is unresolved"):
            conn.execute(
                "UPDATE assessments SET deleted_at = ?, updated_at = ? WHERE id = ?",
                (ts, ts, assessment_id),
            )
        conn.rollback()

        # Resolve cleanup task and soft-delete assessment cleanly.
        conn.execute(
            "UPDATE execution_cleanup_tasks SET state = 'verified' WHERE execution_id = ?",
            (exec_id,),
        )
        conn.execute(
            "UPDATE assessments SET deleted_at = ?, updated_at = ? WHERE id = ?",
            (ts, ts, assessment_id),
        )
        conn.commit()

        # 8. Deleted-assessment trigger rejects a new execution on a deleted assessment.
        with pytest.raises(sqlite3.IntegrityError, match="deleted assessment"):
            conn.execute(
                """
                INSERT INTO assessment_executions (execution_class, network_mode,
                    id, assessment_id, engagement_id, target_id, attempt_number,
                    checkpoint_a_snapshot_id, checkpoint_b_snapshot_id,
                    checkpoint_b_outcome, checkpoint_b_reason_codes_json,
                    allows_execution, tool_id, tool_version, tool_config_json,
                    status, cleanup_status, timeout_seconds,
                    created_at, updated_at
                ) VALUES ('simulation', 'none',
                    ?, ?, ?, ?, 3,
                    ?, ?, 'allow', '["SCOPE_MATCHED_OFFLINE"]',
                    0, 'mock-scanner', '1.0.0', '{}',
                    'queued', 'not_started', 60,
                    ?, ?
                )
                """,
                (
                    str(uuid4()),
                    assessment_id,
                    engagement_id,
                    target_id,
                    snap_a_id,
                    snap_b_id,
                    ts,
                    ts,
                ),
            )
        conn.rollback()

        # 9. Deleted-assessment trigger rejects a new run on a deleted assessment.
        with pytest.raises(sqlite3.IntegrityError, match="deleted assessment"):
            conn.execute(
                """
                INSERT INTO assessment_runs (
                    id, assessment_id, engagement_id, target_id,
                    execution_mode, max_concurrency, status, preparation_state,
                    selected_tools_json, total_children,
                    created_at, updated_at, execution_class
                ) VALUES (?, ?, ?, ?, 'sequential', 1, 'queued', 'preparing', '[]', 1, ?, ?,
                'simulation')
                """,
                (str(uuid4()), assessment_id, engagement_id, target_id, ts, ts),
            )
        conn.rollback()


@pytest.mark.asyncio
async def test_0020_is_idempotent_on_already_complete_0019_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "complete_0019.db"
    db_url = f"sqlite+aiosqlite:///{db_path}"
    cfg = _alembic_config(db_url)

    await asyncio.to_thread(command.upgrade, cfg, "head")

    db = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    ts = BASE_NOW.isoformat()
    run_id = str(uuid4())
    try:
        async with db.session_factory() as s:
            assessment, _, _, exec_id = await _seed_and_queue(s, dns)
            await s.execute(
                text(
                    """
                    INSERT INTO assessment_runs (
                        id, assessment_id, engagement_id, target_id,
                        execution_mode, max_concurrency, status, preparation_state,
                        selected_tools_json, total_children,
                        created_at, updated_at, execution_class
                    ) VALUES (
                        :id, :aid, :eid, :tid,
                        'sequential', 1, 'failed', 'failed',
                        '[]', 1, :ts, :ts, 'simulation'
                    )
                    """
                ),
                {
                    "id": run_id,
                    "aid": assessment.id,
                    "eid": assessment.engagement_id,
                    "tid": assessment.target_id,
                    "ts": ts,
                },
            )
            await s.commit()
            assessment_id = assessment.id
    finally:
        await db.dispose()
    _revert_to_0019_state(db_path)

    with _connect(db_path) as conn:
        triggers_before = _triggers(conn)
        assert EXPECTED_TRIGGERS.issubset(triggers_before.keys())

    await asyncio.to_thread(command.upgrade, cfg, "head")

    with _connect(db_path) as conn:
        assert _alembic_version(conn) == REV_0021
        assert INDEX_NAME in _table_indexes(conn, "assessments")
        assert "preparation_state" in _table_columns(conn, "assessment_runs")
        triggers_after = _triggers(conn)
        for name in EXPECTED_TRIGGERS:
            assert triggers_after[name] == triggers_before[name]

        assert conn.execute(
            "SELECT id, status FROM assessments WHERE id = ?",
            (assessment_id,),
        ).fetchone() == (assessment_id, "policy_verified")
        assert conn.execute(
            "SELECT id, status FROM assessment_executions WHERE id = ?",
            (exec_id,),
        ).fetchone() == (exec_id, "queued")
        assert conn.execute(
            "SELECT id, status, preparation_state FROM assessment_runs WHERE id = ?",
            (run_id,),
        ).fetchone() == (run_id, "failed", "failed")


def test_0020_downgrade_and_full_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "roundtrip_0020.db"
    db_url = f"sqlite+aiosqlite:///{db_path}"
    cfg = _alembic_config(db_url)

    command.upgrade(cfg, "head")
    with _connect(db_path) as conn:
        assert _alembic_version(conn) == REV_0021
        assert "preparation_state" in _table_columns(conn, "assessment_runs")
        assert INDEX_NAME in _table_indexes(conn, "assessments")
        assert EXPECTED_TRIGGERS.issubset(_triggers(conn).keys())

    # Downgrade 0020 -> 0019 leaves repaired 0019 schema objects intact.
    command.downgrade(cfg, REV_0019)
    with _connect(db_path) as conn:
        assert _alembic_version(conn) == REV_0019
        assert "preparation_state" in _table_columns(conn, "assessment_runs")
        assert INDEX_NAME in _table_indexes(conn, "assessments")
        assert EXPECTED_TRIGGERS.issubset(_triggers(conn).keys())

    # Downgrade 0019 -> 0018 removes 0019 objects cleanly and restores 0006 trigger.
    command.downgrade(cfg, REV_0018)
    with _connect(db_path) as conn:
        assert _alembic_version(conn) == REV_0018
        assert "deleted_at" not in _table_columns(conn, "assessments")
        assert "preparation_state" not in _table_columns(conn, "assessment_runs")
        assert INDEX_NAME not in _table_indexes(conn, "assessments")
        triggers_0018 = _triggers(conn)
        assert "trg_assessments_no_deleted_insert" not in triggers_0018
        assert "trg_executions_block_deleted_assessment_insert" not in triggers_0018
        assert "trg_assessment_runs_block_deleted_assessment_insert" not in triggers_0018
        assert "trg_executions_block_stopped_run_insert" not in triggers_0018
        assert "trg_assessment_runs_lifecycle_invariants_update" not in triggers_0018
        assert "trg_assessments_immutable_invariants_update" in triggers_0018
        assert "deleted_at" not in triggers_0018["trg_assessments_immutable_invariants_update"]

    # Re-upgrade 0018 -> head restores everything.
    command.upgrade(cfg, "head")
    with _connect(db_path) as conn:
        assert _alembic_version(conn) == REV_0021
        assert "deleted_at" in _table_columns(conn, "assessments")
        assert "preparation_state" in _table_columns(conn, "assessment_runs")
        assert INDEX_NAME in _table_indexes(conn, "assessments")
        assert EXPECTED_TRIGGERS.issubset(_triggers(conn).keys())


def test_0020_non_sqlite_upgrade_inspects_schema_without_sqlite_triggers() -> None:
    module = _load_migration_0020_module()

    pg_bind = MagicMock()
    pg_bind.dialect.name = "postgresql"

    # Case A: both column and index missing -> adds both, emits no trigger DDL.
    inspector_missing = MagicMock()
    inspector_missing.get_columns.return_value = [{"name": "id"}, {"name": "status"}]
    inspector_missing.get_indexes.return_value = []

    with (
        patch.object(module.op, "get_bind", return_value=pg_bind),
        patch.object(module.op, "execute") as mock_execute,
        patch.object(module.op, "create_index") as mock_create_index,
        patch.object(module.sa, "inspect", return_value=inspector_missing),
    ):
        module.upgrade()

    executed_sql = [str(call.args[0]) for call in mock_execute.call_args_list]
    assert len(executed_sql) == 1
    assert "ALTER TABLE assessment_runs ADD COLUMN preparation_state" in executed_sql[0]
    assert all("TRIGGER" not in sql.upper() for sql in executed_sql)
    mock_create_index.assert_called_once_with(
        INDEX_NAME,
        "assessments",
        ["engagement_id", "deleted_at", "created_at"],
        unique=False,
    )

    # Case B: both already present -> no DDL executed at all.
    inspector_present = MagicMock()
    inspector_present.get_columns.return_value = [{"name": "id"}, {"name": "preparation_state"}]
    inspector_present.get_indexes.return_value = [{"name": INDEX_NAME}]

    with (
        patch.object(module.op, "get_bind", return_value=pg_bind),
        patch.object(module.op, "execute") as mock_execute_b,
        patch.object(module.op, "create_index") as mock_create_index_b,
        patch.object(module.sa, "inspect", return_value=inspector_present),
    ):
        module.upgrade()

    mock_execute_b.assert_not_called()
    mock_create_index_b.assert_not_called()
