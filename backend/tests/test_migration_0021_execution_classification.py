"""Migration 20261224_0021 (ADR-020 Stage 1): columns, triggers, legacy rows, downgrade.

Temporary databases only; the protected real databases are never opened.
"""

from __future__ import annotations

import asyncio
import sqlite3
from itertools import count
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic import command

from app.core.database_guard import DatabaseGuardError
from app.db.session import DatabaseManager
from tests.test_scanning_engine import _alembic_config, _FakeDNSClient, _seed_and_queue

REV_0020 = "20261224_0020"
REV_0021 = "20261224_0021"

M1_TRIGGERS = {
    "trg_executions_class_required_insert",
    "trg_assessment_runs_class_required_insert",
    "trg_executions_class_immutable_update",
    "trg_executions_simulation_network_none_insert",
    "trg_assessment_runs_class_immutable_update",
    "trg_executions_child_class_matches_run_insert",
}


def _connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.row_factory = sqlite3.Row
    return conn


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})")}


def _triggers(conn: sqlite3.Connection) -> set[str]:
    return {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}


async def _head_with_execution(tmp_path: Path) -> tuple[Path, str]:
    db_path = tmp_path / "head.db"
    url = f"sqlite+aiosqlite:///{db_path}"
    await asyncio.to_thread(command.upgrade, _alembic_config(url), "head")
    db = DatabaseManager(url)
    try:
        async with db.session_factory() as s:
            _, _, _, exec_id = await _seed_and_queue(s, _FakeDNSClient())
    finally:
        await db.dispose()
    return db_path, exec_id


_attempts = count(100)


def _clone_execution(conn: sqlite3.Connection, exec_id: str, **overrides: Any) -> str:
    """Insert a terminal (`policy_blocked`) copy of an execution with overrides.

    Terminal rows do not collide with the one-active-execution indexes, and the source row
    is never mutated.
    """
    row = dict(
        conn.execute("SELECT * FROM assessment_executions WHERE id=?", (exec_id,)).fetchone()
    )
    new_id = str(uuid4())
    row.update(
        id=new_id,
        attempt_number=next(_attempts),
        status="policy_blocked",
        checkpoint_b_outcome="deny",
        cancellation_requested_at=None,
        cancellation_reason=None,
        finished_at=None,
    )
    row.update(overrides)
    cols = ", ".join(row)
    params = ", ".join(f":{c}" for c in row)
    conn.execute(f"INSERT INTO assessment_executions ({cols}) VALUES ({params})", row)  # noqa: S608
    return new_id


def _cancel_execution(conn: sqlite3.Connection, exec_id: str) -> None:
    """Move the seeded queued execution to a finished state so downgrades are not blocked."""
    conn.execute(
        "UPDATE assessment_executions SET status='cancelled', "
        "cancellation_requested_at=created_at, "
        "cancellation_reason='test', finished_at=created_at WHERE id=?",
        (exec_id,),
    )


@pytest.mark.asyncio
async def test_upgrade_adds_columns_and_triggers_without_touching_legacy_rows(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "up.db"
    url = f"sqlite+aiosqlite:///{db_path}"
    cfg = _alembic_config(url)
    await asyncio.to_thread(command.upgrade, cfg, REV_0020)
    conn = _connect(db_path)
    try:
        assert "execution_class" not in _columns(conn, "assessment_executions")
        assert not (M1_TRIGGERS & _triggers(conn))
    finally:
        conn.close()
    await asyncio.to_thread(command.upgrade, cfg, REV_0021)
    conn = _connect(db_path)
    try:
        assert {"execution_class", "network_mode"} <= _columns(conn, "assessment_executions")
        assert "execution_class" in _columns(conn, "assessment_runs")
        assert "permitted_execution_classes_json" in _columns(conn, "engagements")
        assert M1_TRIGGERS <= _triggers(conn)
        # The frozen Phase 3D marker and its trigger are untouched.
        assert "trg_executions_immutable_and_transitions_update" in _triggers(conn)
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_service_created_executions_are_simulation_none_and_engagement_default(
    tmp_path: Path,
) -> None:
    db_path, exec_id = await _head_with_execution(tmp_path)
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT execution_class, network_mode, allows_execution "
            "FROM assessment_executions WHERE id=?",
            (exec_id,),
        ).fetchone()
        assert (row["execution_class"], row["network_mode"]) == ("simulation", "none")
        assert row["allows_execution"] == 0
        perms = conn.execute("SELECT permitted_execution_classes_json FROM engagements").fetchone()
        assert perms[0] == '["simulation"]'
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_triggers_enforce_class_and_network_invariants(tmp_path: Path) -> None:
    db_path, exec_id = await _head_with_execution(tmp_path)
    conn = _connect(db_path)
    try:
        # Item 1: new unclassified / unrecorded rows are rejected.
        with pytest.raises(sqlite3.IntegrityError, match="recorded class"):
            _clone_execution(conn, exec_id, execution_class="unclassified")
        with pytest.raises(sqlite3.IntegrityError, match="recorded class"):
            _clone_execution(conn, exec_id, execution_class="real", network_mode="unrecorded")
        # Item 3: simulation requires network none.
        for mode in ("internal_only", "restricted_egress"):
            with pytest.raises(sqlite3.IntegrityError, match="requires network mode none"):
                _clone_execution(conn, exec_id, execution_class="simulation", network_mode=mode)
        # CHECK: unknown values are rejected.
        with pytest.raises(sqlite3.IntegrityError):
            _clone_execution(conn, exec_id, execution_class="bogus", network_mode="none")
        with pytest.raises(sqlite3.IntegrityError):
            _clone_execution(conn, exec_id, execution_class="simulation", network_mode="bogus")
        # Item 2: immutable, with no exception (including simulation -> real).
        for column, value in (
            ("execution_class", "real"),
            ("execution_class", "unclassified"),
            ("network_mode", "restricted_egress"),
            ("network_mode", "unrecorded"),
        ):
            with pytest.raises(sqlite3.IntegrityError, match="immutable"):
                conn.execute(
                    f"UPDATE assessment_executions SET {column}=? WHERE id=?",  # noqa: S608
                    (value, exec_id),
                )
        # A same-value update is allowed (no change).
        conn.execute(
            "UPDATE assessment_executions SET execution_class='simulation' WHERE id=?", (exec_id,)
        )
        # A `real` row can be inserted only with a recorded non-legacy network mode, and is
        # not made launchable: allows_execution stays 0 by CHECK.
        real_id = _clone_execution(
            conn, exec_id, execution_class="real", network_mode="restricted_egress"
        )
        assert real_id
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE assessment_executions SET allows_execution=1 WHERE id=?", (real_id,)
            )
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_run_class_triggers(tmp_path: Path) -> None:
    db_path, exec_id = await _head_with_execution(tmp_path)
    conn = _connect(db_path)
    try:
        a = conn.execute(
            "SELECT assessment_id, engagement_id, target_id FROM assessment_executions WHERE id=?",
            (exec_id,),
        ).fetchone()

        def insert_run(run_class: str) -> str:
            rid = str(uuid4())
            conn.execute(
                "INSERT INTO assessment_runs (id, assessment_id, engagement_id, target_id, "
                "execution_mode, max_concurrency, status, preparation_state, selected_tools_json, "
                "total_children, created_at, updated_at, execution_class) VALUES "
                "(?, ?, ?, ?, 'sequential', 1, 'queued', 'preparing', '[]', 1, "
                "'2026-12-24T00:00:00+00:00', '2026-12-24T00:00:00+00:00', ?)",
                (rid, a["assessment_id"], a["engagement_id"], a["target_id"], run_class),
            )
            return rid

        with pytest.raises(sqlite3.IntegrityError, match="recorded execution class"):
            insert_run("unclassified")
        run_id = insert_run("simulation")
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("UPDATE assessment_runs SET execution_class='real' WHERE id=?", (run_id,))
        # Child class must equal the run class.
        with pytest.raises(sqlite3.IntegrityError, match="must equal its run class"):
            _clone_execution(
                conn,
                exec_id,
                run_id=run_id,
                tool_slot_index=0,
                execution_class="real",
                network_mode="restricted_egress",
            )
        ok = _clone_execution(conn, exec_id, run_id=run_id, tool_slot_index=0)
        assert ok
    finally:
        conn.close()


async def _head_with_finished_execution(tmp_path: Path) -> tuple[Path, str, Any]:
    db_path, exec_id = await _head_with_execution(tmp_path)
    conn = _connect(db_path)
    try:
        _cancel_execution(conn, exec_id)
        conn.commit()
    finally:
        conn.close()
    return db_path, exec_id, _alembic_config(f"sqlite+aiosqlite:///{db_path}")


@pytest.mark.asyncio
async def test_downgrade_refuses_while_executions_are_active(tmp_path: Path) -> None:
    db_path, _ = await _head_with_execution(tmp_path)
    cfg = _alembic_config(f"sqlite+aiosqlite:///{db_path}")
    with pytest.raises(DatabaseGuardError, match="Downgrade refused"):
        await asyncio.to_thread(command.downgrade, cfg, REV_0020)
    conn = _connect(db_path)
    try:
        assert M1_TRIGGERS <= _triggers(conn)
        assert "execution_class" in _columns(conn, "assessment_executions")
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_downgrade_refuses_when_a_real_execution_exists(tmp_path: Path) -> None:
    db_path, exec_id, cfg = await _head_with_finished_execution(tmp_path)
    conn = _connect(db_path)
    try:
        _clone_execution(conn, exec_id, execution_class="real", network_mode="restricted_egress")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(DatabaseGuardError, match="real executions"):
        await asyncio.to_thread(command.downgrade, cfg, REV_0020)
    conn = _connect(db_path)
    try:
        assert M1_TRIGGERS <= _triggers(conn)
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_downgrade_refuses_when_engagement_permissions_were_changed(
    tmp_path: Path,
) -> None:
    db_path, _, cfg = await _head_with_finished_execution(tmp_path)
    conn = _connect(db_path)
    try:
        conn.execute("UPDATE engagements SET permitted_execution_classes_json='[\"real\"]'")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(DatabaseGuardError, match="permissions"):
        await asyncio.to_thread(command.downgrade, cfg, REV_0020)


@pytest.mark.asyncio
async def test_downgrade_roundtrip_preserves_rows_and_reupgrade_yields_legacy_rows(
    tmp_path: Path,
) -> None:
    db_path, _, cfg = await _head_with_finished_execution(tmp_path)
    await asyncio.to_thread(command.downgrade, cfg, REV_0020)
    conn = _connect(db_path)
    try:
        assert "execution_class" not in _columns(conn, "assessment_executions")
        assert "network_mode" not in _columns(conn, "assessment_executions")
        assert "execution_class" not in _columns(conn, "assessment_runs")
        assert "permitted_execution_classes_json" not in _columns(conn, "engagements")
        assert not (M1_TRIGGERS & _triggers(conn))
        assert conn.execute("SELECT COUNT(*) FROM assessment_executions").fetchone()[0] == 1
    finally:
        conn.close()

    await asyncio.to_thread(command.upgrade, cfg, REV_0021)
    conn = _connect(db_path)
    try:
        assert M1_TRIGGERS <= _triggers(conn)
        row = conn.execute(
            "SELECT execution_class, network_mode, allows_execution FROM assessment_executions"
        ).fetchone()
        # Rows that predate the columns are legacy: unclassified, unrecorded, not executable.
        assert tuple(row) == ("unclassified", "unrecorded", 0)
        # Legacy rows stay legacy: no path from unclassified to any other class (ADR-020 D11).
        for new_class in ("simulation", "real"):
            with pytest.raises(sqlite3.IntegrityError, match="immutable"):
                conn.execute("UPDATE assessment_executions SET execution_class=?", (new_class,))
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute("UPDATE assessment_executions SET network_mode='none'")
        eng = conn.execute("SELECT permitted_execution_classes_json FROM engagements").fetchone()
        assert eng[0] == '["simulation"]'
    finally:
        conn.close()
