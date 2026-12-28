"""The cleanup task is the one source of truth for a finished run's cleanup state (owner decision).

A terminal ``assessment_executions`` row is immutable and keeps what was known when it finished
(after a backend restart a ``real`` run reads ``failed`` / cleanup ``failed``). The reaper's verdict
is projected only into ``execution_cleanup_tasks``; every read presents that task, and nothing
mirrors it back into the row. Temporary databases only.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import pytest
import pytest_asyncio

from app.db.session import DatabaseManager
from app.domain.executions import CleanupStatus
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.schemas.executions import ExecutionRead
from app.services.results_service import ResultsService
from tests.test_migration_0021_execution_classification import (
    _clone_execution,
    _connect,
    _head_with_execution,
)

FINISHED = "2026-12-25 00:00:10.000000"


@dataclass
class Rig:
    db: DatabaseManager
    path: Path
    real_id: str
    sim_id: str
    seed_id: str
    bare_id: str = ""


def _task(conn: sqlite3.Connection, execution_id: str, state: str) -> None:
    conn.execute(
        "INSERT INTO execution_cleanup_tasks "
        "(execution_id, runtime_kind, state, attempts, created_at, updated_at) "
        "VALUES (?, 'rootless', ?, 0, '2026-12-25 00:00:00', '2026-12-25 00:00:00')",
        (execution_id, state),
    )


@pytest_asyncio.fixture
async def rig(tmp_path: Path) -> AsyncIterator[Rig]:
    """A restarted ``real`` run (row ``failed`` / cleanup ``failed``) and a simulation run."""
    path, seed_id = await _head_with_execution(tmp_path)
    conn = _connect(path)
    try:
        real_id = _clone_execution(
            conn,
            seed_id,
            execution_class="real",
            network_mode="internal_only",
            status="failed",
            checkpoint_b_outcome="allow",
            finished_at=FINISHED,
            cleanup_status="failed",
        )
        sim_id = _clone_execution(
            conn,
            seed_id,
            status="completed",
            checkpoint_b_outcome="allow",
            finished_at=FINISHED,
            cleanup_status="verified",
        )
        bare_id = _clone_execution(
            conn,
            seed_id,
            execution_class="real",
            network_mode="internal_only",
            status="failed",
            checkpoint_b_outcome="allow",
            finished_at=FINISHED,
            cleanup_status="failed",
        )
        _task(conn, real_id, "pending")
        conn.commit()
    finally:
        conn.close()
    db = DatabaseManager(f"sqlite+aiosqlite:///{path}")
    try:
        yield Rig(db, path, real_id, sim_id, seed_id, bare_id)
    finally:
        await db.dispose()


async def _presented(r: Rig, execution_id: str) -> dict[str, CleanupStatus]:
    """The cleanup status every read path presents for one execution."""
    out: dict[str, CleanupStatus] = {}
    async with r.db.session_factory() as s:
        repo = SQLAlchemyExecutionRepository(s)
        record = await repo.get_by_id(execution_id)
        assert record is not None
        out["get_by_id"] = record.cleanup_status
        visible = await repo.get_visible_by_id(execution_id)
        assert visible is not None
        out["get_visible_by_id"] = visible.cleanup_status
        listed, _ = await repo.list_by_assessment(record.assessment_id)
        out["list_by_assessment"] = next(e for e in listed if e.id == execution_id).cleanup_status
        out["api_schema"] = ExecutionRead.from_domain(record).cleanup_status
        entry = ResultsService._execution_entry(record, record.execution_class, "test")
        out["report_entry"] = CleanupStatus(entry["cleanup_status"])
    return out


def _set_task(r: Rig, execution_id: str, state: str) -> None:
    conn = _connect(r.path)
    try:
        conn.execute(
            "UPDATE execution_cleanup_tasks SET state=? WHERE execution_id=?", (state, execution_id)
        )
        conn.commit()
    finally:
        conn.close()


def _raw(r: Rig, execution_id: str) -> str:
    conn = _connect(r.path)
    try:
        return str(
            conn.execute(
                "SELECT cleanup_status FROM assessment_executions WHERE id=?", (execution_id,)
            ).fetchone()[0]
        )
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_a_restarted_real_run_presents_its_pending_task(rig: Rig) -> None:
    assert _raw(rig, rig.real_id) == "failed"  # what the immutable row recorded at the restart
    assert set((await _presented(rig, rig.real_id)).values()) == {CleanupStatus.PENDING}


@pytest.mark.asyncio
async def test_a_verified_task_is_presented_everywhere_without_touching_the_row(rig: Rig) -> None:
    _set_task(rig, rig.real_id, "verified")
    assert set((await _presented(rig, rig.real_id)).values()) == {CleanupStatus.VERIFIED}
    assert _raw(rig, rig.real_id) == "failed"  # never mirrored back into the row


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("task", "shown"),
    [
        ("pending", CleanupStatus.PENDING),
        ("verified", CleanupStatus.VERIFIED),
        ("failed", CleanupStatus.FAILED),
        ("ownership_unknown", CleanupStatus.FAILED),  # needs an operator, so it reads as failed
    ],
)
async def test_every_task_state_is_presented_on_every_read_path(
    rig: Rig, task: str, shown: CleanupStatus
) -> None:
    _set_task(rig, rig.real_id, task)
    assert set((await _presented(rig, rig.real_id)).values()) == {shown}


@pytest.mark.asyncio
async def test_without_a_task_the_row_is_what_is_presented(rig: Rig) -> None:
    assert set((await _presented(rig, rig.bare_id)).values()) == {CleanupStatus.FAILED}


@pytest.mark.asyncio
async def test_a_simulation_run_without_a_task_is_unchanged(rig: Rig) -> None:
    assert set((await _presented(rig, rig.sim_id)).values()) == {CleanupStatus.VERIFIED}
    assert _raw(rig, rig.sim_id) == "verified"


@pytest.mark.asyncio
async def test_an_active_run_is_not_overlaid(rig: Rig) -> None:
    """Only a finished run's row is stale; an active run keeps the status its worker recorded."""
    async with rig.db.session_factory() as s:
        repo = SQLAlchemyExecutionRepository(s)
        active = await repo.get_by_id(rig.seed_id)  # the seeded queued execution
        assert active is not None and active.status.value == "queued"
        assert active.cleanup_status is CleanupStatus.NOT_STARTED


def test_nothing_outside_the_repository_reads_the_raw_column_for_a_decision() -> None:
    """Guard: a new reader of the raw column would bypass the task table."""
    root = Path(__file__).resolve().parents[1] / "app"
    allowed = {
        "repositories/execution_repository.py",
        "db/models/execution.py",
    }
    pattern = re.compile(r"AssessmentExecutionModel\.cleanup_status|\.cleanup_status\s*==")
    offenders = [
        str(p.relative_to(root))
        for p in root.rglob("*.py")
        if str(p.relative_to(root)) not in allowed and pattern.search(p.read_text())
    ]
    assert offenders == []
