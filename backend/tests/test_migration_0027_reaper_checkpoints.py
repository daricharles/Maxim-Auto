"""Migration 0027: the persisted reaper ledger checkpoint (ADR-020 §22.18). Temporary DBs only."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import pytest
from alembic import command

from app.core.database_guard import DatabaseGuardError
from tests.test_migration_0021_execution_classification import _connect, _head_with_execution
from tests.test_scanning_engine import _alembic_config

REV_0026 = "20261224_0026"
REV_0027 = "20261224_0027"
HEAD = "20261224_0028"  # 0028 (attestations) sits on top of this migration
TRIGGERS = {"trg_reaper_checkpoints_forward_only", "trg_reaper_checkpoints_no_delete"}
H1, H2 = "a" * 64, "b" * 64
EPOCH = "e" * 32
ROW = ("install-1", EPOCH, 5, H1, "boot-1", "2026-12-28 00:00:00")


def _upgrade(tmp_path: Path) -> Path:
    path = tmp_path / "cp.db"
    command.upgrade(_alembic_config(f"sqlite+aiosqlite:///{path}"), "head")
    return path


def _insert(conn: sqlite3.Connection, row: tuple[object, ...] = ROW) -> None:
    conn.execute(
        "INSERT INTO reaper_ledger_checkpoints "
        "(installation_id, ledger_epoch, seq, head_hash, reaper_boot_id, observed_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        row,
    )


def _update(conn: sqlite3.Connection, **cols: object) -> None:
    sets = ", ".join(f"{c} = ?" for c in cols)
    conn.execute(
        f"UPDATE reaper_ledger_checkpoints SET {sets} "  # noqa: S608
        "WHERE installation_id = 'install-1' AND ledger_epoch = ?",
        (*cols.values(), EPOCH),
    )


def test_the_table_and_its_triggers_exist_at_head(tmp_path: Path) -> None:
    with _connect(_upgrade(tmp_path)) as conn:
        assert conn.execute("SELECT version_num FROM alembic_version").fetchone()[0] == HEAD
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        assert TRIGGERS <= names
        cols = {r[1] for r in conn.execute("PRAGMA table_info(reaper_ledger_checkpoints)")}
        assert cols == {
            "installation_id",
            "ledger_epoch",
            "seq",
            "head_hash",
            "reaper_boot_id",
            "observed_at",
        }


def test_a_checkpoint_only_moves_forward_or_repeats_exactly(tmp_path: Path) -> None:
    with _connect(_upgrade(tmp_path)) as conn:
        _insert(conn)
        _update(conn, seq=5, head_hash=H1)  # the identical re-observation
        _update(conn, seq=6, head_hash=H2)  # forward
        assert conn.execute("SELECT seq, head_hash FROM reaper_ledger_checkpoints").fetchone()[
            :2
        ] == (6, H2)
        with pytest.raises(sqlite3.IntegrityError, match="only moves forward"):
            _update(conn, seq=5, head_hash=H1)  # back
        with pytest.raises(sqlite3.IntegrityError, match="only moves forward"):
            _update(conn, seq=6, head_hash=H1)  # same position, another head
        assert conn.execute("SELECT seq FROM reaper_ledger_checkpoints").fetchone()[0] == 6


def test_the_key_never_changes_and_rows_are_never_deleted(tmp_path: Path) -> None:
    with _connect(_upgrade(tmp_path)) as conn:
        _insert(conn)
        with pytest.raises(sqlite3.IntegrityError, match="only moves forward"):
            _update(conn, installation_id="other", seq=9)
        with pytest.raises(sqlite3.IntegrityError, match="only moves forward"):
            _update(conn, ledger_epoch="f" * 32, seq=9)
        with pytest.raises(sqlite3.IntegrityError, match="cannot be deleted"):
            conn.execute("DELETE FROM reaper_ledger_checkpoints")
        assert conn.execute("SELECT COUNT(*) FROM reaper_ledger_checkpoints").fetchone()[0] == 1


@pytest.mark.parametrize(
    "row",
    [
        ("install-1", EPOCH, -1, H1, "b", "2026-12-28 00:00:00"),  # negative sequence
        ("install-1", EPOCH, 1, "a" * 63, "b", "2026-12-28 00:00:00"),  # short hash
        ("install-1", EPOCH, 1, "A" * 64, "b", "2026-12-28 00:00:00"),  # not lowercase hex
        ("install-1", EPOCH, 1, "g" * 64, "b", "2026-12-28 00:00:00"),  # not hex
        ("install-1", "E" * 32, 1, H1, "b", "2026-12-28 00:00:00"),  # upper-case epoch
    ],
)
def test_malformed_rows_are_refused_by_the_checks(tmp_path: Path, row: tuple[object, ...]) -> None:
    with _connect(_upgrade(tmp_path)) as conn, pytest.raises(sqlite3.IntegrityError):
        _insert(conn, row)


def test_one_row_per_installation_and_epoch_a_new_epoch_is_a_new_row(tmp_path: Path) -> None:
    with _connect(_upgrade(tmp_path)) as conn:
        _insert(conn)
        with pytest.raises(sqlite3.IntegrityError):
            _insert(conn)
        _insert(conn, ("install-1", "f" * 32, 0, H1, "boot-2", "2026-12-28 00:00:00"))
        assert conn.execute("SELECT COUNT(*) FROM reaper_ledger_checkpoints").fetchone()[0] == 2


def test_downgrade_removes_the_table_and_its_triggers_on_a_quiet_database(tmp_path: Path) -> None:
    path = _upgrade(tmp_path)
    command.downgrade(_alembic_config(f"sqlite+aiosqlite:///{path}"), REV_0026)
    with _connect(path) as conn:
        assert conn.execute("SELECT version_num FROM alembic_version").fetchone()[0] == REV_0026
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        assert "reaper_ledger_checkpoints" not in tables and not TRIGGERS & names


async def test_downgrade_is_refused_while_work_has_not_finished(tmp_path: Path) -> None:
    path, _exec = await _head_with_execution(tmp_path)  # a queued execution
    cfg = _alembic_config(f"sqlite+aiosqlite:///{path}")
    with pytest.raises(DatabaseGuardError):
        await asyncio.to_thread(command.downgrade, cfg, REV_0026)
    with _connect(path) as conn:
        assert conn.execute("SELECT version_num FROM alembic_version").fetchone()[0] == HEAD
        assert conn.execute("SELECT COUNT(*) FROM reaper_ledger_checkpoints").fetchone()[0] == 0
