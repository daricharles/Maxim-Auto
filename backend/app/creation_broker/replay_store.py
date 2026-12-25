"""The broker's durable replay store (ADR-020 §6.9).

SQLite with ``synchronous=FULL`` so a commit is on disk before the caller acts
(consume-then-act). The store is the only authority: there is no in-memory mode
and no "treat a missing store as empty". A marker file written beside the
database records that a store once existed, so a deleted or swapped database is
reported unavailable rather than silently reinitialised.
"""

from __future__ import annotations

import os
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

STATES = ("provision_consumed", "provisioned", "launch_consumed", "stopped", "terminal")
_NEXT: dict[str, frozenset[str]] = {
    "provision_consumed": frozenset({"provisioned", "stopped"}),
    "provisioned": frozenset({"launch_consumed", "stopped"}),
    "launch_consumed": frozenset({"stopped", "terminal"}),
    "stopped": frozenset({"terminal"}),
    "terminal": frozenset(),
}

DB_NAME = "replay.db"
MARKER_NAME = "replay.epoch"


class ReplayStoreUnavailable(Exception):
    """Unreadable, corrupt, or absent while its epoch marker exists."""


class ReplayError(Exception):
    """A record was refused by the store; ``reason`` is a stable code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ReplayStore:
    def __init__(self, conn: sqlite3.Connection, epoch: str) -> None:
        self._conn = conn
        self.epoch = epoch

    @classmethod
    def open(cls, directory: Path) -> ReplayStore:
        directory = Path(directory)
        db_path = directory / DB_NAME
        marker = directory / MARKER_NAME
        try:
            existed = marker.exists()
            if existed and not db_path.exists():
                raise ReplayStoreUnavailable("epoch marker exists but the database is missing")
            if db_path.exists() and not existed:
                raise ReplayStoreUnavailable("database exists without its epoch marker")
            directory.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(db_path, isolation_level=None, timeout=5.0)
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA journal_mode=DELETE")
            if existed:
                epoch = marker.read_text(encoding="ascii").strip()
                if conn.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    raise ReplayStoreUnavailable("integrity check failed")
                row = conn.execute("SELECT value FROM meta WHERE key='epoch'").fetchone()
                if row is None or row[0] != epoch:
                    raise ReplayStoreUnavailable("epoch does not match its marker")
                return cls(conn, epoch)
            epoch = secrets.token_hex(16)
            conn.executescript(
                """
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE executions (
                    execution_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    boot_id TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    provision_record_hash TEXT NOT NULL,
                    receipt_hash TEXT,
                    reaper_ack_id TEXT
                );
                CREATE TABLE nonces (
                    nonce TEXT PRIMARY KEY,
                    execution_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    boot_id TEXT NOT NULL
                );
                """
            )
            conn.execute("INSERT INTO meta VALUES ('epoch', ?)", (epoch,))
            tmp = marker.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(epoch)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, marker)
            return cls(conn, epoch)
        except ReplayStoreUnavailable:
            raise
        except (sqlite3.Error, OSError, ValueError) as exc:
            raise ReplayStoreUnavailable(f"{type(exc).__name__}") from exc

    def close(self) -> None:
        self._conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Cursor]:
        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            yield cur
        except BaseException:
            cur.execute("ROLLBACK")
            raise
        else:
            cur.execute("COMMIT")

    def ready(self) -> bool:
        try:
            return bool(self._conn.execute("SELECT 1").fetchone() == (1,))
        except sqlite3.Error:
            return False

    def state(self, execution_id: str) -> str | None:
        row = self._conn.execute(
            "SELECT state FROM executions WHERE execution_id=?", (execution_id,)
        ).fetchone()
        return None if row is None else str(row[0])

    def _transition(self, cur: sqlite3.Cursor, execution_id: str, new: str) -> tuple[Any, ...]:
        row = cur.execute(
            "SELECT state, boot_id, request_hash, provision_record_hash, receipt_hash "
            "FROM executions WHERE execution_id=?",
            (execution_id,),
        ).fetchone()
        if row is None:
            raise ReplayError("unknown_execution")
        if new not in _NEXT[row[0]]:
            raise ReplayError("state_invalid")
        return tuple(row)

    def consume_provision(
        self,
        *,
        execution_id: str,
        nonce: str,
        boot_id: str,
        request_hash: str,
        provision_record_hash: str,
    ) -> None:
        try:
            with self._tx() as cur:
                if cur.execute(
                    "SELECT 1 FROM executions WHERE execution_id=?", (execution_id,)
                ).fetchone():
                    raise ReplayError("replay")
                if cur.execute("SELECT 1 FROM nonces WHERE nonce=?", (nonce,)).fetchone():
                    raise ReplayError("replay")
                cur.execute(
                    "INSERT INTO executions VALUES (?, 'provision_consumed', ?, ?, ?, NULL, NULL)",
                    (execution_id, boot_id, request_hash, provision_record_hash),
                )
                cur.execute(
                    "INSERT INTO nonces VALUES (?, ?, 'provision', ?)",
                    (nonce, execution_id, boot_id),
                )
        except sqlite3.Error as exc:
            raise ReplayStoreUnavailable(type(exc).__name__) from exc

    def mark_provisioned(self, *, execution_id: str, receipt_hash: str, ack_id: str) -> None:
        try:
            with self._tx() as cur:
                self._transition(cur, execution_id, "provisioned")
                cur.execute(
                    "UPDATE executions SET state='provisioned', receipt_hash=?, reaper_ack_id=? "
                    "WHERE execution_id=?",
                    (receipt_hash, ack_id, execution_id),
                )
        except sqlite3.Error as exc:
            raise ReplayStoreUnavailable(type(exc).__name__) from exc

    def consume_launch(
        self,
        *,
        execution_id: str,
        nonce: str,
        boot_id: str,
        provision_record_hash: str,
        receipt_hash: str,
    ) -> None:
        try:
            with self._tx() as cur:
                row = self._transition(cur, execution_id, "launch_consumed")
                if row[1] != boot_id:
                    raise ReplayError("boot_mismatch")
                if row[3] != provision_record_hash or row[4] != receipt_hash:
                    raise ReplayError("hash_mismatch")
                if cur.execute("SELECT 1 FROM nonces WHERE nonce=?", (nonce,)).fetchone():
                    raise ReplayError("replay")
                cur.execute(
                    "INSERT INTO nonces VALUES (?, ?, 'launch', ?)",
                    (nonce, execution_id, boot_id),
                )
                cur.execute(
                    "UPDATE executions SET state='launch_consumed' WHERE execution_id=?",
                    (execution_id,),
                )
        except sqlite3.Error as exc:
            raise ReplayStoreUnavailable(type(exc).__name__) from exc

    def mark_stopped(self, execution_id: str) -> None:
        self._set(execution_id, "stopped")

    def mark_terminal(self, execution_id: str) -> None:
        self._set(execution_id, "terminal")

    def _set(self, execution_id: str, new: str) -> None:
        try:
            with self._tx() as cur:
                self._transition(cur, execution_id, new)
                cur.execute(
                    "UPDATE executions SET state=? WHERE execution_id=?", (new, execution_id)
                )
        except sqlite3.Error as exc:
            raise ReplayStoreUnavailable(type(exc).__name__) from exc

    def needing_reconciliation(self) -> list[str]:
        """Executions whose launch was consumed: never restarted, only stopped (§6.9)."""
        rows = self._conn.execute(
            "SELECT execution_id FROM executions WHERE state='launch_consumed' ORDER BY 1"
        ).fetchall()
        return [str(r[0]) for r in rows]

    def prune_other_boots(self, current_boot_id: str) -> int:
        """Drop nonces issued in earlier boots; execution markers are kept (§6.9)."""
        with self._tx() as cur:
            cur.execute("DELETE FROM nonces WHERE boot_id != ?", (current_boot_id,))
            return cur.rowcount
