"""``reaper.db``: the authoritative cleanup ledger (ADR-017 §6, §8, §9, §13).

Rules enforced by the database itself, not only by callers:

* ``verified`` is final: no update of a verified row, no delete of any row.
* ``ledger_events`` is append-only and hash-chained; ``verify_chain`` detects edits.
* The stop latch is monotonic; it can be cleared only when every intent is verified.
* ``ownership_unknown -> pending`` needs an ``evidence`` event recorded after the
  transition into ``ownership_unknown`` (evidence, never a flag).
An epoch marker beside the database turns a deleted or swapped file into
``LedgerUnavailable`` instead of a silent fresh start.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from app.creation_broker.canonical import sha256_hex
from app.reaper.models import Checkpoint

DB_NAME = "reaper.db"
MARKER_NAME = "reaper.epoch"
GENESIS = "0" * 64

_ALLOWED: dict[str, frozenset[str]] = {
    "registered": frozenset({"pending"}),
    "pending": frozenset({"pending", "failed", "ownership_unknown", "verified"}),
    "failed": frozenset({"pending"}),
    "ownership_unknown": frozenset({"pending"}),
    "verified": frozenset(),
}

_SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE intents (
    execution_id TEXT PRIMARY KEY,
    intent_hash TEXT NOT NULL,
    installation_id TEXT NOT NULL CHECK (length(installation_id) > 0),
    runtime_kind TEXT NOT NULL CHECK (length(runtime_kind) > 0),
    daemon_id TEXT NOT NULL CHECK (length(daemon_id) > 0),
    engagement_id TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    deadline_boot_ns INTEGER NOT NULL,
    ack_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN
        ('registered','pending','failed','ownership_unknown','verified')),
    reason TEXT NOT NULL DEFAULT '',
    state_seq INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    lease_owner TEXT,
    lease_until INTEGER
);
CREATE TABLE ledger_events (
    seq INTEGER PRIMARY KEY,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    execution_id TEXT,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE latch (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    is_set INTEGER NOT NULL,
    reason TEXT NOT NULL
);
INSERT INTO latch VALUES (1, 0, '');
CREATE TABLE attestation_seq (execution_id TEXT PRIMARY KEY, seq INTEGER NOT NULL);
CREATE TABLE credential_evidence (
    execution_id TEXT PRIMARY KEY, kind TEXT NOT NULL, event_seq INTEGER NOT NULL
);

CREATE TRIGGER intents_no_delete BEFORE DELETE ON intents
BEGIN SELECT RAISE(ABORT, 'intents cannot be deleted'); END;
CREATE TRIGGER intents_verified_final BEFORE UPDATE ON intents WHEN OLD.state = 'verified'
BEGIN SELECT RAISE(ABORT, 'verified is final'); END;
CREATE TRIGGER intents_identity_fixed BEFORE UPDATE ON intents
WHEN NEW.execution_id != OLD.execution_id OR NEW.daemon_id != OLD.daemon_id
  OR NEW.installation_id != OLD.installation_id OR NEW.intent_hash != OLD.intent_hash
BEGIN SELECT RAISE(ABORT, 'intent identity is immutable'); END;
CREATE TRIGGER events_no_update BEFORE UPDATE ON ledger_events
BEGIN SELECT RAISE(ABORT, 'ledger events are append-only'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON ledger_events
BEGIN SELECT RAISE(ABORT, 'ledger events are append-only'); END;
CREATE TRIGGER latch_monotonic BEFORE UPDATE ON latch
WHEN OLD.is_set = 1 AND NEW.is_set = 0
  AND (SELECT COUNT(*) FROM intents WHERE state != 'verified') > 0
BEGIN SELECT RAISE(ABORT, 'latch can be cleared only when every intent is verified'); END;
"""


class LedgerUnavailable(Exception):
    """Unreadable, corrupt, tampered, or absent while its marker exists."""


class LedgerError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Ledger:
    def __init__(self, conn: sqlite3.Connection, epoch: str) -> None:
        self._conn = conn
        self.epoch = epoch

    @classmethod
    def open(cls, directory: Path) -> Ledger:
        directory = Path(directory)
        db_path = directory / DB_NAME
        marker = directory / MARKER_NAME
        try:
            existed = marker.exists()
            if existed and not db_path.exists():
                raise LedgerUnavailable("epoch marker exists but the database is missing")
            if db_path.exists() and not existed:
                raise LedgerUnavailable("database exists without its epoch marker")
            directory.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(db_path, isolation_level=None, timeout=5.0)
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA journal_mode=DELETE")
            if existed:
                epoch = marker.read_text(encoding="ascii").strip()
                if conn.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                    raise LedgerUnavailable("integrity check failed")
                row = conn.execute("SELECT value FROM meta WHERE key='epoch'").fetchone()
                if row is None or row[0] != epoch:
                    raise LedgerUnavailable("epoch does not match its marker")
                ledger = cls(conn, epoch)
                if not ledger.verify_chain():
                    raise LedgerUnavailable("event chain does not verify")
                return ledger
            epoch = secrets.token_hex(16)
            conn.executescript(_SCHEMA)
            conn.execute("INSERT INTO meta VALUES ('epoch', ?)", (epoch,))
            conn.execute("INSERT INTO meta VALUES ('generation', '0')")
            tmp = marker.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(epoch)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, marker)
            return cls(conn, epoch)
        except LedgerUnavailable:
            raise
        except (sqlite3.Error, OSError, ValueError) as exc:
            raise LedgerUnavailable(type(exc).__name__) from exc

    def close(self) -> None:
        self._conn.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Cursor]:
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

    # -- event chain ---------------------------------------------------------

    @staticmethod
    def _event_hash(prev: str, seq: int, execution_id: str | None, kind: str, detail: str) -> str:
        return sha256_hex([prev, seq, execution_id, kind, detail])

    def append(
        self, cur: sqlite3.Cursor, execution_id: str | None, kind: str, detail: str = ""
    ) -> int:
        row = cur.execute(
            "SELECT seq, event_hash FROM ledger_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev = row[1] if row else GENESIS
        seq = (row[0] if row else 0) + 1
        cur.execute(
            "INSERT INTO ledger_events VALUES (?, ?, ?, ?, ?, ?)",
            (
                seq,
                prev,
                self._event_hash(prev, seq, execution_id, kind, detail),
                execution_id,
                kind,
                detail,
            ),
        )
        return seq

    def verify_chain(self) -> bool:
        prev = GENESIS
        expected = 1
        for seq, p, h, eid, kind, detail in self._conn.execute(
            "SELECT seq, prev_hash, event_hash, execution_id, kind, detail "
            "FROM ledger_events ORDER BY seq"
        ):
            if seq != expected or p != prev or h != self._event_hash(p, seq, eid, kind, detail):
                return False
            prev = h
            expected += 1
        return True

    def checkpoint(self) -> Checkpoint:
        row = self._conn.execute(
            "SELECT seq, event_hash FROM ledger_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return Checkpoint(self.epoch, row[0] if row else 0, row[1] if row else GENESIS)

    def events(self, execution_id: str | None = None) -> list[tuple[int, str, str]]:
        q = "SELECT seq, kind, detail FROM ledger_events"
        args: tuple[Any, ...] = ()
        if execution_id is not None:
            q += " WHERE execution_id=?"
            args = (execution_id,)
        return [
            (int(a), str(b), str(c)) for a, b, c in self._conn.execute(q + " ORDER BY seq", args)
        ]

    # -- intents -------------------------------------------------------------

    _COLS = (
        "execution_id, intent_hash, installation_id, runtime_kind, daemon_id, engagement_id, "
        "boot_id, deadline_boot_ns, ack_json, state, reason, state_seq, attempts, "
        "lease_owner, lease_until"
    )

    def get_intent(self, execution_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            f"SELECT {self._COLS} FROM intents WHERE execution_id=?",  # noqa: S608
            (execution_id,),
        ).fetchone()
        return (
            None
            if row is None
            else dict(zip(self._COLS.replace(" ", "").split(","), row, strict=True))
        )

    def intents_in(self, *states: str) -> list[dict[str, Any]]:
        marks = ",".join("?" for _ in states)
        rows = self._conn.execute(
            f"SELECT execution_id FROM intents WHERE state IN ({marks}) "  # noqa: S608
            "ORDER BY execution_id",
            states,
        ).fetchall()
        return [i for r in rows if (i := self.get_intent(r[0])) is not None]

    def all_intents(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT execution_id FROM intents ORDER BY execution_id"
        ).fetchall()
        return [i for r in rows if (i := self.get_intent(r[0])) is not None]

    def insert_intent(self, cur: sqlite3.Cursor, fields: dict[str, Any]) -> int:
        seq = self.append(cur, fields["execution_id"], "intent_registered", fields["intent_hash"])
        cur.execute(
            "INSERT INTO intents (execution_id, intent_hash, installation_id, runtime_kind, "
            "daemon_id, engagement_id, boot_id, deadline_boot_ns, ack_json, state, state_seq) "
            "VALUES (:execution_id, :intent_hash, :installation_id, :runtime_kind, :daemon_id, "
            ":engagement_id, :boot_id, :deadline_boot_ns, :ack_json, 'registered', :seq)",
            {**fields, "seq": seq},
        )
        return seq

    def transition(
        self,
        execution_id: str,
        new: str,
        reason: str,
        *,
        bump_attempts: bool = False,
        detail: str = "",
    ) -> None:
        with self.tx() as cur:
            row = cur.execute(
                "SELECT state, state_seq FROM intents WHERE execution_id=?", (execution_id,)
            ).fetchone()
            if row is None:
                raise LedgerError("unknown_execution")
            old, old_seq = row
            if new not in _ALLOWED[old]:
                raise LedgerError("transition_not_allowed")
            if (
                old == "ownership_unknown"
                and not cur.execute(
                    "SELECT 1 FROM ledger_events "
                    "WHERE execution_id=? AND kind='evidence' AND seq>?",
                    (execution_id, old_seq),
                ).fetchone()
            ):
                raise LedgerError("evidence_required")
            seq = self.append(cur, execution_id, f"state:{old}->{new}", f"{reason}|{detail}")
            cur.execute(
                "UPDATE intents SET state=?, reason=?, state_seq=?, attempts=attempts+?, "
                "lease_owner=NULL, lease_until=NULL WHERE execution_id=?",
                (new, reason, seq, 1 if bump_attempts else 0, execution_id),
            )

    def state_event_detail(self, execution_id: str) -> str | None:
        """The ``detail`` of the event that set the intent's current state (``reason|detail``).

        It is part of the hash chain, so a stored detail cannot be edited without ``verify_chain``
        failing. ``None`` when the intent or its event is missing.
        """
        row = self._conn.execute(
            "SELECT e.detail FROM intents i JOIN ledger_events e "
            "ON e.seq = i.state_seq AND e.execution_id = i.execution_id "
            "WHERE i.execution_id=?",
            (execution_id,),
        ).fetchone()
        return None if row is None else str(row[0])

    def record_event(self, execution_id: str | None, kind: str, detail: str = "") -> int:
        with self.tx() as cur:
            return self.append(cur, execution_id, kind, detail)

    def take_lease(self, execution_id: str, owner: str, now_ns: int, ttl_ns: int) -> bool:
        with self.tx() as cur:
            row = cur.execute(
                "SELECT lease_owner, lease_until FROM intents WHERE execution_id=?", (execution_id,)
            ).fetchone()
            if row is None:
                return False
            if row[0] is not None and row[1] is not None and row[1] > now_ns and row[0] != owner:
                return False
            cur.execute(
                "UPDATE intents SET lease_owner=?, lease_until=? WHERE execution_id=?",
                (owner, now_ns + ttl_ns, execution_id),
            )
            return True

    def release_lease(self, execution_id: str) -> None:
        with self.tx() as cur:
            cur.execute(
                "UPDATE intents SET lease_owner=NULL, lease_until=NULL "
                "WHERE execution_id=? AND state != 'verified'",
                (execution_id,),
            )

    # -- credentials, attestations, latch, generation ------------------------

    def record_credential_evidence(self, execution_id: str, kind: str) -> None:
        with self.tx() as cur:
            seq = self.append(cur, execution_id, "evidence", f"credentials:{kind}")
            cur.execute(
                "INSERT OR IGNORE INTO credential_evidence VALUES (?, ?, ?)",
                (execution_id, kind, seq),
            )

    def credential_evidence(self, execution_id: str) -> str | None:
        row = self._conn.execute(
            "SELECT kind FROM credential_evidence WHERE execution_id=?", (execution_id,)
        ).fetchone()
        return None if row is None else str(row[0])

    def next_attestation_seq(self, execution_id: str) -> int:
        with self.tx() as cur:
            cur.execute(
                "INSERT INTO attestation_seq VALUES (?, 1) "
                "ON CONFLICT(execution_id) DO UPDATE SET seq = seq + 1",
                (execution_id,),
            )
            return int(
                cur.execute(
                    "SELECT seq FROM attestation_seq WHERE execution_id=?", (execution_id,)
                ).fetchone()[0]
            )

    # -- forwarder snapshots (forwarder spec §8A rule 6) ----------------------------------------

    def next_snapshot_seq(self) -> int:
        """The next intent-snapshot ``seq``: strictly increasing within this ledger epoch.

        The value is committed (``synchronous=FULL``) **before** it is returned, so a crash after
        issuing can skip a value but can never reissue one. The row lives in ``meta`` under the
        epoch's own key, so no schema change is needed, and a new epoch (a new database) starts at
        1. It is not added to the hash chain: one event per snapshot would swamp the chain.
        """
        key = f"snapshot_seq:{self.epoch}"
        with self.tx() as cur:
            cur.execute(
                "INSERT INTO meta VALUES (?, '1') "
                "ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1",
                (key,),
            )
            return int(cur.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()[0])

    def expected_names(self, execution_id: str) -> frozenset[str]:
        """Names the broker declared in the intent (written in the intent's own transaction)."""
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key=?", (f"names:{execution_id}",)
        ).fetchone()
        return frozenset(json.loads(row[0])) if row else frozenset()

    def next_phase_attestation_seq(self) -> int:
        """Next ``NoAssessmentAttestation.attestation_seq``: durable, increasing per ledger epoch.

        Committed before it is returned (like ``next_snapshot_seq``): a crash can skip a value but
        never reissue one, so the phase switch's replay guard never sees a repeat.
        """
        key = f"phase_attestation_seq:{self.epoch}"
        with self.tx() as cur:
            cur.execute(
                "INSERT INTO meta VALUES (?, '1') "
                "ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1",
                (key,),
            )
            return int(cur.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()[0])

    def active_execution_ids(self) -> list[str]:
        """Executions whose cleanup is not yet ``verified``, sorted (the snapshot's active set)."""
        return [
            str(r[0])
            for r in self._conn.execute(
                "SELECT execution_id FROM intents WHERE state != 'verified' ORDER BY execution_id"
            )
        ]

    def latch_set(self) -> bool:
        return bool(self._conn.execute("SELECT is_set FROM latch").fetchone()[0])

    def latch_seq(self) -> int | None:
        """Sequence number of the event that set the current latch; ``None`` when not latched."""
        if not self.latch_set():
            return None
        row = self._conn.execute(
            "SELECT MAX(seq) FROM ledger_events WHERE kind='latch_set'"
        ).fetchone()
        return None if row is None or row[0] is None else int(row[0])

    def set_latch(self, reason: str) -> None:
        with self.tx() as cur:
            if not cur.execute("SELECT is_set FROM latch").fetchone()[0]:
                self.append(cur, None, "latch_set", reason)
            cur.execute("UPDATE latch SET is_set=1, reason=? WHERE id=1 AND is_set=0", (reason,))

    def clear_latch(self) -> None:
        with self.tx() as cur:
            cur.execute("UPDATE latch SET is_set=0, reason='' WHERE id=1")
            self.append(cur, None, "latch_cleared", "")

    @property
    def generation(self) -> int:
        return int(
            self._conn.execute("SELECT value FROM meta WHERE key='generation'").fetchone()[0]
        )

    def set_generation(self, value: int) -> None:
        with self.tx() as cur:
            cur.execute("UPDATE meta SET value=? WHERE key='generation'", (str(value),))
