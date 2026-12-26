"""Persisted per-epoch snapshot counter and active set in the reaper ledger (spec §8A rule 6)."""

from __future__ import annotations

import shutil
import sqlite3
from pathlib import Path

import pytest

from app.reaper.forwarder_port import ForwarderDaemonPort, TransportReply
from app.reaper.ledger import DB_NAME, MARKER_NAME, Ledger, LedgerUnavailable
from tests.forwarder_helpers import EPOCH as FWD_EPOCH
from tests.forwarder_helpers import REAPER_UID, Rig
from tests.reaper_helpers import EXEC, EXEC2, INSTALL, World


@pytest.fixture
def d(tmp_path: Path) -> Path:
    return tmp_path / "ledger"


def test_counter_starts_at_one_and_strictly_increases(d: Path) -> None:
    ledger = Ledger.open(d)
    assert [ledger.next_snapshot_seq() for _ in range(5)] == [1, 2, 3, 4, 5]
    ledger.close()


def test_counter_survives_a_restart(d: Path) -> None:
    a = Ledger.open(d)
    assert (a.next_snapshot_seq(), a.next_snapshot_seq()) == (1, 2)
    a.close()
    b = Ledger.open(d)
    assert b.next_snapshot_seq() == 3
    b.close()


def test_a_crash_after_issue_never_reuses_a_value(d: Path) -> None:
    a = Ledger.open(d)
    issued = a.next_snapshot_seq()  # signed, but the process dies before publishing
    # a hard stop: no close(), no cleanup; the value was already committed
    b = Ledger.open(d)
    assert b.next_snapshot_seq() > issued
    b.close()
    a.close()


def test_a_failed_advance_issues_nothing_and_changes_nothing(d: Path) -> None:
    a = Ledger.open(d)
    assert a.next_snapshot_seq() == 1
    with pytest.raises(RuntimeError), a.tx() as cur:
        cur.execute(
            "UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = ?",
            (f"snapshot_seq:{a.epoch}",),
        )
        raise RuntimeError("crash before commit")
    assert a.next_snapshot_seq() == 2  # the rolled-back advance left no gap and no reuse
    a.close()


def test_the_advance_is_durable_not_buffered(d: Path) -> None:
    a = Ledger.open(d)
    assert a._conn.execute("PRAGMA synchronous").fetchone()[0] == 2  # FULL
    assert a._conn.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    a.next_snapshot_seq()
    other = sqlite3.connect(d / DB_NAME)  # an independent reader sees the committed value
    assert other.execute(
        "SELECT value FROM meta WHERE key=?", (f"snapshot_seq:{a.epoch}",)
    ).fetchone() == ("1",)
    other.close()
    a.close()


def test_the_counter_is_scoped_to_its_epoch(d: Path, tmp_path: Path) -> None:
    a = Ledger.open(d)
    for _ in range(7):
        a.next_snapshot_seq()
    epoch_a = a.epoch
    a.close()
    other = Ledger.open(tmp_path / "other")  # a different ledger is a different epoch
    assert other.epoch != epoch_a
    assert other.next_snapshot_seq() == 1  # starts fresh, no ordering across epochs
    keys = [
        r[0] for r in other._conn.execute("SELECT key FROM meta WHERE key LIKE 'snapshot_seq:%'")
    ]
    assert keys == [f"snapshot_seq:{other.epoch}"]
    other.close()


def test_an_old_database_without_the_row_works(d: Path) -> None:
    a = Ledger.open(d)
    a._conn.execute("DELETE FROM meta WHERE key LIKE 'snapshot_seq:%'")  # a pre-counter database
    a.close()
    b = Ledger.open(d)
    assert b.next_snapshot_seq() == 1
    b.close()


# -- epoch marker: deletion and swap are detected ----------


def test_deleted_database_with_its_marker_is_unavailable_not_a_fresh_start(d: Path) -> None:
    a = Ledger.open(d)
    a.next_snapshot_seq()
    a.close()
    (d / DB_NAME).unlink()
    with pytest.raises(LedgerUnavailable):
        Ledger.open(d)


def test_deleted_marker_is_unavailable(d: Path) -> None:
    Ledger.open(d).close()
    (d / MARKER_NAME).unlink()
    with pytest.raises(LedgerUnavailable):
        Ledger.open(d)


def test_swapped_database_from_another_epoch_is_refused(d: Path, tmp_path: Path) -> None:
    a = Ledger.open(d)
    a.close()
    other = Ledger.open(tmp_path / "other")
    other.next_snapshot_seq()
    other.close()
    shutil.copy(tmp_path / "other" / DB_NAME, d / DB_NAME)  # new epoch, old marker
    with pytest.raises(LedgerUnavailable, match="epoch"):
        Ledger.open(d)


def test_a_same_epoch_rollback_is_not_detected_by_the_ledger_alone(d: Path, tmp_path: Path) -> None:
    """Honest limit (spec §8A rule 7): the ledger cannot tell that it was rolled back.

    The backend's recorded checkpoint and the forwarder (while it stays up) are the alarms.
    """
    a = Ledger.open(d)
    a.next_snapshot_seq()
    a.close()
    backup = tmp_path / "backup.db"
    shutil.copy(d / DB_NAME, backup)
    b = Ledger.open(d)
    assert [b.next_snapshot_seq() for _ in range(3)] == [2, 3, 4]
    b.close()
    shutil.copy(backup, d / DB_NAME)  # restore the older copy of the same epoch
    c = Ledger.open(d)
    assert c.next_snapshot_seq() == 2  # lower than 4: a forwarder that stayed up refuses it
    c.close()


# -- active set ----------


def test_active_set_is_the_non_verified_intents_sorted(tmp_path: Path) -> None:
    w = World(tmp_path / "w")
    assert w.ledger.active_execution_ids() == []
    w.register(EXEC)
    w.register(EXEC2)
    assert w.ledger.active_execution_ids() == sorted([EXEC, EXEC2])
    w.ledger.transition(EXEC, "pending", "deadline")
    assert EXEC in w.ledger.active_execution_ids()
    w.ledger.transition(EXEC, "verified", "clean")
    assert w.ledger.active_execution_ids() == [EXEC2]


# -- with the forwarder: a reaper restart no longer breaks snapshots ----------


class _Wire:
    def __init__(self, rig: Rig) -> None:
        self.rig = rig

    def exchange(self, raw: bytes) -> TransportReply:
        r = self.rig.fw.handle(raw, REAPER_UID)
        return TransportReply(r.status, r.body)


def _port(rig: Rig, ledger: Ledger) -> ForwarderDaemonPort:
    return ForwarderDaemonPort(
        transport=_Wire(rig),
        signer=rig.signer,
        clock=rig.clock,
        source=ledger,
        installation_id=INSTALL,
        ledger_epoch=FWD_EPOCH,
    )


def test_a_reaper_restart_while_the_forwarder_stays_up_keeps_snapshots_accepted(
    tmp_path: Path,
) -> None:
    rig = Rig()
    rig.past_holdoff()
    led = Ledger.open(tmp_path / "w")
    port = _port(rig, led)
    port.publish_snapshot(force=True)
    port.publish_snapshot(force=True)
    led.close()
    led2 = Ledger.open(tmp_path / "w")  # the reaper restarts; the forwarder keeps its stored seq
    port2 = _port(rig, led2)
    port2.publish_snapshot(force=True)
    assert rig.fw.counters.by_reason.get("snapshot_regressed", 0) == 0
    led2.close()


def test_the_volatile_stub_is_what_broke_before(tmp_path: Path) -> None:
    from app.reaper.forwarder_port import ForwarderRefused, VolatileSnapshotSeq

    rig = Rig()
    rig.past_holdoff()
    port = _port(rig, Ledger.open(tmp_path / "w"))
    port._source = VolatileSnapshotSeq()
    port.publish_snapshot(force=True)
    port._source = VolatileSnapshotSeq()  # a restart resets it
    with pytest.raises(ForwarderRefused):
        port.publish_snapshot(force=True)
