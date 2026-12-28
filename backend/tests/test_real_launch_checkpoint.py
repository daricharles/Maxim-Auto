"""The persisted reaper ledger checkpoint end to end, host-free (ADR-020 §22.18).

Reaper reply, strict client parsing, the SQL store over a real migrated database, and the
heartbeat's handshake rules (trust on first use, fatal rollback, fail-closed health).
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
from alembic import command

from app.db.session import DatabaseManager
from app.reaper.engine import Role
from app.reaper.models import Checkpoint
from app.services.real_launch.checkpoint_store import CheckpointOutcome, SqlCheckpointStore
from app.services.real_launch.heartbeat import GenerationSource, ReaperHeartbeat
from app.services.real_launch.reaper_client import ReaperBackendClient, ReaperReply
from tests.reaper_helpers import World
from tests.test_scanning_engine import _alembic_config

EPOCH = "e" * 32
H = [c * 64 for c in "abcd"]
INSTALL = "install-1"


def cp(seq: int, head: str = H[0], epoch: str = EPOCH) -> Checkpoint:
    return Checkpoint(epoch, seq, head)


# -- the reaper's reply --------------------------------------------------------------------------


def test_hello_returns_the_current_ledger_position_to_the_backend(tmp_path: Path) -> None:
    w = World(tmp_path / "ledger")
    w.register()
    reply = w.reaper.hello(Role.BACKEND, 1, None)
    mine = w.ledger.checkpoint()
    assert reply.ok and reply.data == {
        "checkpoint": {"epoch": mine.epoch, "seq": mine.seq, "head_hash": mine.head_hash}
    }


def test_the_same_position_with_another_head_is_a_rollback_suspicion(tmp_path: Path) -> None:
    w = World(tmp_path / "ledger")
    w.register()
    mine = w.ledger.checkpoint()
    other = Checkpoint(mine.epoch, mine.seq, "f" * 64)
    refused = w.reaper.hello(Role.BACKEND, 1, other)
    assert not refused.ok and refused.reason == "rollback_suspected" and refused.data is None
    assert w.reaper.hello(Role.BACKEND, 1, mine).ok  # the genuine position is accepted


def test_a_refused_hello_discloses_no_position(tmp_path: Path) -> None:
    w = World(tmp_path / "ledger")
    w.register()
    mine = w.ledger.checkpoint()
    ahead = Checkpoint(mine.epoch, mine.seq + 1, mine.head_hash)
    assert w.reaper.hello(Role.BACKEND, 1, ahead).data is None


# -- the client parses it strictly ---------------------------------------------------------------


class Rpc:
    def __init__(self, data: Any) -> None:
        self.data = data

    def call(self, doc: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "reason": None, "state": "ready", "data": self.data}


def parsed(data: Any) -> ReaperReply:
    return ReaperBackendClient(Rpc(data), expected_epoch=EPOCH).handshake(1, None)  # type: ignore[arg-type]


def test_a_well_formed_checkpoint_is_parsed() -> None:
    reply = parsed({"checkpoint": {"epoch": EPOCH, "seq": 7, "head_hash": H[1]}})
    assert reply.checkpoint == cp(7, H[1]) and not reply.checkpoint_invalid


@pytest.mark.parametrize("data", [None, {}, {"other": 1}])
def test_an_absent_checkpoint_is_absent_not_invalid(data: Any) -> None:
    reply = parsed(data)
    assert reply.checkpoint is None and not reply.checkpoint_invalid


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "x",
        {"epoch": EPOCH, "seq": 1},  # missing head
        {"epoch": EPOCH, "seq": 1, "head_hash": H[0], "extra": 1},
        {"epoch": EPOCH, "seq": -1, "head_hash": H[0]},
        {"epoch": EPOCH, "seq": True, "head_hash": H[0]},
        {"epoch": EPOCH, "seq": "1", "head_hash": H[0]},
        {"epoch": EPOCH, "seq": 1.5, "head_hash": H[0]},
        {"epoch": "short", "seq": 1, "head_hash": H[0]},
        {"epoch": EPOCH, "seq": 1, "head_hash": "A" * 64},
        {"epoch": EPOCH, "seq": 1, "head_hash": "a" * 63},
    ],
)
def test_a_malformed_checkpoint_is_invalid(raw: Any) -> None:
    reply = parsed({"checkpoint": raw})
    assert reply.checkpoint is None and reply.checkpoint_invalid


# -- the store over a real migrated database -----------------------------------------------------


@pytest_asyncio.fixture
async def db(tmp_path: Path) -> AsyncIterator[DatabaseManager]:
    path = tmp_path / "cp.db"
    url = f"sqlite+aiosqlite:///{path}"
    await asyncio.to_thread(command.upgrade, _alembic_config(url), "head")
    manager = DatabaseManager(url)
    try:
        yield manager
    finally:
        await manager.dispose()


def store(db: DatabaseManager, epoch: str = EPOCH, install: str = INSTALL) -> SqlCheckpointStore:
    return SqlCheckpointStore(db.session_factory, installation_id=install, epoch=epoch)


async def test_the_first_position_is_stored_then_only_moves_forward(db: DatabaseManager) -> None:
    s = store(db)
    assert await s.load() is None
    assert await s.record(cp(5)) is CheckpointOutcome.FIRST
    assert await s.load() == cp(5)
    assert await s.record(cp(5)) is CheckpointOutcome.UNCHANGED
    assert await s.record(cp(9, H[1])) is CheckpointOutcome.ADVANCED
    assert await s.load() == cp(9, H[1])


async def test_an_earlier_position_or_another_head_at_the_same_position_is_a_regression(
    db: DatabaseManager,
) -> None:
    s = store(db)
    await s.record(cp(9, H[1]))
    assert await s.record(cp(8)) is CheckpointOutcome.REGRESSION
    assert await s.record(cp(9, H[2])) is CheckpointOutcome.REGRESSION
    assert await s.load() == cp(9, H[1])  # nothing was written


async def test_another_epoch_is_never_newer(db: DatabaseManager) -> None:
    s = store(db)
    assert await s.record(cp(1, epoch="f" * 32)) is CheckpointOutcome.REGRESSION
    assert await s.load() is None


async def test_the_position_survives_a_restart_and_epochs_are_separate_rows(
    db: DatabaseManager,
) -> None:
    await store(db).record(cp(5))
    assert await store(db).load() == cp(5)  # a new process, the same database
    other = store(db, epoch="f" * 32)  # an operator-rotated epoch starts afresh
    assert await other.load() is None
    assert await other.record(cp(0, epoch="f" * 32)) is CheckpointOutcome.FIRST
    assert await store(db).load() == cp(5)


async def test_concurrent_recorders_leave_the_highest_position(db: DatabaseManager) -> None:
    s = store(db)
    await s.record(cp(1))
    await asyncio.gather(*(s.record(cp(n, H[n % 4])) for n in range(2, 8)), return_exceptions=True)
    loaded = await s.load()
    assert loaded is not None and loaded.seq == 7 and loaded.head_hash == H[7 % 4]


# -- the heartbeat's handshake rules -------------------------------------------------------------


class FakeStore:
    epoch = EPOCH

    def __init__(self, stored: Checkpoint | None = None) -> None:
        self.stored = stored
        self.load_error: Exception | None = None
        self.record_error: Exception | None = None
        self.recorded: list[Checkpoint] = []

    async def load(self) -> Checkpoint | None:
        if self.load_error:
            raise self.load_error
        return self.stored

    async def record(self, observed: Checkpoint, boot_id: str = "") -> CheckpointOutcome:
        if self.record_error:
            raise self.record_error
        self.recorded.append(observed)
        s = self.stored
        if s is None:
            self.stored = observed
            return CheckpointOutcome.FIRST
        if observed.seq == s.seq and observed.head_hash == s.head_hash:
            return CheckpointOutcome.UNCHANGED
        self.stored = observed
        return CheckpointOutcome.ADVANCED


class Reaper:
    def __init__(self, *replies: ReaperReply) -> None:
        self.replies = list(replies)
        self.sent: list[Checkpoint | None] = []

    def handshake(self, generation: int, last_checkpoint: Checkpoint | None) -> ReaperReply:
        self.sent.append(last_checkpoint)
        return self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]

    def liveness(self, generation: int, counter: int) -> ReaperReply:
        return ReaperReply(True, None)


def hello(seen: Checkpoint | None, *, invalid: bool = False) -> ReaperReply:
    return ReaperReply(True, None, "ready", None, (), None, (), seen, invalid)


def beat(reaper: Reaper, store: FakeStore | None) -> ReaperHeartbeat:
    return ReaperHeartbeat(reaper, GenerationSource(lambda: 1000), interval=0.01, checkpoints=store)  # type: ignore[arg-type]


async def test_first_use_sends_nothing_stores_what_the_reaper_reports_then_echoes_it() -> None:
    st, reaper = FakeStore(), Reaper(hello(cp(4)))
    hb = beat(reaper, st)
    assert await hb.tick() and hb.healthy
    assert reaper.sent == [None] and st.stored == cp(4)
    hb._need_hello = True  # an outage forces a new hello
    assert await hb.tick()
    assert reaper.sent == [None, cp(4)]


async def test_a_later_position_advances_the_store() -> None:
    st, reaper = FakeStore(cp(4)), Reaper(hello(cp(9, H[1])))
    assert await beat(reaper, st).tick()
    assert reaper.sent == [cp(4)] and st.stored == cp(9, H[1])


async def test_the_same_position_and_head_is_fine() -> None:
    st = FakeStore(cp(4))
    assert await beat(Reaper(hello(cp(4))), st).tick()


@pytest.mark.parametrize(
    "seen",
    [cp(3), cp(4, H[1]), cp(9, epoch="f" * 32)],
    ids=["earlier", "same-position-other-head", "other-epoch"],
)
async def test_a_rolled_back_or_foreign_ledger_is_fatal_and_changes_nothing(
    seen: Checkpoint,
) -> None:
    st, reaper = FakeStore(cp(4)), Reaper(hello(seen))
    hb = beat(reaper, st)
    assert not await hb.tick()
    assert hb.reason == "rollback_suspected" and not hb.healthy
    assert st.recorded == [] and st.stored == cp(4)
    reaper.replies = [hello(cp(9, H[1]))]  # even a good answer later does not clear it
    assert not await hb.tick() and not hb.healthy


async def test_the_reapers_own_rollback_refusal_stays_fatal() -> None:
    reaper = Reaper(ReaperReply(False, "rollback_suspected"))
    hb = beat(reaper, FakeStore(cp(4)))
    assert not await hb.tick() and hb.reason == "rollback_suspected" and not hb.healthy


@pytest.mark.parametrize(
    ("reply", "reason"),
    [(hello(None), "checkpoint_missing"), (hello(None, invalid=True), "checkpoint_malformed")],
)
async def test_a_reply_without_a_usable_position_is_not_healthy_even_on_first_use(
    reply: ReaperReply, reason: str
) -> None:
    for st in (FakeStore(), FakeStore(cp(4))):
        hb = beat(Reaper(reply), st)
        assert not await hb.tick() and hb.reason == reason and not hb.healthy
        assert st.recorded == []
    hb = beat(Reaper(reply, hello(cp(5))), FakeStore(cp(4)))  # not fatal: it recovers
    assert not await hb.tick() and await hb.tick() and hb.healthy


async def test_a_store_that_cannot_be_read_never_degrades_to_sending_no_checkpoint() -> None:
    st, reaper = FakeStore(cp(4)), Reaper(hello(cp(4)))
    st.load_error = OSError("disk")
    hb = beat(reaper, st)
    assert not await hb.tick()
    assert hb.reason == "checkpoint_store_unavailable" and reaper.sent == []
    st.load_error = None
    assert await hb.tick() and reaper.sent == [cp(4)]


async def test_a_store_that_cannot_be_written_is_unhealthy_and_retried() -> None:
    st, reaper = FakeStore(cp(4)), Reaper(hello(cp(9, H[1])))
    st.record_error = OSError("disk")
    hb = beat(reaper, st)
    assert not await hb.tick()
    assert hb.reason == "checkpoint_store_unavailable" and not hb.healthy
    st.record_error = None
    assert await hb.tick() and st.stored == cp(9, H[1])


async def test_without_a_store_nothing_about_the_checkpoint_is_required() -> None:
    reaper = Reaper(hello(None))
    hb = beat(reaper, None)
    assert await hb.tick() and reaper.sent == [None]
