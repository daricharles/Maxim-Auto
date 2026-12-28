"""The backend's reaper heartbeat and the shared generation."""

from __future__ import annotations

from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.heartbeat import GenerationSource, ReaperHeartbeat
from app.services.real_launch.reaper_client import ReaperReply


class FakeReaper:
    def __init__(self) -> None:
        self.calls: list[tuple[str, int, int | None]] = []
        self.hello: list[ReaperReply] = []
        self.live: list[ReaperReply | Exception] = []

    def handshake(self, generation: int, last_checkpoint: None) -> ReaperReply:
        self.calls.append(("hello", generation, None))
        return self.hello.pop(0) if self.hello else ReaperReply(True, None)

    def liveness(self, generation: int, counter: int) -> ReaperReply:
        self.calls.append(("live", generation, counter))
        if self.live:
            item = self.live.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        return ReaperReply(True, None)


def _hb() -> tuple[FakeReaper, GenerationSource, ReaperHeartbeat]:
    reaper, gen = FakeReaper(), GenerationSource(lambda: 1000)
    return reaper, gen, ReaperHeartbeat(reaper, gen, interval=0.01)


async def test_not_healthy_until_the_first_tick_then_counter_increases_from_one() -> None:
    reaper, _gen, hb = _hb()
    assert not hb.healthy
    assert await hb.tick() and await hb.tick()
    assert hb.healthy
    assert reaper.calls == [("hello", 1000, None), ("live", 1000, 1), ("live", 1000, 2)]


async def test_stale_generation_bumps_and_retries_once_and_is_shared() -> None:
    reaper, gen, hb = _hb()
    reaper.hello = [ReaperReply(False, "stale_generation")]
    assert await hb.tick()
    assert gen() == 1001  # the stop port reads the same source
    assert [c[1] for c in reaper.calls if c[0] == "hello"] == [1000, 1001]


async def test_a_refusal_goes_down_and_the_next_tick_says_hello_again() -> None:
    reaper, _gen, hb = _hb()
    assert await hb.tick()
    reaper.live = [ReaperReply(False, "stale_generation")]
    assert not await hb.tick() and not hb.healthy and hb.reason == "stale_generation"
    assert await hb.tick() and hb.healthy
    assert [c[0] for c in reaper.calls].count("hello") == 2


async def test_an_outage_is_unhealthy_and_recovers_with_a_hello() -> None:
    reaper, _gen, hb = _hb()
    assert await hb.tick()
    reaper.live = [ClientUnavailable("down")]
    assert not await hb.tick() and hb.reason == "reaper_unreachable"
    assert await hb.tick()


async def test_rollback_suspected_is_fatal() -> None:
    reaper, _gen, hb = _hb()
    reaper.hello = [ReaperReply(False, "rollback_suspected")]
    assert not await hb.tick()
    assert hb.reason == "rollback_suspected"
    await hb.tick()  # a later success must not clear it
    assert not hb.healthy
