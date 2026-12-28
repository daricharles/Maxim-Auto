"""The backend's side of the reaper heartbeat (ADR-017 §8, ADR-019).

The reaper stops everything it knows, and refuses new intents, when it hears nothing from the
backend for ``LAPSE_MS`` (15 s). The backend therefore says hello once per process (a generation
that only grows) and then sends a strictly increasing counter every few seconds. Every refusal or
outage is treated as "the reaper may have lapsed": the next success starts with a new, higher
generation, which is the only thing that makes a lapsed reaper accept again. Until then ``healthy``
is ``False`` and the launch gateway refuses.

Shutting the backend down sends nothing on purpose: the reaper's lapse then cleans up whatever is
running. The ledger checkpoint (rollback detection) is not persisted yet, so ``hello`` carries none;
storing it durably needs a place the backend may write and is listed as open work.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from typing import Protocol

from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.reaper_client import ReaperReply

log = logging.getLogger(__name__)

INTERVAL_SECONDS = 5.0  # well inside the reaper's 15 s lapse


class GenerationSource:
    """One generation per backend process, shared by the heartbeat and the stop port."""

    def __init__(self, now_ms: Callable[[], int] = lambda: int(time.time() * 1000)) -> None:
        self._now_ms = now_ms
        self.value = now_ms()

    def bump(self) -> int:
        self.value = max(self.value + 1, self._now_ms())
        return self.value

    def __call__(self) -> int:
        return self.value


class HeartbeatOps(Protocol):
    def handshake(self, generation: int, last_checkpoint: None) -> ReaperReply: ...

    def liveness(self, generation: int, counter: int) -> ReaperReply: ...


class ReaperHeartbeat:
    def __init__(
        self,
        reaper: HeartbeatOps,
        generation: GenerationSource,
        *,
        interval: float = INTERVAL_SECONDS,
    ) -> None:
        self._reaper, self._generation, self._interval = reaper, generation, interval
        self._counter = 0
        self._need_hello = True
        self._healthy = False
        self._fatal = False
        self.reason = "not_started"

    @property
    def healthy(self) -> bool:
        return self._healthy and not self._fatal

    async def tick(self) -> bool:
        """One round: hello when needed, then one heartbeat. Never raises."""
        try:
            if self._need_hello and not await self._hello():
                return self._down(self.reason)
            reply = await asyncio.to_thread(
                self._reaper.liveness, self._generation(), self._counter + 1
            )
        except (ClientUnavailable, OSError):
            self._need_hello = True  # the reaper may have lapsed meanwhile
            return self._down("reaper_unreachable")
        if not reply.ok:
            self._need_hello = True
            return self._down(reply.reason or "liveness_refused")
        self._counter += 1
        self._healthy, self.reason = True, "ok"
        return True

    async def _hello(self) -> bool:
        for _ in range(2):
            reply = await asyncio.to_thread(self._reaper.handshake, self._generation(), None)
            if reply.ok:
                self._need_hello, self._counter = False, 0
                return True
            if reply.reason == "rollback_suspected":
                self._fatal = True  # never recovers by itself
                self.reason = "rollback_suspected"
                return False
            if reply.reason not in ("stale_generation", "needs_higher_generation"):
                self.reason = reply.reason or "handshake_refused"
                return False
            self._generation.bump()
        self.reason = "handshake_refused"
        return False

    def _down(self, reason: str) -> bool:
        self._healthy, self.reason = False, reason
        return False

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            ok = await self.tick()
            if not ok:
                log.warning("reaper_heartbeat_down", extra={"reason": self.reason})
            try:
                await asyncio.wait_for(stop.wait(), timeout=self._interval)
            except TimeoutError:
                continue
