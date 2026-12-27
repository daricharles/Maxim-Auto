"""The backend's emergency stop, as far as the reaper is concerned (ADR-017 §9, ADR-020 §22.7).

``ControlPlane`` latches the backend first and cancels its own work; with a port configured it also
latches the reaper, which then kills and removes everything the ledger knows. The port never
reports a stop as complete on its own: ``state()`` asks the reaper for its stop progress every time
and anything unclear is ``stop_unconfirmed`` (never ``stopped``). An unreachable reaper, a refusal
or a stale generation never prevents the backend's own stop; it shows up in the status.

States are the reaper's: ``stopping``, ``stopped``, ``stop_unconfirmed``, ``stop_failed``. Intents
that failed *before* this stop come back as ``older_failed`` and need ``operator_retry`` (root).
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Protocol

from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.reaper_client import ReaperReply

_STATES = frozenset({"stopping", "stopped", "stop_unconfirmed", "stop_failed"})


@dataclass(frozen=True, slots=True)
class RealStopState:
    state: str  # one of ``_STATES``
    older_failed: tuple[str, ...] = ()
    detail: str = ""


class RealStop(Protocol):
    async def request_stop(self, reason: str) -> RealStopState: ...

    async def state(self) -> RealStopState: ...

    async def reset(self) -> bool: ...


class ReaperOps(Protocol):
    def stop(self, generation: int, reason: str) -> ReaperReply: ...

    def status(self) -> ReaperReply: ...

    def reset_latch(self, *, backend_stopped: bool) -> ReaperReply: ...


def _from(reply: ReaperReply, *, via: str) -> RealStopState:
    state = reply.stop_state if via == "status" else reply.state
    if not reply.ok:
        return RealStopState("stop_failed", detail=f"the reaper refused the {via}: {reply.reason}")
    if reply.older_failed and state in (None, "stopped"):
        state = "stop_unconfirmed"
    if state not in _STATES:
        return RealStopState(
            "stop_unconfirmed", reply.older_failed, "the reaper's answer is unclear"
        )
    detail = "earlier failed cleanups need an operator" if reply.older_failed else ""
    return RealStopState(str(state), reply.older_failed, detail)


class ReaperStopPort:
    def __init__(self, reaper: ReaperOps, *, generation: int | None = None) -> None:
        self._reaper = reaper
        # Chosen once per backend process; a reaper that has seen a higher one refuses (stale).
        self._generation = int(time.time() * 1000) if generation is None else generation

    async def request_stop(self, reason: str) -> RealStopState:
        try:
            reply = await asyncio.to_thread(self._reaper.stop, self._generation, reason)
        except (ClientUnavailable, OSError):
            return RealStopState("stop_unconfirmed", detail="the reaper cannot be reached")
        return _from(reply, via="stop")

    async def state(self) -> RealStopState:
        try:
            reply = await asyncio.to_thread(self._reaper.status)
        except (ClientUnavailable, OSError):
            return RealStopState("stop_unconfirmed", detail="the reaper cannot be reached")
        if reply.ok and reply.state != "latched":
            return RealStopState("stop_unconfirmed", detail="the reaper is not latched")
        return _from(reply, via="status")

    async def reset(self) -> bool:
        try:
            reply = await asyncio.to_thread(self._reaper.reset_latch, backend_stopped=True)
        except (ClientUnavailable, OSError):
            return False
        return reply.ok
