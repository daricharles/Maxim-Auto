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
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.reaper_client import ReaperReply

log = logging.getLogger(__name__)

_STATES = frozenset({"stopping", "stopped", "stop_unconfirmed", "stop_failed"})


@dataclass(frozen=True, slots=True)
class RealStopState:
    state: str  # one of ``_STATES``
    older_failed: tuple[str, ...] = ()
    detail: str = ""
    awaiting_credentials: tuple[str, ...] = ()  # open intents the backend has not yet revoked


class RealStop(Protocol):
    async def request_stop(self, reason: str) -> RealStopState: ...

    async def state(self) -> RealStopState: ...

    async def revoke_credentials(self) -> int:
        """Say ``credentials_revoked`` for every open intent the reaper is still waiting on."""
        ...

    async def reset(self) -> bool: ...


class ReaperOps(Protocol):
    def stop(self, generation: int, reason: str) -> ReaperReply: ...

    def status(self) -> ReaperReply: ...

    def credentials_revoked(self, execution_id: str) -> ReaperReply: ...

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
    return RealStopState(str(state), reply.older_failed, detail, reply.awaiting_credentials)


class ReaperStopPort:
    def __init__(
        self, reaper: ReaperOps, *, generation: int | Callable[[], int] | None = None
    ) -> None:
        self._reaper = reaper
        # One per backend process (shared with the heartbeat, which may raise it after an outage);
        # a reaper that has seen a higher one refuses a lower (stale).
        if generation is None:
            generation = int(time.time() * 1000)
        self._generation = generation if callable(generation) else (lambda: generation)

    async def request_stop(self, reason: str) -> RealStopState:
        try:
            reply = await asyncio.to_thread(self._reaper.stop, self._generation(), reason)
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

    async def revoke_credentials(self) -> int:
        """Called after the permits are revoked and the backend's work is cancelled, so the
        statement is true. Without it a stopped intent waits for ``credentials_revoked`` and ends
        ``failed`` after the retry budget. Each call only reduces what may run; a failure for one
        id is skipped (the next ``emergency_stop`` or an operator tries again)."""
        try:
            awaiting = (await self.state()).awaiting_credentials
        except (ClientUnavailable, OSError):
            return 0
        done = 0
        for execution_id in awaiting:
            try:
                reply = await asyncio.to_thread(self._reaper.credentials_revoked, execution_id)
            except (ClientUnavailable, OSError):
                break  # the reaper is gone; the rest cannot be told either
            done += 1 if reply.ok else 0
        return done

    async def reset(self) -> bool:
        try:
            reply = await asyncio.to_thread(self._reaper.reset_latch, backend_stopped=True)
        except (ClientUnavailable, OSError):
            return False
        return reply.ok


class RealPaths(Protocol):
    async def revoke(self, execution_id: str) -> None:
        """End one run's network and model access. Idempotent; never raises."""
        ...


class _Teardown(Protocol):
    async def teardown(self, execution_id: str) -> None: ...


class RealPathRevoker:
    """Emergency Stop's first act on a real run (ADR-020 §35): end its egress proxy and its model
    server and lease, *before* the reaper latch kills the containers. Grants and starts nothing;
    each teardown is the pipeline's own idempotent one."""

    def __init__(self, egress: _Teardown | None, llm: _Teardown | None) -> None:
        self._paths = tuple(p for p in (egress, llm) if p is not None)

    async def revoke(self, execution_id: str) -> None:
        for path in self._paths:
            try:  # one path failing must not leave the other up
                await path.teardown(execution_id)
            except Exception:
                log.exception("real_path_revoke_error")
