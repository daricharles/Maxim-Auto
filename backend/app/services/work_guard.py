"""The checks made inside the transaction that starts work, and a registry of
in-process work that emergency stop can cancel."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable
from contextvars import ContextVar
from typing import TypeVar

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.db.models.control import ControlStateModel

T = TypeVar("T")

# Set by the request guard: the wall-clock time after which the request must not act.
request_not_after: ContextVar[float | None] = ContextVar("request_not_after", default=None)


class EmergencyStopActiveError(ConflictError):
    code = "emergency_stop_active"

    def __init__(self) -> None:
        super().__init__("Emergency stop is active. No new work can start until it is reset.")


class RequestExpiredError(ConflictError):
    code = "request_expired"

    def __init__(self) -> None:
        super().__init__("The request expired before it could be performed.")


async def stop_latched(session: AsyncSession) -> bool:
    value = await session.scalar(select(ControlStateModel.stop_latched))
    return bool(value)


async def assert_work_allowed(session: AsyncSession) -> None:
    deadline = request_not_after.get()
    if deadline is not None and time.time() > deadline:
        raise RequestExpiredError()
    if await stop_latched(session):
        raise EmergencyStopActiveError()


class WorkRegistry:
    """Cancel signals for environment builds and LLM calls owned by this process."""

    def __init__(self) -> None:
        self.blocked = False
        self._events: dict[tuple[str, str], asyncio.Event] = {}
        self._tasks: set[asyncio.Task[object]] = set()

    def register(self, kind: str, item_id: str) -> asyncio.Event:
        event = asyncio.Event()
        if self.blocked:
            event.set()
        self._events[(kind, item_id)] = event
        return event

    def done(self, kind: str, item_id: str) -> None:
        self._events.pop((kind, item_id), None)

    def spawn(self, work: Awaitable[object], *, name: str) -> None:
        task = asyncio.ensure_future(work)
        task.set_name(name)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def run_cancellable(self, kind: str, item_id: str, work: Awaitable[T]) -> T:
        """Await `work`, turning a stop into cancellation of the work, not the caller."""
        event = self.register(kind, item_id)
        task = asyncio.ensure_future(work)
        waiter = asyncio.ensure_future(event.wait())
        try:
            if not event.is_set():
                await asyncio.wait({task, waiter}, return_when=asyncio.FIRST_COMPLETED)
            if not task.done():
                task.cancel()
                raise EmergencyStopActiveError()
            return task.result()
        finally:
            waiter.cancel()
            if not task.done():
                task.cancel()
            self.done(kind, item_id)

    def cancel_all(self) -> None:
        for event in self._events.values():
            event.set()

    def active(self) -> list[tuple[str, str]]:
        return sorted(self._events)

    async def drain(self, seconds: float) -> None:
        if self._tasks:
            await asyncio.wait(set(self._tasks), timeout=seconds)
