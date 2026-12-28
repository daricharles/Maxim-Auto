"""The run supervisor: watches a started ``real`` run to its end (ADR-020 §22.9, U-1).

After the hand-off marks a run RUNNING it passes it here. The supervisor never touches the daemon
(the backend has none in ``real``): it asks the reaper, read-only, whether the scan's containers
have stopped (``scan_state``), and only an explicit ``exited`` counts. Then it

1. calls ``finish(scan_stopped=True, destination=<new directory>)``: harvest first, then the
   credentials-revoked attestation, then the cleanup request (the pipeline's own order);
2. hands the harvested files to a tool-specific interpreter (strict parser, unverified findings);
3. records the outcome: ``RUNNING -> COMPLETED`` with raw evidence and findings, or
   ``RUNNING -> FAILED`` with stable reason codes. Cleanup stays ``pending`` until the reaper's
   attestation has been fetched and verified by ``attestation_fetch`` (``attest`` hook), which
   only runs when the cleanup was actually requested.

It decides nothing about scope or authorization. It cannot stop a scan it cannot confirm stopped:
a scan that never reports ``exited`` within the wait limit (or a reaper that cannot be asked) fails
the run with ``cleanup`` pending and leaves the reaper's own lapse/stop path to reclaim it, rather
than claiming a stop nobody confirmed. A restart of the backend drops in-memory supervision; startup
reconciliation of ``real`` runs is a separate, later item.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from app.domain.scanners import ParsedScannerOutput
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.harvest import HarvestResult
from app.services.real_launch.pipeline import FinishOutcome, PipelineOutcome

log = logging.getLogger(__name__)


class ScanObserver(Protocol):
    def scan_state(self, execution_id: str) -> str:
        """``running`` | ``exited`` | ``unknown``; raises ``ClientUnavailable`` when unreachable."""
        ...


class Finisher(Protocol):
    async def finish(
        self, execution_id: str, *, scan_stopped: bool, destination: Path | None
    ) -> FinishOutcome: ...


class RunRecorder(Protocol):
    async def complete_real_run(
        self, execution_id: str, *, parsed: ParsedScannerOutput, raw: bytes
    ) -> object | None: ...

    async def fail_real_run(
        self, execution_id: str, *, reason: str, reason_codes: list[str]
    ) -> object: ...


@dataclass(frozen=True, slots=True)
class Interpreted:
    """A tool interpreter's verdict on a harvest: parsed findings plus the raw bytes, or codes."""

    parsed: ParsedScannerOutput | None
    raw: bytes
    reason_codes: tuple[str, ...] = ()


Interpreter = Callable[[str, HarvestResult], Interpreted]


@dataclass(slots=True)
class HarvestingSupervisor:
    """Implements ``RunSupervisor``; one background task per started run."""

    observer: ScanObserver
    finisher: Finisher
    recorder: RunRecorder
    interpret: Interpreter
    harvest_root: Path  # each run harvests into a NEW ``<root>/<execution_id>`` directory
    poll_seconds: float = 2.0
    max_wait_seconds: float = 120.0
    max_observer_failures: int = 10
    # Called when a run's supervision ends for any reason (finished, failed, cancelled): revokes the
    # run's egress path. Idempotent, and it must not raise.
    on_end: Callable[[str], Awaitable[None]] | None = None
    # Called after the run is recorded and its cleanup was requested: fetches and projects the
    # reaper's attestation (``verified`` only ever comes from a verified one). Must not raise.
    attest: Callable[[str], Awaitable[object]] | None = None
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    monotonic: Callable[[], float] = time.monotonic
    _tasks: set[asyncio.Task[None]] = field(default_factory=set)

    @property
    def available(self) -> bool:
        return True

    async def supervise(self, execution_id: str, started: PipelineOutcome) -> None:
        task = asyncio.create_task(self._run(execution_id), name=f"real-supervisor-{execution_id}")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def drain(self) -> None:
        """Wait for every supervised run (tests and orderly shutdown)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    def cancel_all(self) -> None:
        for task in list(self._tasks):
            task.cancel()

    async def _run(self, execution_id: str) -> None:
        try:
            if await self._supervise(execution_id) and self.attest is not None:
                await self._attest(execution_id, self.attest)
        except asyncio.CancelledError:
            log.warning("real_supervisor_cancelled")
            raise
        except Exception:
            log.exception("real_supervisor_error")
            await self._fail(execution_id, "supervisor_error", ("supervisor_error",))
        finally:
            if self.on_end is not None:
                try:
                    await self.on_end(execution_id)
                except Exception:
                    log.exception("real_supervisor_on_end_error")

    async def _attest(self, execution_id: str, attest: Callable[[str], Awaitable[object]]) -> None:
        try:
            outcome = await attest(execution_id)
        except Exception:
            log.exception("real_supervisor_attest_error")
            return
        log.info("real_supervisor_attested", extra={"outcome": repr(outcome)})

    async def _supervise(self, execution_id: str) -> bool:
        """``True`` when the cleanup was requested (so an attestation can be expected)."""
        stopped_by = await self._wait_for_exit(execution_id)
        if stopped_by is not None:
            await self._fail(
                execution_id, "The scan was not confirmed stopped.", (stopped_by, "cleanup_pending")
            )
            return False
        outcome = await self.finisher.finish(
            execution_id, scan_stopped=True, destination=self.harvest_root / execution_id
        )
        codes = list(outcome.reasons)
        interpreted: Interpreted | None = None
        if outcome.harvest is None:
            codes.append("no_harvest")
        else:
            interpreted = self.interpret(execution_id, outcome.harvest)
            codes.extend(interpreted.reason_codes)
        if not outcome.cleanup_requested:
            codes.append("cleanup_pending")
        if interpreted is not None and interpreted.parsed is not None and codes:
            # Valid output, but a harvest/cleanup step reported a problem: the run is recorded with
            # the cleanup still ``pending`` (never verified) and the reasons are logged, not hidden.
            log.warning("real_supervisor_run_with_open_steps", extra={"reasons": codes})
        if interpreted is None or interpreted.parsed is None or interpreted.reason_codes:
            await self._fail(execution_id, "The scan output was not accepted.", tuple(codes))
            return outcome.cleanup_requested
        if (
            await self.recorder.complete_real_run(
                execution_id, parsed=interpreted.parsed, raw=interpreted.raw
            )
            is None
        ):
            log.warning("real_supervisor_run_not_running")  # cancelled meanwhile; nothing to add
        return outcome.cleanup_requested

    async def _wait_for_exit(self, execution_id: str) -> str | None:
        """``None`` once the reaper reports ``exited``; otherwise the reason it gave up."""
        deadline = self.monotonic() + self.max_wait_seconds
        failures = 0
        while True:
            try:
                state = await asyncio.to_thread(self.observer.scan_state, execution_id)
                failures = 0
            except ClientUnavailable:
                state, failures = "unknown", failures + 1
                if failures >= self.max_observer_failures:
                    return "scan_state_unavailable"
            if state == "exited":
                return None
            if self.monotonic() >= deadline:
                return "scan_wait_timeout"
            await self.sleep(self.poll_seconds)

    async def _fail(self, execution_id: str, reason: str, codes: tuple[str, ...]) -> None:
        try:
            await self.recorder.fail_real_run(
                execution_id, reason=reason, reason_codes=list(dict.fromkeys(codes))
            )
        except Exception:
            log.exception("real_supervisor_fail_not_recorded")
