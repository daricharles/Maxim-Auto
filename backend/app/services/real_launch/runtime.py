"""``CreationBrokerRuntime``: the runtime layer's face of the creation broker and the reaper.

It joins the backend's two clients (``broker_client``, ``reaper_client``) to the readiness gate and
nothing else. It is **not** reachable from ``ContainerRuntimeFactory`` or the worker: ``real`` rows
stay queued there, and ``DockerCliRuntime`` is never handed a ``real`` execution. Nothing imports
this module outside tests until the launch path is wired.

What it does:

* ``provision`` / ``start`` run a fresh readiness check first (fresh hellos of both peers, the
  ``real`` class must be accepted by the reaper, the daemon and fingerprint must match) and only
  then call the broker. A denied check never reaches the broker.
* ``execution_finished``, ``credentials_revoked`` and ``request_stop`` only ever *reduce* what may
  run, so they go straight to the reaper without a readiness check.

What it refuses, as ``ContainerRuntime`` methods, always:

* ``run_scanner``: a scan needs a signed launch record, a fence decision, runtime-directory and
  output custody (U-1), none of which exist yet. It never falls back to the Docker CLI.
* ``stop_and_remove_container`` / ``inspect_*``: the backend has no daemon access in ``real``;
  removal and observation belong to the reaper. Raising (never returning "gone") keeps a cleanup
  caller from recording a success nobody confirmed.
"""

from __future__ import annotations

import asyncio
from typing import Protocol

from app.creation_broker.records import ProvisionRequest
from app.creation_broker.signing import SignedRecord
from app.domain.execution_classification import ExecutionClass
from app.services.docker_endpoint import RuntimeUnavailableError
from app.services.docker_runtime import (
    ContainerExecutionRequest,
    ContainerExecutionResult,
    ContainerInspectState,
)
from app.services.real_launch.broker_client import PrepareResult, StartResult
from app.services.real_launch.readiness import LiveReadiness, Verdict
from app.services.real_launch.reaper_client import ReaperReply


class RealRuntimeDenied(RuntimeUnavailableError):
    """Readiness denied the call before any peer was asked to create or start anything."""

    def __init__(self, reasons: tuple[str, ...]) -> None:
        super().__init__("real execution is not ready: " + ", ".join(reasons))
        self.reasons = reasons


class BrokerOps(Protocol):
    def prepare(self, signed: SignedRecord, request: ProvisionRequest) -> PrepareResult: ...

    def start(self, signed: SignedRecord, final_spec_json: str) -> StartResult: ...


class ReaperOps(Protocol):
    def execution_finished(self, execution_id: str) -> ReaperReply: ...

    def credentials_revoked(self, execution_id: str) -> ReaperReply: ...

    def stop(self, generation: int, reason: str) -> ReaperReply: ...


_NOT_WIRED = (
    "The real execution path is not wired: a scan needs a fenced launch and output custody."
)
_NO_DAEMON = (
    "The backend has no daemon access in real mode; the reaper owns removal and inspection."
)


class CreationBrokerRuntime:
    def __init__(
        self,
        readiness: LiveReadiness,
        broker: BrokerOps,
        reaper: ReaperOps,
        *,
        expected_daemon_id: str,
        expected_fingerprint: str,
    ) -> None:
        self._readiness, self._broker, self._reaper = readiness, broker, reaper
        self._daemon, self._fingerprint = expected_daemon_id, expected_fingerprint

    # -- readiness ---------------------------------------------------------------------------

    def _verdict(self) -> Verdict:
        return self._readiness.check(
            execution_class=ExecutionClass.REAL.value,
            expected_daemon_id=self._daemon,
            expected_fingerprint=self._fingerprint,
        )

    def _require_ready(self) -> None:
        verdict = self._verdict()
        if not verdict.ready:
            raise RealRuntimeDenied(verdict.reasons or ("not_ready",))

    async def readiness(self) -> Verdict:
        """A fresh readiness verdict (never cached); the fence consults it."""
        return await asyncio.to_thread(self._verdict)

    # -- ContainerRuntime --------------------------------------------------------------------

    async def verify_daemon(self) -> str:
        """The pinned engine id, but only while both peers are fresh, ready and agree on it."""
        await asyncio.to_thread(self._require_ready)
        return self._daemon

    async def run_scanner(
        self,
        request: ContainerExecutionRequest,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> ContainerExecutionResult:
        raise RuntimeUnavailableError(_NOT_WIRED)

    async def stop_and_remove_container(self, container_id: str) -> None:
        raise RuntimeUnavailableError(_NO_DAEMON)

    async def inspect_container(self, container_id: str) -> ContainerInspectState:
        raise RuntimeUnavailableError(_NO_DAEMON)

    async def inspect_container_labels(self, container_id: str) -> dict[str, str] | None:
        raise RuntimeUnavailableError(_NO_DAEMON)

    # -- staged real launch (used by the future launch path) --------------------------------

    async def provision(self, signed: SignedRecord, request: ProvisionRequest) -> PrepareResult:
        """Ask the broker to create (not start) the declared objects, if readiness allows."""

        def run() -> PrepareResult:
            self._require_ready()
            return self._broker.prepare(signed, request)

        return await asyncio.to_thread(run)

    async def start(self, signed: SignedRecord, final_spec_json: str) -> StartResult:
        def run() -> StartResult:
            self._require_ready()
            return self._broker.start(signed, final_spec_json)

        return await asyncio.to_thread(run)

    # -- reaper lifecycle (only ever narrows what may run) -----------------------------------

    async def execution_finished(self, execution_id: str) -> ReaperReply:
        return await asyncio.to_thread(self._reaper.execution_finished, execution_id)

    async def credentials_revoked(self, execution_id: str) -> ReaperReply:
        return await asyncio.to_thread(self._reaper.credentials_revoked, execution_id)

    async def request_stop(self, generation: int, reason: str) -> ReaperReply:
        return await asyncio.to_thread(self._reaper.stop, generation, reason)
