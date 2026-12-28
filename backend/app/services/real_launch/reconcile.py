"""Restart reconciliation of ``real`` runs (ADR-020 §22.16).

A backend restart drops every in-memory supervisor, egress proxy and attestation wait. The worker's
startup pass already marks a ``real`` run that was ``PREPARING``/``RUNNING`` as ``FAILED`` (never
retried, never ``COMPLETED``); what is left is the cleanup, which only the reaper may settle. This
pass finishes that work from the *reaper's* point of view, for every finished ``real`` run on the
rootless runtime whose cleanup is not ``verified``:

1. fetch the reaper's attestation first (read-only): if it already says ``verified`` / ``failed`` /
   ``ownership_unknown`` the verified projection records it and nothing else happens;
2. otherwise ask the reaper (``scan_state``) whether the scan has stopped. Only an explicit
   ``exited`` allows the backend to attest its credentials revoked and request the cleanup, then it
   waits for the attestation. ``running`` or ``unknown`` change nothing: a scan nobody confirmed
   stopped is never cleaned up on a guess, and the reaper's own deadline/lapse path remains the
   backstop. Next pass tries again.

It decides nothing about scope or authorization, never writes a cleanup state itself (only the
verified projection does), never lowers ``verified``, and never raises: every outcome is a stable
reason code per run. The reaper being down skips the pass.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.models.cleanup import ExecutionCleanupTaskModel
from app.db.models.execution import AssessmentExecutionModel
from app.domain.execution_classification import ExecutionClass
from app.domain.executions import TERMINAL_EXECUTION_STATUSES
from app.domain.runtime import CleanupOutcome, RuntimeKind
from app.services.real_launch.attestation_fetch import AttestOutcome, CleanupAttester
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.reaper_client import ReaperReply

log = logging.getLogger(__name__)

_TERMINAL = tuple(s.value for s in TERMINAL_EXECUTION_STATUSES)
INTERVAL_SECONDS = 30.0


class ReaperOps(Protocol):
    def scan_state(self, execution_id: str) -> str: ...

    def credentials_revoked(self, execution_id: str) -> ReaperReply: ...

    def execution_finished(self, execution_id: str) -> ReaperReply: ...


@dataclass(frozen=True, slots=True)
class RunReconciliation:
    execution_id: str
    reasons: tuple[str, ...]
    state: str | None = None  # the projected state, when an attestation was applied


@dataclass(slots=True)
class RealRunReconciler:
    sessions: async_sessionmaker[AsyncSession]
    reaper: ReaperOps
    attester: CleanupAttester
    limit: int = 50
    interval: float = INTERVAL_SECONDS
    # The first look is a single read (no polling); the wait after a cleanup request is the
    # attester's own.
    _glance: CleanupAttester = field(init=False)

    def __post_init__(self) -> None:
        self._glance = dataclasses.replace(self.attester, max_wait_seconds=0.0)

    async def pending_ids(self) -> list[str]:
        """Finished ``real`` runs on the rootless runtime with a cleanup that is not verified."""
        stmt = (
            select(ExecutionCleanupTaskModel.execution_id)
            .join(
                AssessmentExecutionModel,
                AssessmentExecutionModel.id == ExecutionCleanupTaskModel.execution_id,
            )
            .where(
                ExecutionCleanupTaskModel.state != CleanupOutcome.VERIFIED.value,
                ExecutionCleanupTaskModel.runtime_kind == RuntimeKind.ROOTLESS.value,
                AssessmentExecutionModel.execution_class == ExecutionClass.REAL.value,
                AssessmentExecutionModel.status.in_(_TERMINAL),
            )
            .order_by(ExecutionCleanupTaskModel.updated_at, ExecutionCleanupTaskModel.execution_id)
            .limit(self.limit)
        )
        async with self.sessions() as session:
            return [str(i) for i in (await session.execute(stmt)).scalars()]

    async def reconcile_once(self) -> list[RunReconciliation]:
        try:
            ids = await self.pending_ids()
        except Exception:
            log.exception("real_reconcile_query_failed")
            return []
        out: list[RunReconciliation] = []
        for execution_id in ids:
            try:
                out.append(await self._one(execution_id))
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("real_reconcile_error")
                out.append(RunReconciliation(execution_id, ("reconcile_error",)))
        return out

    async def _one(self, execution_id: str) -> RunReconciliation:
        first = await self._glance.attest(execution_id)
        if first.verified or first.state in ("failed", "ownership_unknown"):
            return _done(execution_id, first)
        if "attestation_refused:unknown_execution" in first.reasons:
            # The reaper has no record: nothing the backend does can make this ``verified``.
            return RunReconciliation(execution_id, ("reaper_has_no_record",))
        if "attestation_source_unavailable" in first.reasons:
            return RunReconciliation(execution_id, ("reaper_unavailable",))
        try:
            scan = await asyncio.to_thread(self.reaper.scan_state, execution_id)
        except ClientUnavailable:
            return RunReconciliation(execution_id, ("reaper_unavailable",))
        if scan != "exited":
            return RunReconciliation(execution_id, (f"scan_{scan}",), first.state)
        for step, call in (
            ("credentials_revocation", self.reaper.credentials_revoked),
            ("cleanup_request", self.reaper.execution_finished),
        ):
            try:
                reply = await asyncio.to_thread(call, execution_id)
            except ClientUnavailable:
                return RunReconciliation(execution_id, ("reaper_unavailable",), first.state)
            if not reply.ok:
                return RunReconciliation(execution_id, (f"{step}_refused",), first.state)
        return _done(execution_id, await self.attester.attest(execution_id))

    async def run(self, stop: asyncio.Event, ready: Callable[[], bool] | None = None) -> None:
        """Every ``interval`` seconds, while ``ready`` (the heartbeat) says the reaper is there."""
        while not stop.is_set():
            if ready is None or ready():
                for item in await self.reconcile_once():
                    log.info(
                        "real_reconcile",
                        extra={"execution_id": item.execution_id, "reasons": item.reasons},
                    )
            try:
                await asyncio.wait_for(stop.wait(), timeout=self.interval)
            except TimeoutError:
                continue


def _done(execution_id: str, outcome: AttestOutcome) -> RunReconciliation:
    return RunReconciliation(execution_id, outcome.reasons, outcome.state)
