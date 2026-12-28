"""Fetching the reaper's cleanup attestation and projecting it (ADR-017 §7, ADR-020 §22.9).

After a run ends and the cleanup was requested, the reaper decides the cleanup state and signs an
attestation. This module asks for it (``get_attestation``), hands it to the verified projection, and
repeats while the reaper reports a non-final state. It decides nothing itself:

* ``verified`` is recorded only by ``project_attestation`` (signature, installation, epoch,
  sequence, witnessed verdict for every resource class, finished execution), never inferred here;
* a missing, refused, malformed, unverifiable or replayed attestation changes nothing and is
  returned as a stable reason code, so the cleanup stays ``pending`` (fail closed);
* an unreachable reaper is retried a bounded number of times, a non-final state until a deadline.

The final states are ``verified``, ``failed`` and ``ownership_unknown``; the last two need an
operator and are reported, not retried.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.creation_broker.signing import RecordVerifier, SignedRecord
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.projection import ProjectionResult, project_attestation
from app.services.real_launch.reaper_client import ReaperReply

log = logging.getLogger(__name__)

FINAL_STATES = frozenset({"verified", "failed", "ownership_unknown"})


class AttestationSource(Protocol):
    def get_attestation(self, execution_id: str) -> ReaperReply: ...


Projector = Callable[[SignedRecord], Awaitable[ProjectionResult]]


@dataclass(frozen=True, slots=True)
class AttestOutcome:
    """``state`` is the backend's projected state (None when nothing was ever projected)."""

    state: str | None
    reasons: tuple[str, ...] = ()

    @property
    def verified(self) -> bool:
        return self.state == "verified"


@dataclass(slots=True)
class CleanupAttester:
    source: AttestationSource
    projector: Projector
    poll_seconds: float = 2.0
    max_wait_seconds: float = 120.0
    max_unavailable: int = 5
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep
    monotonic: Callable[[], float] = time.monotonic

    async def attest(self, execution_id: str) -> AttestOutcome:
        """Fetch and project until the state is final, the deadline passes, or a check fails."""
        deadline = self.monotonic() + self.max_wait_seconds
        projected: str | None = None
        unavailable = 0
        while True:
            try:
                reply = await asyncio.to_thread(self.source.get_attestation, execution_id)
                unavailable = 0
            except ClientUnavailable:
                unavailable += 1
                if unavailable >= self.max_unavailable:
                    return AttestOutcome(projected, ("attestation_source_unavailable",))
                reply = None
            if reply is not None:
                if not reply.ok:
                    return AttestOutcome(projected, (f"attestation_refused:{reply.reason}",))
                if reply.attestation is None:
                    return AttestOutcome(projected, ("attestation_missing",))
                result = await self.projector(reply.attestation)
                if not result.applied and result.reason != "seq_not_increasing":
                    return AttestOutcome(projected, (f"attestation_rejected:{result.reason}",))
                if result.applied:
                    projected = result.state
                    if projected in FINAL_STATES:
                        reasons = () if projected == "verified" else (f"cleanup_{projected}",)
                        return AttestOutcome(projected, reasons)
                # else: the reaper has nothing newer than what is projected; wait for it
            if self.monotonic() >= deadline:
                # A wait that ended while the reaper was unreachable says so, not "still pending".
                why = (
                    "attestation_source_unavailable" if unavailable else "attestation_wait_timeout"
                )
                return AttestOutcome(projected, (why,))
            await self.sleep(self.poll_seconds)


def sql_projector(
    sessions: async_sessionmaker[AsyncSession],
    *,
    verifier: RecordVerifier,
    installation_id: str,
    ledger_epoch: str,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> Projector:
    """Projects in its own transaction; a refusal rolls back, so it changes nothing."""

    async def project(signed: SignedRecord) -> ProjectionResult:
        async with sessions() as session:
            try:
                result = await project_attestation(
                    session,
                    signed,
                    verifier=verifier,
                    installation_id=installation_id,
                    ledger_epoch=ledger_epoch,
                    now=clock(),
                )
            except Exception:
                await session.rollback()
                log.exception("attestation_projection_error")
                return ProjectionResult(False, "projection_error")
            if result.applied:
                await session.commit()
            else:
                await session.rollback()
            return result

    return project
