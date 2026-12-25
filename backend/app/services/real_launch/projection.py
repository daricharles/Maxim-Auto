"""Projecting reaper attestations into the backend's cleanup state (ADR-017 §7).

The reaper decides; the backend only records what a verified attestation says, and only
while it is consistent with what the backend already knows. Every refusal changes nothing.
A projection writes two things in the caller's transaction: an immutable evidence row and
the cleanup task state. ``verified`` is final: nothing lowers it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.creation_broker.signing import RecordVerifier, SignedRecord
from app.db.models.cleanup import ExecutionCleanupTaskModel
from app.db.models.execution import AssessmentExecutionModel
from app.db.models.reaper_projection import ReaperAttestationProjectionModel
from app.domain.executions import TERMINAL_EXECUTION_STATUSES, ExecutionStatus
from app.domain.runtime import CleanupOutcome, RuntimeKind
from app.reaper.attestation import AttestationError, project, verify_attestation
from app.reaper.models import Attestation, LedgerState
from app.services.cleanup_ledger import record_cleanup_state

REQUIRED_CLASSES = frozenset({"containers", "networks", "runtime_files", "credentials"})
_TO_TASK_STATE = {
    "registered": CleanupOutcome.PENDING,
    "pending": CleanupOutcome.PENDING,
    "failed": CleanupOutcome.FAILED,
    "ownership_unknown": CleanupOutcome.OWNERSHIP_UNKNOWN,
    "verified": CleanupOutcome.VERIFIED,
}


@dataclass(frozen=True, slots=True)
class ProjectionResult:
    applied: bool
    reason: str
    state: str | None = None


def _rejected(reason: str) -> ProjectionResult:
    return ProjectionResult(False, reason)


def _verified_claim_problem(att: Attestation) -> str | None:
    """A ``verified`` claim must carry a clean, witnessed verdict for every resource class."""
    seen = {w.resource_class: w for w in att.witnesses}
    if set(seen) != REQUIRED_CLASSES or len(att.witnesses) != len(REQUIRED_CLASSES):
        return "verified_missing_classes"
    if any(not w.clean or w.witness == "none" for w in seen.values()):
        return "verified_unwitnessed"
    return None


async def project_attestation(
    session: AsyncSession,
    signed: SignedRecord,
    *,
    verifier: RecordVerifier,
    installation_id: str,
    ledger_epoch: str,
    now: datetime,
) -> ProjectionResult:
    """Verify and project one attestation inside the caller's transaction."""
    # The signature is checked first to learn which execution the claim is about; nothing
    # about the claim is trusted or stored until every check below passes.
    try:
        probe = verify_attestation(
            signed,
            verifier=verifier,
            installation_id=installation_id,
            ledger_epoch=ledger_epoch,
            last_seq=0,
            projected_state=None,
        )
    except AttestationError as exc:
        return _rejected(exc.reason)

    task = await session.get(ExecutionCleanupTaskModel, probe.execution_id)
    if task is None:
        return _rejected("no_cleanup_task")
    if task.runtime_kind != RuntimeKind.ROOTLESS.value:
        return _rejected("runtime_not_rootless")
    execution = await session.get(AssessmentExecutionModel, probe.execution_id)
    if execution is None:
        return _rejected("unknown_execution")

    last_seq = (
        await session.execute(
            select(func.max(ReaperAttestationProjectionModel.attestation_seq)).where(
                ReaperAttestationProjectionModel.execution_id == probe.execution_id,
                ReaperAttestationProjectionModel.installation_id == installation_id,
                ReaperAttestationProjectionModel.ledger_epoch == ledger_epoch,
            )
        )
    ).scalar_one_or_none() or 0
    current: LedgerState = task.state  # type: ignore[assignment]
    try:
        att = verify_attestation(
            signed,
            verifier=verifier,
            installation_id=installation_id,
            ledger_epoch=ledger_epoch,
            last_seq=last_seq,
            projected_state=current,
        )
    except AttestationError as exc:
        return _rejected(exc.reason)

    if att.state == "verified":
        if (problem := _verified_claim_problem(att)) is not None:
            return _rejected(problem)
        if ExecutionStatus(execution.status) not in TERMINAL_EXECUTION_STATUSES:
            return _rejected("execution_not_finished")

    new_state = project(current, att)
    session.add(
        ReaperAttestationProjectionModel(
            execution_id=att.execution_id,
            installation_id=att.installation_id,
            ledger_epoch=att.ledger_epoch,
            attestation_seq=att.attestation_seq,
            attested_state=att.state,
            reason=att.reason,
            witnesses=[w.canonical() for w in att.witnesses],
            ledger_head_hash=att.ledger_head_hash,
            key_id=att.key_id,
            issued_boot_id=att.issued_boot_id,
            record_hash=hashlib.sha256(signed.record_json.encode("ascii")).hexdigest(),
            previous_state=current,
            projected_state=new_state,
            received_at=now,
        )
    )
    await record_cleanup_state(
        session,
        execution_id=att.execution_id,
        runtime_kind=RuntimeKind.ROOTLESS,
        state=_TO_TASK_STATE[new_state],
        now=now,
        error="" if new_state == "verified" else f"reaper:{att.reason}",
        attempted=False,
    )
    await session.flush()
    return ProjectionResult(True, "projected", new_state)
