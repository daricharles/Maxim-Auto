"""Backend-side verification of reaper attestations (ADR-017 §7, design §6.1).

The backend projects a verdict into its own cleanup table only after this passes.
A failure changes nothing. ``verified`` is final: an older, replayed or lower
attestation can never reduce it.
"""

from __future__ import annotations

from app.creation_broker.signing import RecordVerifier, SignatureError, SignedRecord
from app.reaper.models import Attestation, LedgerState


class AttestationError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def verify_attestation(
    signed: SignedRecord,
    *,
    verifier: RecordVerifier,
    installation_id: str,
    ledger_epoch: str,
    last_seq: int,
    projected_state: LedgerState | None,
) -> Attestation:
    try:
        att = verifier.verify(signed, Attestation, "attestation")
    except SignatureError as exc:
        raise AttestationError("signature_invalid") from exc
    if att.key_id != verifier.key_id:
        raise AttestationError("key_id_mismatch")
    if att.installation_id != installation_id:
        raise AttestationError("installation_mismatch")
    if att.ledger_epoch != ledger_epoch:
        raise AttestationError("epoch_mismatch")
    if att.attestation_seq <= last_seq:
        raise AttestationError("seq_not_increasing")
    if projected_state == "verified" and att.state != "verified":
        raise AttestationError("would_lower_verified")
    return att


def project(current: LedgerState | None, att: Attestation) -> LedgerState:
    """The state the backend should record: verified never moves."""
    return "verified" if current == "verified" else att.state
