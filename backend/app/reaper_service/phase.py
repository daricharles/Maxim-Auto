"""The reaper's K3 signature for the phase switch (its own no-assessment domain)."""

from __future__ import annotations

from app.creation_broker.signing import RecordSigner, SignedRecord
from app.phase_switch.models import ATTESTATION_DOMAIN, issue_attestation
from app.reaper.engine import PhaseIssuer


def phase_issuer(signer: RecordSigner) -> PhaseIssuer:
    if signer.domain != ATTESTATION_DOMAIN:
        raise ValueError("the phase attestation is signed in its own domain")

    def issue(
        *,
        installation_id: str,
        ledger_epoch: str,
        daemon_id: str,
        attestation_seq: int,
        issued_boot_id: str,
        now_boot_ns: int,
        ledger_head_hash: str,
    ) -> SignedRecord:
        return issue_attestation(
            signer,
            installation_id=installation_id,
            ledger_epoch=ledger_epoch,
            daemon_id=daemon_id,
            attestation_seq=attestation_seq,
            issued_boot_id=issued_boot_id,
            now_boot_ns=now_boot_ns,
            ledger_head_hash=ledger_head_hash,
        )

    return issue
