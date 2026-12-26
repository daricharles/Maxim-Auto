"""Phase-switch messages and domains (spec B.5). Closed models over the existing signing format.

Three distinct domains, so a verifier that knows one can never accept another's message:
* K2 phase request       ``cybersentinel.phase-request.v1``
* K3 no-assessment proof ``cybersentinel.reaper-no-assessment.v1`` (decided; its own domain)
* K4 acknowledgement     ``cybersentinel.phase-ack.v1``
"""

from __future__ import annotations

import re
import secrets
from typing import Literal

from pydantic import Field, field_validator

from app.creation_broker.canonical import ClosedModel
from app.creation_broker.signing import RecordSigner, SignedRecord
from app.reaper.models import EPOCH_RE, NO_ASSESSMENT_DOMAIN

PHASE_REQUEST_DOMAIN = b"cybersentinel.phase-request.v1\x00"
PHASE_ACK_DOMAIN = b"cybersentinel.phase-ack.v1\x00"
ATTESTATION_DOMAIN = NO_ASSESSMENT_DOMAIN

MAX_MESSAGE_TTL_NS = 30_000_000_000
MAX_FRAME = 16 * 1024
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_NONCE = r"^[0-9a-f]{32}$"
_HEX64 = r"^[0-9a-f]{64}$"
Verb = Literal["relax", "deny_all"]


class PhaseRequest(ClosedModel):
    """K2: the broker asks for one verb. ``window_end_boot_ns`` is the execution window's end."""

    kind: Literal["phase_request"] = "phase_request"
    version: Literal[1] = 1
    installation_id: str
    daemon_id: str = Field(min_length=1, max_length=128)
    execution_id: str
    verb: Verb
    phase: Literal["build"] = "build"
    nonce: str = Field(pattern=_NONCE)
    issued_boot_id: str = Field(min_length=1, max_length=64)
    expires_boot_ns: int = Field(ge=0)
    request_seq: int = Field(ge=1)
    window_end_boot_ns: int = Field(ge=0)

    @field_validator("installation_id", "execution_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        if not _UUID.match(v):
            raise ValueError("must be a lowercase UUID")
        return v


class NoAssessmentAttestation(ClosedModel):
    """K3: the reaper attests that no assessment-class resource is registered."""

    kind: Literal["no_assessment_attestation"] = "no_assessment_attestation"
    version: Literal[1] = 1
    installation_id: str
    ledger_epoch: str = Field(pattern=EPOCH_RE.pattern)
    daemon_id: str = Field(min_length=1, max_length=128)
    assessment_resources_registered: Literal[0] = 0
    attestation_seq: int = Field(ge=1)
    issued_boot_id: str = Field(min_length=1, max_length=64)
    expires_boot_ns: int = Field(ge=0)
    ledger_head_hash: str = Field(pattern=_HEX64)

    @field_validator("installation_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        if not _UUID.match(v):
            raise ValueError("must be a lowercase UUID")
        return v


class PhaseAck(ClosedModel):
    """K4: what the component applied, with the digest of the table it then read back."""

    kind: Literal["phase_ack"] = "phase_ack"
    version: Literal[1] = 1
    request_nonce: str = Field(pattern=_NONCE)
    phase_applied: Literal["build", "deny_all"]
    applied_boot_ns: int = Field(ge=0)
    table_digest: str = Field(pattern=_HEX64)


# -- issuing helpers (broker and reaper sides; the component itself only verifies) ----------------


def issue_request(
    signer: RecordSigner,
    *,
    installation_id: str,
    daemon_id: str,
    execution_id: str,
    verb: Verb,
    issued_boot_id: str,
    now_boot_ns: int,
    request_seq: int,
    window_end_boot_ns: int,
    ttl_ns: int = MAX_MESSAGE_TTL_NS,
    nonce: str | None = None,
) -> SignedRecord:
    if signer.domain != PHASE_REQUEST_DOMAIN:
        raise ValueError("a phase request is signed in the phase-request domain")
    if not 0 < ttl_ns <= MAX_MESSAGE_TTL_NS:
        raise ValueError("a phase request lives at most 30 s")
    return signer.sign(
        PhaseRequest(
            installation_id=installation_id,
            daemon_id=daemon_id,
            execution_id=execution_id,
            verb=verb,
            nonce=nonce if nonce is not None else secrets.token_hex(16),
            issued_boot_id=issued_boot_id,
            expires_boot_ns=now_boot_ns + ttl_ns,
            request_seq=request_seq,
            window_end_boot_ns=window_end_boot_ns,
        )
    )


def issue_attestation(
    signer: RecordSigner,
    *,
    installation_id: str,
    ledger_epoch: str,
    daemon_id: str,
    attestation_seq: int,
    issued_boot_id: str,
    now_boot_ns: int,
    ledger_head_hash: str,
    ttl_ns: int = MAX_MESSAGE_TTL_NS,
) -> SignedRecord:
    if signer.domain != ATTESTATION_DOMAIN:
        raise ValueError("a no-assessment attestation is signed in its own domain")
    if not 0 < ttl_ns <= MAX_MESSAGE_TTL_NS:
        raise ValueError("an attestation lives at most 30 s")
    return signer.sign(
        NoAssessmentAttestation(
            installation_id=installation_id,
            ledger_epoch=ledger_epoch,
            daemon_id=daemon_id,
            attestation_seq=attestation_seq,
            issued_boot_id=issued_boot_id,
            expires_boot_ns=now_boot_ns + ttl_ns,
            ledger_head_hash=ledger_head_hash,
        )
    )
