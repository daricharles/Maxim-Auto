"""Signed messages between the reaper and the Docker API forwarder (C-1, host-free).

Contract: ``docs/adr/DRAFT-forwarder-spec.md`` §4 and §8A, the ADR-017 amendment of 2026-12-26
and ADR-020 §20.5. Nothing here opens a socket or touches Docker; the forwarder service itself
does not exist yet.

One reaper key (K3) signs several kinds of message under **distinct domains**. The forwarder
verifies only two of them, the destructive *authorization* and the *intent snapshot*, and rejects
every other domain, including the cleanup-attestation domain. The signing layer is the existing
``app.creation_broker.signing``; no new cryptography is introduced.

The authorization's object kind is ``object_kind``, not ``kind``: ``kind`` is the record
discriminator the signing layer binds into every signature.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import Field, field_validator, model_validator

from app.creation_broker.canonical import ClosedModel
from app.creation_broker.signing import (
    RecordSigner,
    RecordVerifier,
    SignatureError,
    SignedRecord,
    public_key_bytes,
)
from app.reaper.models import (
    EPOCH_RE,
    FORWARDER_AUTHZ_DOMAIN,
    HEX64,
    INTENT_SNAPSHOT_DOMAIN,
    UUID_RE,
    VERSION,
)

AUTHORIZATION_KIND = "authorization"
SNAPSHOT_KIND = "intent_snapshot"

MAX_AUTH_TTL_NS = 30_000_000_000  # ADR-017 §2.3
MAX_SNAPSHOT_TTL_NS = 60_000_000_000
MAX_ACTIVE_EXECUTIONS = 256
NONCE_RE_PATTERN = r"^[0-9a-f]{32}$"  # 128 bits

Action = Literal["kill", "remove"]
ObjectKind = Literal["container", "network"]
_VALID_PAIRS = frozenset({("kill", "container"), ("remove", "container"), ("remove", "network")})


class ForwarderMessageError(Exception):
    """A forwarder message was refused. ``reason`` is one of the forwarder's closed reason codes."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class Authorization(ClosedModel):
    """The reaper's authorization for one destructive request on one object (ADR-017 §2.3)."""

    kind: Literal["authorization"] = "authorization"
    version: Literal[1] = VERSION
    installation_id: str
    ledger_epoch: str = Field(pattern=EPOCH_RE.pattern)
    execution_id: str
    daemon_id: str = Field(min_length=1, max_length=128)
    action: Action
    object_kind: ObjectKind
    object_id: str = Field(pattern=HEX64.pattern)
    nonce: str = Field(pattern=NONCE_RE_PATTERN)
    issued_boot_id: str = Field(min_length=1, max_length=64)
    expires_boot_ns: int = Field(ge=0)

    @field_validator("installation_id", "execution_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        if not UUID_RE.match(v):
            raise ValueError("must be a lowercase UUID")
        return v

    @model_validator(mode="after")
    def _pair(self) -> Authorization:
        if (self.action, self.object_kind) not in _VALID_PAIRS:
            raise ValueError("action and object kind are not a permitted pair")
        return self


class IntentSnapshot(ClosedModel):
    """The reaper's view of which executions are active, for the forwarder's ownership check."""

    kind: Literal["intent_snapshot"] = "intent_snapshot"
    version: Literal[1] = VERSION
    ledger_epoch: str = Field(pattern=EPOCH_RE.pattern)
    seq: int = Field(ge=0)  # per epoch, strictly increasing, persisted by the reaper (spec §8A)
    installation_id: str
    daemon_id: str = Field(min_length=1, max_length=128)
    active_execution_ids: tuple[str, ...] = Field(max_length=MAX_ACTIVE_EXECUTIONS)
    issued_boot_id: str = Field(min_length=1, max_length=64)
    expires_boot_ns: int = Field(ge=0)

    @field_validator("installation_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        if not UUID_RE.match(v):
            raise ValueError("must be a lowercase UUID")
        return v

    @field_validator("active_execution_ids")
    @classmethod
    def _ids(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if any(not UUID_RE.match(i) for i in v) or len(set(v)) != len(v):
            raise ValueError("active execution ids must be unique lowercase UUIDs")
        return v


class ReaperForwarderSigner:
    """Reaper side. Holds K3; custody (ADR-019) is the caller's concern."""

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._authz = RecordSigner(private_key, FORWARDER_AUTHZ_DOMAIN)
        self._snapshot = RecordSigner(private_key, INTENT_SNAPSHOT_DOMAIN)
        self.public_key = public_key_bytes(private_key.public_key())

    @classmethod
    def generate(cls) -> ReaperForwarderSigner:
        return cls(Ed25519PrivateKey.generate())

    def sign_authorization(self, auth: Authorization) -> SignedRecord:
        return self._authz.sign(auth)

    def sign_snapshot(self, snap: IntentSnapshot) -> SignedRecord:
        return self._snapshot.sign(snap)

    def issue_authorization(
        self,
        *,
        installation_id: str,
        ledger_epoch: str,
        execution_id: str,
        daemon_id: str,
        action: Action,
        object_kind: ObjectKind,
        object_id: str,
        issued_boot_id: str,
        now_boot_ns: int,
        ttl_ns: int = MAX_AUTH_TTL_NS,
        nonce: str | None = None,
    ) -> SignedRecord:
        """Build and sign one authorization. A lifetime beyond 30 s is refused, not clamped."""
        if not 0 < ttl_ns <= MAX_AUTH_TTL_NS:
            raise ValueError("an authorization lives at most 30 s")
        return self.sign_authorization(
            Authorization(
                installation_id=installation_id,
                ledger_epoch=ledger_epoch,
                execution_id=execution_id,
                daemon_id=daemon_id,
                action=action,
                object_kind=object_kind,
                object_id=object_id,
                nonce=nonce if nonce is not None else secrets.token_hex(16),
                issued_boot_id=issued_boot_id,
                expires_boot_ns=now_boot_ns + ttl_ns,
            )
        )

    def issue_snapshot(
        self,
        *,
        ledger_epoch: str,
        seq: int,
        installation_id: str,
        daemon_id: str,
        active_execution_ids: Iterable[str],
        issued_boot_id: str,
        now_boot_ns: int,
        ttl_ns: int = MAX_SNAPSHOT_TTL_NS,
    ) -> SignedRecord:
        """Build and sign one snapshot (ids sorted for a single encoding). Over 60 s is refused."""
        if not 0 < ttl_ns <= MAX_SNAPSHOT_TTL_NS:
            raise ValueError("a snapshot lives at most 60 s")
        return self.sign_snapshot(
            IntentSnapshot(
                ledger_epoch=ledger_epoch,
                seq=seq,
                installation_id=installation_id,
                daemon_id=daemon_id,
                active_execution_ids=tuple(sorted(set(active_execution_ids))),
                issued_boot_id=issued_boot_id,
                expires_boot_ns=now_boot_ns + ttl_ns,
            )
        )


@dataclass(frozen=True)
class ForwarderVerifier:
    """Forwarder side: public key only. Loads exactly two domains and no others."""

    key_id: str
    _authz: RecordVerifier
    _snapshot: RecordVerifier

    @classmethod
    def from_pin(cls, public_key: bytes, domains: Iterable[bytes]) -> ForwarderVerifier:
        """Build from a pin. The pin's domain set must include both forwarder domains (spec §4.1).

        Extra domains in the pin are allowed (K3 signs in several contexts) and are never loaded.
        """
        listed = frozenset(domains)
        if not {FORWARDER_AUTHZ_DOMAIN, INTENT_SNAPSHOT_DOMAIN} <= listed:
            raise ValueError("the pin does not list both forwarder signing domains")
        authz = RecordVerifier(public_key, FORWARDER_AUTHZ_DOMAIN)
        snapshot = RecordVerifier(public_key, INTENT_SNAPSHOT_DOMAIN)
        return cls(authz.key_id, authz, snapshot)

    def verify_authorization(self, signed: SignedRecord) -> Authorization:
        try:
            return self._authz.verify(signed, Authorization, AUTHORIZATION_KIND)
        except SignatureError as exc:
            raise ForwarderMessageError("auth_signature_invalid") from exc

    def verify_snapshot(self, signed: SignedRecord) -> IntentSnapshot:
        try:
            return self._snapshot.verify(signed, IntentSnapshot, SNAPSHOT_KIND)
        except SignatureError as exc:
            raise ForwarderMessageError("snapshot_signature_invalid") from exc


def require_epoch(message_epoch: str, accepted_epoch: str | None) -> None:
    """One operator-pinned epoch; there is no ordering between epochs (spec §8A)."""
    if (
        accepted_epoch is None
        or not EPOCH_RE.match(accepted_epoch)
        or message_epoch != accepted_epoch
    ):
        raise ForwarderMessageError("epoch_mismatch")


def require_fresh_authorization(auth: Authorization, *, boot_id: str, now_boot_ns: int) -> None:
    """Boot-bound and short-lived, judged on the forwarder's own clock (spec §7 step 6)."""
    if auth.issued_boot_id != boot_id:
        raise ForwarderMessageError("auth_expired")
    remaining = auth.expires_boot_ns - now_boot_ns
    if remaining <= 0 or remaining > MAX_AUTH_TTL_NS:
        raise ForwarderMessageError("auth_expired")


def require_fresh_snapshot(snap: IntentSnapshot, *, boot_id: str, now_boot_ns: int) -> None:
    """Same rule with the 60 s bound (spec §8 step 3)."""
    if snap.issued_boot_id != boot_id:
        raise ForwarderMessageError("snapshot_expired")
    remaining = snap.expires_boot_ns - now_boot_ns
    if remaining <= 0 or remaining > MAX_SNAPSHOT_TTL_NS:
        raise ForwarderMessageError("snapshot_expired")
