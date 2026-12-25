"""Ed25519 signing of broker records (ADR-020 §6.5; Q-10 approved 2026-12-24).

A signature covers a domain-separated prefix plus the exact canonical bytes, so a
signature for one record kind can never be replayed as another. The verifier is
constructed from a pinned public key only; there is no unsigned or shared-secret
path, and no way to build a verifier without a key.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import TypeVar

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, ValidationError

from app.creation_broker.canonical import ClosedModel, canonical_bytes

DOMAIN = b"cybersentinel.creation-broker.v1\x00"
MAX_RECORD_BYTES = 256 * 1024

M = TypeVar("M", bound=ClosedModel)


class SignatureError(Exception):
    """The record is malformed, not canonical, mis-kinded or not signed by the pinned key."""


class SignedRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    record_json: str
    signature: str


def _message(kind: str, payload: bytes, domain: bytes = DOMAIN) -> bytes:
    return domain + kind.encode("ascii") + b"\x00" + payload


def public_key_bytes(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def key_id(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


@dataclass(frozen=True)
class RecordSigner:
    """Holds a private key. Custody (ADR-019) is the caller's concern."""

    private_key: Ed25519PrivateKey
    domain: bytes = DOMAIN

    @classmethod
    def generate(cls, domain: bytes = DOMAIN) -> RecordSigner:
        return cls(Ed25519PrivateKey.generate(), domain)

    @property
    def public_key(self) -> bytes:
        return public_key_bytes(self.private_key.public_key())

    def sign(self, record: ClosedModel) -> SignedRecord:
        kind = getattr(record, "kind", None)
        if not isinstance(kind, str):
            raise SignatureError("record has no kind")
        payload = canonical_bytes(record.canonical())
        sig = self.private_key.sign(_message(kind, payload, self.domain))
        return SignedRecord(
            record_json=payload.decode("ascii"),
            signature=base64.b64encode(sig).decode("ascii"),
        )


class RecordVerifier:
    """Verifies records against one pinned public key."""

    def __init__(self, public_key: bytes, domain: bytes = DOMAIN) -> None:
        if len(public_key) != 32:
            raise ValueError("an Ed25519 public key is 32 bytes")
        self._key = Ed25519PublicKey.from_public_bytes(public_key)
        self.key_id = key_id(public_key)
        self._domain = domain

    def verify(self, signed: SignedRecord, model: type[M], kind: str) -> M:
        payload = signed.record_json.encode("ascii") if signed.record_json.isascii() else b""
        if not payload or len(payload) > MAX_RECORD_BYTES:
            raise SignatureError("record is empty, non-ASCII or too large")
        try:
            sig = base64.b64decode(signed.signature, validate=True)
        except ValueError as exc:
            raise SignatureError("signature is not base64") from exc
        try:
            self._key.verify(sig, _message(kind, payload, self._domain))
        except InvalidSignature as exc:
            raise SignatureError("signature does not verify") from exc
        try:
            record = model.model_validate_json(payload)
        except ValidationError as exc:
            raise SignatureError("record does not match its schema") from exc
        if getattr(record, "kind", None) != kind:
            raise SignatureError("record kind mismatch")
        if canonical_bytes(record.canonical()) != payload:
            raise SignatureError("record is not in canonical form")
        return record
