"""Issuing and verifying the ``ProvisionReceipt`` (ADR-020 §7.2.3, §7.2.4).

The receipt authenticates what the broker observed after creating (not starting)
the declared slots. Runtime-directory entries are created later by the backend
(§7.2.5), so they carry no binding here. A compromised broker can sign a false
receipt (residual R-5/R-6); this check only stops a widened or mismatched one.
"""

from __future__ import annotations

from app.creation_broker.canonical import sha256_hex
from app.creation_broker.records import (
    ContainerSlot,
    EntrySlot,
    NetworkSlot,
    ProvisionReceipt,
    ProvisionRequest,
    Slot,
    SlotBinding,
    expected_config_digest,
)
from app.creation_broker.signing import (
    RecordSigner,
    RecordVerifier,
    SignatureError,
    SignedRecord,
)

RECEIPT_TTL_MS = 60_000


class ReceiptError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def bound_slots(request: ProvisionRequest) -> list[Slot]:
    """Slots the broker creates and therefore binds (everything but entries)."""
    return [s for s in request.slots if not isinstance(s, EntrySlot)]


def expected_binding_digest(slot: Slot) -> str:
    """Configuration digest a created object must realize, derived from the request."""
    if isinstance(slot, ContainerSlot):
        return expected_config_digest(slot)
    if isinstance(slot, NetworkSlot):
        return sha256_hex({"mode": slot.mode, "name": slot.name, "icc": slot.icc, "internal": True})
    return slot.digest()


def issue_receipt(
    signer: RecordSigner,
    request: ProvisionRequest,
    *,
    bindings: tuple[SlotBinding, ...],
    daemon_id: str,
    boot_id: str,
    now_ms: int,
    nonce: str,
    ack_id: str,
    ack_hash: str,
) -> tuple[ProvisionReceipt, SignedRecord]:
    receipt = ProvisionReceipt(
        request_hash=request.request_hash(),
        execution_id=request.execution_id,
        daemon_id=daemon_id,
        boot_id=boot_id,
        issued_at=now_ms,
        expires_at=now_ms + RECEIPT_TTL_MS,
        nonce=nonce,
        reaper_intent_ack_id=ack_id,
        reaper_intent_ack_hash=ack_hash,
        bindings=bindings,
        all_slots_bound={b.slot_id for b in bindings} == {s.slot_id for s in bound_slots(request)},
    )
    return receipt, signer.sign(receipt)


def verify_receipt(
    signed: SignedRecord,
    request: ProvisionRequest,
    *,
    verifier: RecordVerifier,
    boot_id: str,
    now_ms: int,
    daemon_id: str,
) -> ProvisionReceipt:
    """Backend-side checks before the fence; raises ``ReceiptError`` with a reason."""
    try:
        receipt = verifier.verify(signed, ProvisionReceipt, "receipt")
    except SignatureError as exc:
        raise ReceiptError("signature_invalid") from exc
    if receipt.request_hash != request.request_hash():
        raise ReceiptError("request_hash_mismatch")
    if receipt.execution_id != request.execution_id:
        raise ReceiptError("execution_mismatch")
    if receipt.boot_id != boot_id:
        raise ReceiptError("boot_mismatch")
    if receipt.expires_at <= now_ms:
        raise ReceiptError("expired")
    if receipt.daemon_id != daemon_id or request.daemon_id != daemon_id:
        raise ReceiptError("daemon_mismatch")
    if not receipt.reaper_intent_ack_id or not receipt.reaper_intent_ack_hash:
        raise ReceiptError("ack_missing")
    if not receipt.all_slots_bound:
        raise ReceiptError("not_all_slots_bound")

    declared = {s.slot_id: s for s in bound_slots(request)}
    seen = [b.slot_id for b in receipt.bindings]
    if len(set(seen)) != len(seen) or set(seen) != set(declared):
        raise ReceiptError("slot_set_mismatch")
    for binding in receipt.bindings:
        slot = declared[binding.slot_id]
        if binding.config_digest != expected_binding_digest(slot):
            raise ReceiptError("binding_digest_mismatch")
        expected_kind = (
            "container"
            if isinstance(slot, ContainerSlot)
            else "network"
            if isinstance(slot, NetworkSlot)
            else slot.kind
        )
        if binding.object_kind != expected_kind:
            raise ReceiptError("binding_kind_mismatch")
    return receipt
