"""What the broker needs from services that do not exist in this slice (ADR-020 §7.2.3, §7.8).

Each port has a fail-closed default so a service built without its dependency refuses rather than
guesses: ``UnavailableReaper`` (no reaper service yet), ``NoSlotProvider`` (runtime-directory and
output-staging slots belong to M5 and U-1) and ``NoEntryVerifier`` (the independent entry verifier,
§7.8.4). Nothing here talks to a socket.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from app.creation_broker.records import (
    EntrySlot,
    OutputStagingSlot,
    ProvisionRequest,
    RuntimeDirSlot,
    SlotBinding,
)
from app.creation_broker.signing import SignedRecord


class PortError(Exception):
    """A dependency refused or is unavailable; ``reason`` is a stable code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class IntentAck:
    """The reaper's verified acknowledgement of a registered intent (checked by the port)."""

    ack_id: str
    ack_hash: str
    boot_id: str
    expires_at_ms: int
    # (st_dev, st_ino) of the reaper-created runtime directory, from the K3-signed ack.
    runtime_dir: tuple[int, int] | None = None
    # (st_dev, st_ino) of the reaper-owned output-staging directory, when one was declared.
    output_staging: tuple[int, int] | None = None


class ReaperPort(Protocol):
    def ready(self) -> bool: ...
    def stop_latch_clear(self) -> bool: ...
    def register_intent(self, request: ProvisionRequest) -> IntentAck: ...
    def record_creation_intent(self, execution_id: str, slot_id: str, kind: str, name: str) -> None:
        """Intent first (§7.4): the reaper knows the name before the object exists."""
        ...

    def report_created(self, execution_id: str, objects: Mapping[str, str]) -> None: ...
    def attest_no_assessment(self, daemon_id: str) -> SignedRecord:
        """K3-signed ``NoAssessmentAttestation`` for a relax (phase switch, backlog B)."""
        ...


class SlotProvider(Protocol):
    def bind(self, request: ProvisionRequest, ack: IntentAck) -> tuple[SlotBinding, ...]:
        """Bindings for runtime-directory and output-staging slots (not created by the broker)."""
        ...


class EntryVerifier(Protocol):
    def verify(self, request: ProvisionRequest, entry_bindings: list[Any]) -> str | None:
        """None if every declared entry matches its permission profile; else a reason code."""
        ...


class UnavailableReaper:
    def ready(self) -> bool:
        return False

    def stop_latch_clear(self) -> bool:
        return False

    def register_intent(self, request: ProvisionRequest) -> IntentAck:
        raise PortError("reaper_unavailable")

    def record_creation_intent(self, execution_id: str, slot_id: str, kind: str, name: str) -> None:
        raise PortError("reaper_unavailable")

    def report_created(self, execution_id: str, objects: Mapping[str, str]) -> None:
        raise PortError("reaper_unavailable")

    def attest_no_assessment(self, daemon_id: str) -> SignedRecord:
        raise PortError("reaper_unavailable")


class NoSlotProvider:
    def bind(self, request: ProvisionRequest, ack: IntentAck) -> tuple[SlotBinding, ...]:
        if any(isinstance(s, RuntimeDirSlot | OutputStagingSlot) for s in request.slots):
            raise PortError("slot_kind_unavailable")
        return ()


class NoEntryVerifier:
    def verify(self, request: ProvisionRequest, entry_bindings: list[Any]) -> str | None:
        if any(isinstance(s, EntrySlot) for s in request.slots):
            return "entry_verifier_unavailable"
        return None
