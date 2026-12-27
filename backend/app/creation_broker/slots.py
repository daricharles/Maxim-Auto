"""Runtime-directory and output-staging slots (ADR-020 §7.2.3, §7.8): what the broker binds but
does not create.

* **Runtime directory.** The reaper creates it (a fresh private directory, identity recorded in its
  ledger) when it registers the intent, and names its ``(st_dev, st_ino)`` in the K3-signed ack
  that ``ReaperBrokerClient`` already verified. The broker cannot look inside a reaper-private
  directory, so this binding rests on that signed grant, not on a broker observation. It is derived
  from the execution id and the granted identity only; the slot cannot choose a path or a name.
* **Output staging (U-1).** The reaper is the single owner: it creates the directory together with
  the intent (one per execution), removes it in every cleanup pass whatever the outcome, and rolls
  it back if the intent cannot be committed. The broker binds it from the same K3-signed ack
  (``AckOutputCustody``), so an identity can only exist once the reaper's ledger already owns the
  cleanup. ``NoOutputCustody`` remains as the refusing default for a broker without a reaper.

Both are fail-closed: a missing grant, a repeated slot, an identity that does not belong to this
execution, or a refusing custody raises ``PortError`` before the broker creates anything.
"""

from __future__ import annotations

from typing import Literal, Protocol

from app.creation_broker.canonical import sha256_hex
from app.creation_broker.ports import IntentAck, PortError
from app.creation_broker.receipt import expected_binding_digest
from app.creation_broker.records import (
    OutputStagingSlot,
    ProvisionRequest,
    RuntimeDirSlot,
    SlotBinding,
)


class OutputCustody(Protocol):
    def stage(
        self, request: ProvisionRequest, slot: OutputStagingSlot, ack: IntentAck
    ) -> tuple[int, int]:
        """The identity of a staging directory whose cleanup the reaper already owns."""
        ...


class NoOutputCustody:
    def stage(
        self, request: ProvisionRequest, slot: OutputStagingSlot, ack: IntentAck
    ) -> tuple[int, int]:
        raise PortError("output_custody_unavailable")


class AckOutputCustody:
    """The reaper-created staging directory, as granted in its verified, signed ack."""

    def stage(
        self, request: ProvisionRequest, slot: OutputStagingSlot, ack: IntentAck
    ) -> tuple[int, int]:
        if ack.output_staging is None:
            raise PortError("output_staging_grant_missing")
        return ack.output_staging


def _identity(value: tuple[int, int] | None, reason: str) -> tuple[int, int]:
    if (
        value is None
        or len(value) != 2
        or any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in value)
        or value == (0, 0)
    ):
        raise PortError(reason)
    return value


class RuntimeSlotProvider:
    def __init__(self, installation_id: str, custody: OutputCustody) -> None:
        self._install, self._custody = installation_id, custody

    def _binding(
        self,
        request: ProvisionRequest,
        slot: RuntimeDirSlot | OutputStagingSlot,
        identity: tuple[int, int],
    ) -> SlotBinding:
        kind: Literal["runtime_dir", "output_staging"] = (
            "runtime_dir" if isinstance(slot, RuntimeDirSlot) else "output_staging"
        )
        dev, ino = identity
        object_id = sha256_hex(
            {
                "kind": kind,
                "installation_id": self._install,
                "execution_id": request.execution_id,
                "slot_id": slot.slot_id,
                "st_dev": dev,
                "st_ino": ino,
            }
        )
        labels = {
            "cybersentinel.installation": self._install,
            "cybersentinel.execution": request.execution_id,
            "cybersentinel.slot": slot.slot_id,
            "cybersentinel.kind": kind,
        }
        return SlotBinding(
            slot_id=slot.slot_id,
            object_kind=kind,
            object_id=object_id,
            name=request.execution_id,
            labels_digest=sha256_hex(labels),
            config_digest=expected_binding_digest(slot),
        )

    def bind(self, request: ProvisionRequest, ack: IntentAck) -> tuple[SlotBinding, ...]:
        dirs = [s for s in request.slots if isinstance(s, RuntimeDirSlot)]
        staging = [s for s in request.slots if isinstance(s, OutputStagingSlot)]
        if len(dirs) > 1:
            raise PortError("runtime_dir_slot_repeated")
        if len(staging) > 1:  # one reaper-owned directory per execution
            raise PortError("output_staging_slot_repeated")
        out: list[SlotBinding] = []
        for d in dirs:
            out.append(
                self._binding(request, d, _identity(ack.runtime_dir, "runtime_dir_grant_missing"))
            )
        for o in staging:
            ident = _identity(self._custody.stage(request, o, ack), "output_custody_invalid")
            out.append(self._binding(request, o, ident))
        return tuple(out)
