"""The creation broker's client of the reaper (``ReaperPort`` over the broker socket).

Intent first (ADR-017 §4, §7.4): ``register_intent`` declares the execution, its slots and every
object name before the broker creates anything and returns the reaper's K3-signed ack, which this
client verifies (signature, execution, installation, daemon, intent hash, reaper boot) before
handing it on. Every failure, including an unreachable reaper, raises ``PortError``.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any, Protocol

from pydantic import ValidationError

from app.creation_broker.build import container_name
from app.creation_broker.ports import IntentAck, PortError
from app.creation_broker.posix_acl import STAGING_ACL_REASON, staging_acl_problem
from app.creation_broker.records import (
    ContainerSlot,
    EntrySlot,
    NetworkSlot,
    OutputStagingSlot,
    ProvisionRequest,
)
from app.creation_broker.signing import RecordVerifier, SignatureError, SignedRecord
from app.phase_switch.models import NoAssessmentAttestation
from app.reaper.models import EntryDecl, IntentRequest
from app.reaper.models import IntentAck as ReaperIntentAck
from app.reaper_service.wire import Rpc, WireError

_MS = 1_000_000


class Clock(Protocol):
    boot_id: str

    def boot_ns(self) -> int: ...


def intent_for(request: ProvisionRequest, *, installation_id: str, clock: Clock) -> IntentRequest:
    names: list[str] = []
    for slot in request.slots:
        if isinstance(slot, NetworkSlot):
            names.append(slot.name)
        elif isinstance(slot, ContainerSlot):
            names.append(container_name(request, slot))
    return IntentRequest(
        execution_id=request.execution_id,
        installation_id=installation_id,
        runtime_kind=request.runtime_kind,
        daemon_id=request.daemon_id,
        engagement_id=request.engagement_id,
        request_hash=request.request_hash(),
        slot_ids=tuple(s.slot_id for s in request.slots),
        entries=tuple(
            EntryDecl(name=s.name, profile_id=s.permission_profile_id)
            for s in request.slots
            if isinstance(s, EntrySlot)
        ),
        boot_id=clock.boot_id,
        started_boot_ns=clock.boot_ns(),
        deadline_boot_ns=request.lifetime_deadline * _MS,
        expected_names=tuple(names),
        output_staging=any(isinstance(s, OutputStagingSlot) for s in request.slots),
    )


class ReaperBrokerClient:
    def __init__(
        self,
        rpc: Rpc,
        *,
        installation_id: str,
        ack_verifier: RecordVerifier,  # K3 in the reaper's ack domain
        attestation_verifier: RecordVerifier,  # K3 in the no-assessment domain
        clock: Clock,
    ) -> None:
        self._rpc, self._install, self._clock = rpc, installation_id, clock
        self._ack_v, self._att_v = ack_verifier, attestation_verifier

    def _call(self, **doc: Any) -> dict[str, Any]:
        try:
            out = self._rpc.call(doc)
        except WireError as exc:
            raise PortError("reaper_unavailable") from exc
        if not out["ok"]:
            reason = out.get("reason")
            raise PortError(reason[:64] if isinstance(reason, str) and reason else "reaper_refused")
        return out

    def _state(self) -> str:
        state = self._call(verb="broker_status").get("state")
        if not isinstance(state, str):
            raise PortError("reaper_reply_invalid")
        return state

    def ready(self) -> bool:
        return self._state() == "ready"

    def stop_latch_clear(self) -> bool:
        return self._state() != "latched"

    def register_intent(self, request: ProvisionRequest) -> IntentAck:
        try:
            intent = intent_for(request, installation_id=self._install, clock=self._clock)
        except (ValidationError, ValueError) as exc:
            raise PortError("intent_not_expressible") from exc
        out = self._call(verb="register_intent", request=intent.model_dump_json())
        try:
            signed = SignedRecord.model_validate(out["ack"])
            ack = self._ack_v.verify(signed, ReaperIntentAck, "ack")
        except (ValidationError, SignatureError, TypeError) as exc:
            raise PortError("reaper_ack_invalid") from exc
        if (
            ack.execution_id != request.execution_id
            or ack.installation_id != self._install
            or ack.daemon_id != request.daemon_id
            or ack.intent_hash != intent.digest()
            or ack.reaper_boot_id != self._clock.boot_id
            or (ack.output_staging is not None) != intent.output_staging
        ):
            raise PortError("reaper_ack_mismatch")
        if ack.output_staging is not None and staging_acl_problem(
            ack.output_staging.dir_acl, ack.output_staging.parent_acl
        ):
            # The daemon could not mount it, or it carries a grant that is not the closed one.
            raise PortError(STAGING_ACL_REASON)
        return IntentAck(
            ack_id=ack.ack_id,
            ack_hash=hashlib.sha256(signed.record_json.encode("ascii")).hexdigest(),
            boot_id=ack.reaper_boot_id,
            expires_at_ms=request.lifetime_deadline,
            runtime_dir=(ack.runtime_dir.st_dev, ack.runtime_dir.st_ino),
            output_staging=(
                None
                if ack.output_staging is None
                else (ack.output_staging.st_dev, ack.output_staging.st_ino)
            ),
        )

    def record_creation_intent(self, execution_id: str, slot_id: str, kind: str, name: str) -> None:
        self._call(
            verb="record_creation_intent",
            execution_id=execution_id,
            slot_id=slot_id,
            kind=kind,
            name=name,
        )

    def observe_entries(self, execution_id: str) -> Mapping[str, Any]:
        """The reaper's read-only observation of the runtime-directory entries (§7.8.4)."""
        data = self._call(verb="verify_entries", execution_id=execution_id).get("data")
        if not isinstance(data, dict):
            raise PortError("reaper_reply_invalid")
        return data

    def report_created(self, execution_id: str, objects: Mapping[str, str]) -> None:
        self._call(verb="report_created", execution_id=execution_id, objects=dict(objects))

    def attest_no_assessment(self, daemon_id: str) -> SignedRecord:
        out = self._call(verb="attest_no_assessment")
        try:
            signed = SignedRecord.model_validate(out["attestation"])
            att = self._att_v.verify(signed, NoAssessmentAttestation, "no_assessment_attestation")
        except (ValidationError, SignatureError, TypeError) as exc:
            raise PortError("attestation_invalid") from exc
        if (
            att.installation_id != self._install
            or att.daemon_id != daemon_id
            or att.issued_boot_id != self._clock.boot_id
            or att.expires_boot_ns <= self._clock.boot_ns()
        ):
            raise PortError("attestation_mismatch")
        return signed
