"""Derivation of the real ``FinalLaunchSpec`` (ADR-020 §7.2.6, §7.8.4).

The spec is *derived*, never supplied: its only inputs are the verified request, the
verified receipt and independently verified entry evidence. It has no free-form fields,
so it cannot say anything the request did not declare. A single constructor
(``derive_real_final_spec``) enforces the invariants:

* the receipt belongs to this request, execution, daemon and boot, and its bound slots
  equal the declared slots exactly, each with the digest the request implies;
* every declared runtime-directory entry has evidence, and no undeclared entry has any;
* each entry's *observed* policy **equals** its declared policy (neither wider nor
  silently narrower), and was verified by a party that is not the backend;
* the deadline can only narrow the request's, and enough runtime remains.

The domain's simulation ``FinalLaunchSpec`` is untouched. This is a separate type with
its own schema version, so simulation hashes cannot change.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.creation_broker.receipt import bound_slots, expected_binding_digest
from app.creation_broker.records import ContainerSlot, EntrySlot, ProvisionReceipt
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.domain.launch_decision import (
    MIN_REAL_RUNTIME_NS,
    canonical_json,
    sha256_hex,
)
from app.services.real_launch.builder import NS_PER_MS, RealRequestBundle, requests_agree

REAL_SPEC_SCHEMA = "real-final-spec-v1"
BACKEND_VERIFIER = "backend"


class RealSpecDenied(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class EntryEvidence:
    """What an independent verifier observed about one runtime-directory entry."""

    name: str
    entry_kind: str
    permission_profile_id: str
    observed_policy: Mapping[str, str]
    verifier_id: str
    identity_digest: str


@dataclass(frozen=True, slots=True)
class SlotBindingRef:
    slot_id: str
    object_kind: str
    object_id: str
    config_digest: str


@dataclass(frozen=True, slots=True)
class EntryBindingRef:
    name: str
    entry_kind: str
    permission_profile_id: str
    policy: tuple[tuple[str, str], ...]
    verifier_id: str
    identity_digest: str


@dataclass(frozen=True, slots=True)
class HostBinding:
    """The attested lab host class and engagement lab flag a spec is bound to (ADR-020 §20)."""

    boundary_class: str
    record_digest: str
    lab_flag: bool


@dataclass(frozen=True, slots=True)
class RealFinalLaunchSpec:
    request_hash: str  # the backend request hash, as decisions bind it
    envelope_hash: str
    broker_request_hash: str
    broker_envelope_hash: str
    provision_receipt_hash: str
    execution_id: str
    execution_class: ExecutionClass
    adapter_id: str
    adapter_version: str
    network_mode: RecordedNetworkMode
    runtime_kind: str
    daemon_id: str
    boot_id: str
    slot_bindings: tuple[SlotBindingRef, ...]
    entry_bindings: tuple[EntryBindingRef, ...]
    mounts: tuple[str, ...]
    timeout_seconds: int
    effective_deadline_boot_ns: int
    host: HostBinding

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": REAL_SPEC_SCHEMA,
            "request_hash": self.request_hash,
            "envelope_hash": self.envelope_hash,
            "broker_request_hash": self.broker_request_hash,
            "broker_envelope_hash": self.broker_envelope_hash,
            "provision_receipt_hash": self.provision_receipt_hash,
            "execution_id": self.execution_id,
            "execution_class": self.execution_class.value,
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "network_mode": self.network_mode.value,
            "runtime_kind": self.runtime_kind,
            "daemon_id": self.daemon_id,
            "boot_id": self.boot_id,
            "slot_bindings": [
                [b.slot_id, b.object_kind, b.object_id, b.config_digest] for b in self.slot_bindings
            ],
            "entry_bindings": [
                [
                    e.name,
                    e.entry_kind,
                    e.permission_profile_id,
                    [list(p) for p in e.policy],
                    e.verifier_id,
                    e.identity_digest,
                ]
                for e in self.entry_bindings
            ],
            "mounts": list(self.mounts),
            "timeout_seconds": self.timeout_seconds,
            "effective_deadline_boot_ns": self.effective_deadline_boot_ns,
            "host_boundary_class": self.host.boundary_class,
            "host_class_digest": self.host.record_digest,
            "engagement_lab_flag": self.host.lab_flag,
        }

    def canonical(self) -> str:
        return canonical_json(self.to_dict())

    @property
    def final_spec_hash(self) -> str:
        return sha256_hex(self.canonical())


def _check_receipt(bundle: RealRequestBundle, receipt: ProvisionReceipt) -> None:
    k = bundle.broker_request
    if receipt.request_hash != k.request_hash() or receipt.execution_id != k.execution_id:
        raise RealSpecDenied("receipt_request_mismatch")
    if receipt.daemon_id != k.daemon_id or receipt.boot_id != k.boot_id:
        raise RealSpecDenied("receipt_identity_mismatch")
    if not receipt.all_slots_bound:
        raise RealSpecDenied("receipt_not_all_slots_bound")
    declared = {s.slot_id: s for s in bound_slots(k)}
    seen = [b.slot_id for b in receipt.bindings]
    if len(set(seen)) != len(seen) or set(seen) != set(declared):
        raise RealSpecDenied("receipt_slot_mismatch")
    for binding in receipt.bindings:
        if binding.config_digest != expected_binding_digest(declared[binding.slot_id]):
            raise RealSpecDenied("receipt_binding_mismatch")


def _entry_bindings(
    bundle: RealRequestBundle, evidence: tuple[EntryEvidence, ...]
) -> tuple[EntryBindingRef, ...]:
    declared = {s.name: s for s in bundle.broker_request.slots if isinstance(s, EntrySlot)}
    names = [e.name for e in evidence]
    if len(set(names)) != len(names):
        raise RealSpecDenied("entry_duplicate")
    if set(names) - set(declared):
        raise RealSpecDenied("entry_undeclared")
    if set(declared) - set(names):
        raise RealSpecDenied("entry_evidence_missing")
    out: list[EntryBindingRef] = []
    for ev in sorted(evidence, key=lambda e: e.name):
        slot = declared[ev.name]
        if ev.permission_profile_id != slot.permission_profile_id:
            raise RealSpecDenied("entry_profile_mismatch")
        if ev.entry_kind != slot.entry_kind:
            raise RealSpecDenied("entry_kind_mismatch")
        if dict(ev.observed_policy) != dict(slot.policy):
            raise RealSpecDenied("entry_permission_mismatch")
        if not ev.verifier_id or ev.verifier_id == BACKEND_VERIFIER:
            raise RealSpecDenied("entry_verifier_not_independent")
        out.append(
            EntryBindingRef(
                name=ev.name,
                entry_kind=ev.entry_kind,
                permission_profile_id=ev.permission_profile_id,
                policy=tuple(sorted(slot.policy.items())),
                verifier_id=ev.verifier_id,
                identity_digest=ev.identity_digest,
            )
        )
    return tuple(out)


def derive_real_final_spec(
    bundle: RealRequestBundle,
    receipt: ProvisionReceipt,
    evidence: tuple[EntryEvidence, ...],
    *,
    now_boot_ns: int,
    effective_deadline_boot_ns: int,
    host: HostBinding | None = None,
) -> RealFinalLaunchSpec:
    """Derive the spec from verified inputs, or raise ``RealSpecDenied``."""
    if host is None or not host.record_digest or host.lab_flag is not True:
        raise RealSpecDenied("host_boundary_missing")
    if requests_agree(bundle):
        raise RealSpecDenied("request_mismatch")
    b, k = bundle.backend_request, bundle.broker_request
    _check_receipt(bundle, receipt)
    entries = _entry_bindings(bundle, evidence)

    if effective_deadline_boot_ns // NS_PER_MS > k.lifetime_deadline:
        raise RealSpecDenied("deadline_widens")
    remaining = effective_deadline_boot_ns - now_boot_ns
    if remaining < MIN_REAL_RUNTIME_NS:
        raise RealSpecDenied("no_time")

    bindings = tuple(
        SlotBindingRef(x.slot_id, x.object_kind, x.object_id, x.config_digest)
        for x in sorted(receipt.bindings, key=lambda x: x.slot_id)
    )
    mounts = tuple(
        sorted(
            f"{s.slot_id}:{m.handle}:{m.mode}"
            for s in k.slots
            if isinstance(s, ContainerSlot)
            for m in s.mounts
        )
    )
    return RealFinalLaunchSpec(
        request_hash=b.request_hash,
        envelope_hash=b.envelope_hash,
        broker_request_hash=k.request_hash(),
        broker_envelope_hash=k.envelope_hash(),
        provision_receipt_hash=receipt.receipt_hash(),
        execution_id=b.execution_id,
        execution_class=b.execution_class,
        adapter_id=b.adapter_id,
        adapter_version=b.adapter_version,
        network_mode=b.network_mode,
        runtime_kind=b.runtime_kind,
        daemon_id=b.daemon_id,
        boot_id=b.boot_id,
        slot_bindings=bindings,
        entry_bindings=entries,
        mounts=mounts,
        timeout_seconds=max(1, remaining // 1_000_000_000),
        effective_deadline_boot_ns=effective_deadline_boot_ns,
        host=host,
    )
