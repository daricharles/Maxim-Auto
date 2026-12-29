"""Launch decisions: one pure evaluator and the canonical provision request (ADR-020 s6, s8).

Scope: the **prelaunch** and **fence** stages for **simulation** executions. `evaluate` is pure
(no I/O, deterministic). A required fact that is missing is a denial, never a skip. `real` is
denied at both stages whatever the facts say.

A `provision_authorized` verdict is **not** permission to start. Only a persisted
`(fence, launch_permitted)` decision, referenced by the execution row in the same transaction
as its `PREPARING -> RUNNING` transition, authorizes a start. The fence can only narrow what
the prelaunch decision granted (ADR-020 section 8.2.1).
`allows_execution` and `allows_runtime_launch` remain frozen historical markers.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from app.domain.controls_manifest import real_controls_satisfied
from app.domain.execution_classification import (
    ExecutionClass,
    RecordedNetworkMode,
    creation_denial_reasons,
    require_consistent_classification,
)

REQUEST_SCHEMA_VERSION = 1
MAX_ARTIFACT_JSON_BYTES = 65536
MIN_REAL_RUNTIME_NS = 30 * 1_000_000_000  # provisional, `real` only (ADR section 6.6)


class LaunchStage(StrEnum):
    PRELAUNCH = "prelaunch"
    FENCE = "fence"


class LaunchOutcome(StrEnum):
    PROVISION_AUTHORIZED = "provision_authorized"  # prelaunch only; never permission to start
    LAUNCH_PERMITTED = "launch_permitted"  # fence only (later stage)
    DENIED = "denied"


class HostnameScopeBasis(StrEnum):
    HTTP_HOST_HEADER = "http_host_header"
    TLS_INTERCEPT = "tls_intercept"
    ATTESTED_DEDICATED_IP = "attested_dedicated_ip"
    NOT_APPLICABLE_IP_TARGET = "not_applicable_ip_target"
    NOT_APPLICABLE_NO_NETWORK = "not_applicable_no_network"
    NOT_ENFORCED = "not_enforced"


class ArtifactKind(StrEnum):
    PROVISION_REQUEST = "provision_request"
    PROVISION_RECORD = "provision_record"
    PROVISION_RECEIPT = "provision_receipt"
    FINAL_SPEC = "final_spec"
    LAUNCH_RECORD = "launch_record"


# Reason codes (stable, recorded in decisions and audit events).
R_STAGE_NOT_AVAILABLE = "stage_not_available"
R_CLASS_NOT_ELIGIBLE = "execution_class_not_eligible"
R_CLASS_MISMATCH = "persisted_class_differs_from_registry"
R_NOT_PERMITTED = "execution_class_not_permitted_by_engagement"
R_PERMISSIONS_INVALID = "engagement_permissions_invalid"
R_CONTROLS_UNMET = "required_controls_unmet"
R_NOT_PREPARING = "execution_not_preparing"
R_CHECKPOINT_NOT_ALLOW = "checkpoint_b_not_allow"
R_STOP_LATCHED = "emergency_stop_active"
R_CANCELLED = "cancellation_requested"
R_RUN_BINDING = "run_binding_mismatch"
R_RUNTIME_IDENTITY = "runtime_identity_missing"
R_NO_AUTHORITY = "authority_unavailable"
R_NO_TIME = "insufficient_remaining_time"
R_NETWORK_NOT_NONE = "simulation_requires_network_none"
R_BASIS_INVALID = "hostname_scope_basis_invalid_for_network_mode"
R_REQUEST_HASH = "request_hash_mismatch"
R_REAL_NOT_SUPPORTED = "real_launch_not_supported"
R_PRELAUNCH_MISSING = "prelaunch_decision_missing_or_not_authorizing"
R_WIDENED = "fence_widens_prelaunch_authority"
R_IDENTITY_CHANGED = "launch_identity_changed_since_prelaunch"
R_DEPLOYMENT_CHANGED = "deployment_changed_since_prelaunch"
R_BOOT_CHANGED = "boot_changed_since_prelaunch"
R_REQUEST_ARTIFACT = "stored_request_differs_from_prelaunch"
R_SNAPSHOT_INVALID = "policy_snapshot_no_longer_valid"
R_RECEIPT_UNEXPECTED = "provision_receipt_not_allowed_for_simulation"
R_SPEC_WIDENS = "final_spec_widens_request"
# ADR-020 §34: shape reasons for a `real` request's recorded slots (named, never a KeyError).
R_REAL_SLOTS_MALFORMED = "real_slots_malformed"
R_REAL_SLOT_KIND_UNKNOWN = "real_slot_kind_unknown"
R_REAL_SIDECAR_UNSUPPORTED = "real_sidecar_unsupported"
R_REAL_CONTAINER_MISSING = "real_container_slot_missing"
R_REAL_CONTAINER_AMBIGUOUS = "real_container_slot_ambiguous"
R_REAL_SLOT_PRIVILEGED = "real_slot_privileged"
R_REAL_SLOT_CAPABILITIES = "real_slot_capabilities"
R_REAL_SLOT_ROOTFS_WRITABLE = "real_slot_rootfs_writable"
R_REAL_SLOT_MOUNT_INVALID = "real_slot_mount_invalid"

# The slot kinds the real builder can emit, and the only mounts a real container may declare.
REAL_SLOT_KINDS = frozenset(
    {"network", "runtime_dir", "runtime_dir_entry", "output_staging", "scanner_container"}
)
REAL_MOUNT_MODES: Mapping[str, str] = {"runtime": "ro", "output": "rw"}


def _missing(name: str) -> str:
    return f"missing_fact:{name}"


def canonical_json(value: Mapping[str, Any]) -> str:
    """Deterministic JSON (sorted keys, no whitespace, no NaN). Hashes cover these bytes."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class ProvisionRequest:
    """What is known before any resource exists. Built by the backend, never by a tool or LLM.

    For a simulation the resource requirements are one network-disabled scanner container.
    """

    execution_id: str
    assessment_id: str
    engagement_id: str
    target_id: str
    run_id: str | None
    execution_class: ExecutionClass
    adapter_id: str
    adapter_version: str
    network_mode: RecordedNetworkMode
    runtime_kind: str
    daemon_id: str
    deployment_fingerprint: str
    controls_manifest_hash: str
    pinned_target_set_hash: str | None
    lifetime_deadline_boot_ns: int
    hostname_scope_basis: HostnameScopeBasis
    boot_id: str
    resource_requirements: tuple[Mapping[str, Any], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        require_consistent_classification(self.execution_class, self.network_mode)
        if self.execution_class is ExecutionClass.UNCLASSIFIED:
            raise ValueError("A provision request needs a recorded execution class.")

    def envelope(self) -> dict[str, Any]:
        """The container-, network- and permission-affecting subset of the requirements."""
        return {
            "network_mode": self.network_mode.value,
            "slots": [dict(s) for s in self.resource_requirements],
        }

    def resource_requirements_dict(self) -> dict[str, Any]:
        return {"slots": [dict(s) for s in self.resource_requirements]}

    @property
    def envelope_hash(self) -> str:
        return sha256_hex(canonical_json(self.envelope()))

    @property
    def resource_requirements_hash(self) -> str:
        return sha256_hex(canonical_json(self.resource_requirements_dict()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": REQUEST_SCHEMA_VERSION,
            "execution_id": self.execution_id,
            "assessment_id": self.assessment_id,
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "run_id": self.run_id,
            "execution_class": self.execution_class.value,
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "network_mode": self.network_mode.value,
            "runtime_kind": self.runtime_kind,
            "daemon_id": self.daemon_id,
            "deployment_fingerprint": self.deployment_fingerprint,
            "controls_manifest_hash": self.controls_manifest_hash,
            "pinned_target_set_hash": self.pinned_target_set_hash,
            "lifetime_deadline_boot_ns": self.lifetime_deadline_boot_ns,
            "hostname_scope_basis": self.hostname_scope_basis.value,
            "boot_id": self.boot_id,
            "envelope_hash": self.envelope_hash,
            "resource_requirements_hash": self.resource_requirements_hash,
            "resource_requirements": self.resource_requirements_dict(),
        }

    def canonical(self) -> str:
        return canonical_json(self.to_dict())

    @property
    def request_hash(self) -> str:
        return sha256_hex(self.canonical())

    @classmethod
    def from_canonical(cls, text: str) -> ProvisionRequest | None:
        """Rebuild a stored request. `None` unless it re-serializes to exactly `text`."""
        try:
            data = json.loads(text)
            request = cls(
                execution_id=data["execution_id"],
                assessment_id=data["assessment_id"],
                engagement_id=data["engagement_id"],
                target_id=data["target_id"],
                run_id=data["run_id"],
                execution_class=ExecutionClass(data["execution_class"]),
                adapter_id=data["adapter_id"],
                adapter_version=data["adapter_version"],
                network_mode=RecordedNetworkMode(data["network_mode"]),
                runtime_kind=data["runtime_kind"],
                daemon_id=data["daemon_id"],
                deployment_fingerprint=data["deployment_fingerprint"],
                controls_manifest_hash=data["controls_manifest_hash"],
                pinned_target_set_hash=data["pinned_target_set_hash"],
                lifetime_deadline_boot_ns=int(data["lifetime_deadline_boot_ns"]),
                hostname_scope_basis=HostnameScopeBasis(data["hostname_scope_basis"]),
                boot_id=data["boot_id"],
                resource_requirements=tuple(data["resource_requirements"]["slots"]),
            )
        except (KeyError, TypeError, ValueError):
            return None
        return request if request.canonical() == text else None


def simulation_resource_requirements(
    *, adapter_id: str, adapter_version: str, timeout_seconds: int
) -> tuple[Mapping[str, Any], ...]:
    """The closed slot list for a simulation: one scanner container, no network, no mounts."""
    return (
        {
            "slot_id": "scanner",
            "kind": "scanner_container",
            "adapter_id": adapter_id,
            "adapter_version": adapter_version,
            "network": "none",
            "mounts": [],
            "privileged": False,
            "capabilities": [],
            "timeout_seconds": timeout_seconds,
        },
    )


@dataclass(frozen=True, slots=True)
class PrelaunchFacts:
    """Facts gathered live by the service. `None` means the fact could not be established."""

    request: ProvisionRequest | None = None
    claimed_request_hash: str | None = None
    registry_class: ExecutionClass | None = None
    persisted_class: ExecutionClass | None = None
    engagement_permitted_classes: tuple[ExecutionClass, ...] | None = None
    execution_status: str | None = None
    checkpoint_b_allow: bool | None = None
    policy_snapshot_id: str | None = None
    stop_latched: bool | None = None
    cancellation_requested: bool | None = None
    run_binding_ok: bool | None = None
    authority_valid_until_boot_ns: int | None = None
    now_boot_ns: int | None = None


@dataclass(frozen=True, slots=True)
class LaunchEvaluation:
    stage: LaunchStage
    outcome: LaunchOutcome
    reason_codes: tuple[str, ...]

    @property
    def allowed(self) -> bool:
        return self.outcome is not LaunchOutcome.DENIED


def _deny(stage: LaunchStage, reasons: list[str]) -> LaunchEvaluation:
    unique = tuple(dict.fromkeys(reasons))
    return LaunchEvaluation(stage, LaunchOutcome.DENIED, unique)


def evaluate(stage: LaunchStage, facts: PrelaunchFacts | FenceFacts) -> LaunchEvaluation:
    """Pure verdict for one stage. Each stage can return only its own positive outcome."""
    if stage is LaunchStage.PRELAUNCH and isinstance(facts, PrelaunchFacts):
        return _evaluate_prelaunch(facts)
    if stage is LaunchStage.FENCE and isinstance(facts, FenceFacts):
        return evaluate_fence(facts).evaluation
    return _deny(stage, [R_STAGE_NOT_AVAILABLE])


def _evaluate_prelaunch(facts: PrelaunchFacts) -> LaunchEvaluation:
    stage = LaunchStage.PRELAUNCH
    reasons: list[str] = []
    request = facts.request
    required = {
        "request": request,
        "registry_class": facts.registry_class,
        "persisted_class": facts.persisted_class,
        "execution_status": facts.execution_status,
        "checkpoint_b_allow": facts.checkpoint_b_allow,
        "policy_snapshot_id": facts.policy_snapshot_id,
        "stop_latched": facts.stop_latched,
        "cancellation_requested": facts.cancellation_requested,
        "run_binding_ok": facts.run_binding_ok,
        "authority_valid_until_boot_ns": facts.authority_valid_until_boot_ns,
        "now_boot_ns": facts.now_boot_ns,
        "claimed_request_hash": facts.claimed_request_hash,
    }
    for name, value in required.items():
        if value is None:
            reasons.append(_missing(name))
    if reasons or request is None:
        return _deny(stage, reasons)
    assert facts.registry_class is not None and facts.persisted_class is not None  # noqa: S101
    assert facts.authority_valid_until_boot_ns is not None and facts.now_boot_ns is not None  # noqa: S101

    # Class: derived from the registry, equal to the persisted class, eligible and permitted.
    if facts.persisted_class is not facts.registry_class or request.execution_class is not (
        facts.registry_class
    ):
        reasons.append(R_CLASS_MISMATCH)
    reasons.extend(
        creation_denial_reasons(
            request.execution_class,
            facts.engagement_permitted_classes,
            adapter=(request.adapter_id, request.adapter_version),
        )
    )
    if request.execution_class is ExecutionClass.REAL:
        # A real launch needs every control satisfied. There is no unconditional denial here: a
        # real request is refused by the class gate above (`execution_class_not_eligible`) and by
        # each real-specific layer, never by a blanket "not supported" (ADR-020 §32).
        if not real_controls_satisfied():
            reasons.append(R_CONTROLS_UNMET)
    if request.execution_class is ExecutionClass.SIMULATION:
        if request.network_mode is not RecordedNetworkMode.NONE:
            reasons.append(R_NETWORK_NOT_NONE)
        if request.hostname_scope_basis is not HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK:
            reasons.append(R_BASIS_INVALID)

    if facts.execution_status != "preparing":
        reasons.append(R_NOT_PREPARING)
    if facts.checkpoint_b_allow is not True or not facts.policy_snapshot_id:
        reasons.append(R_CHECKPOINT_NOT_ALLOW)
    if facts.stop_latched:
        reasons.append(R_STOP_LATCHED)
    if facts.cancellation_requested:
        reasons.append(R_CANCELLED)
    if facts.run_binding_ok is not True:
        reasons.append(R_RUN_BINDING)
    if not request.runtime_kind or not request.daemon_id:
        reasons.append(R_RUNTIME_IDENTITY)
    if facts.claimed_request_hash != request.request_hash:
        reasons.append(R_REQUEST_HASH)

    effective_deadline = min(request.lifetime_deadline_boot_ns, facts.authority_valid_until_boot_ns)
    remaining = effective_deadline - facts.now_boot_ns
    if remaining <= 0:
        reasons.append(
            R_NO_AUTHORITY
            if facts.authority_valid_until_boot_ns <= facts.now_boot_ns
            else R_NO_TIME
        )
    elif request.execution_class is ExecutionClass.REAL and remaining < MIN_REAL_RUNTIME_NS:
        reasons.append(R_NO_TIME)

    if reasons:
        return _deny(stage, reasons)
    return LaunchEvaluation(stage, LaunchOutcome.PROVISION_AUTHORIZED, ())


# --- fence stage ------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PrelaunchRecord:
    """The stored prelaunch decision (the upper bound for non-widening) and its request."""

    decision_id: str
    stage: str
    outcome: str
    execution_class: ExecutionClass
    adapter_id: str
    adapter_version: str
    network_mode: RecordedNetworkMode
    runtime_kind: str | None
    daemon_id: str | None
    deployment_fingerprint: str
    controls_manifest_hash: str
    boot_id: str
    permitted_classes: tuple[ExecutionClass, ...]
    policy_snapshot_id: str | None
    pinned_target_set_hash: str | None
    pins_valid_until_boot_ns: int | None
    lifetime_deadline_boot_ns: int
    authority_valid_until_boot_ns: int
    hostname_scope_basis: str
    request_hash: str
    envelope_hash: str | None
    resource_requirements_hash: str | None
    run_id: str | None


@dataclass(frozen=True, slots=True)
class FenceFacts:
    """Every live fact, re-gathered by the service at the fence. `None` = not established."""

    prelaunch: PrelaunchRecord | None = None
    stored_request_sha256: str | None = None
    stored_request: ProvisionRequest | None = None
    # Live facts about the execution row.
    execution_status: str | None = None
    persisted_class: ExecutionClass | None = None
    registry_class: ExecutionClass | None = None
    execution_network_mode: RecordedNetworkMode | None = None
    execution_adapter_id: str | None = None
    execution_adapter_version: str | None = None
    execution_runtime_kind: str | None = None
    execution_daemon_id: str | None = None
    execution_run_id: str | None = None
    # Live authority and policy facts.
    engagement_permitted_classes: tuple[ExecutionClass, ...] | None = None
    authority_live_boot_ns: int | None = None
    stop_latched: bool | None = None
    cancellation_requested: bool | None = None
    run_binding_ok: bool | None = None
    snapshot_valid: bool | None = None
    current_deployment_fingerprint: str | None = None
    current_controls_manifest_hash: str | None = None
    current_boot_id: str | None = None
    receipt_present: bool | None = None
    now_boot_ns: int | None = None


@dataclass(frozen=True, slots=True)
class FinalLaunchSpec:
    """The exact launch derived from the request. It can only narrow it (never add anything)."""

    request_hash: str
    envelope_hash: str
    execution_id: str
    execution_class: ExecutionClass
    adapter_id: str
    adapter_version: str
    network_mode: RecordedNetworkMode
    runtime_kind: str
    daemon_id: str
    boot_id: str
    container_name: str
    mounts: tuple[str, ...]
    entries: tuple[str, ...]
    timeout_seconds: int
    effective_deadline_boot_ns: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": REQUEST_SCHEMA_VERSION,
            "request_hash": self.request_hash,
            "envelope_hash": self.envelope_hash,
            "execution_id": self.execution_id,
            "execution_class": self.execution_class.value,
            "adapter_id": self.adapter_id,
            "adapter_version": self.adapter_version,
            "network_mode": self.network_mode.value,
            "runtime_kind": self.runtime_kind,
            "daemon_id": self.daemon_id,
            "boot_id": self.boot_id,
            "container_name": self.container_name,
            "mounts": list(self.mounts),
            "entries": list(self.entries),
            "timeout_seconds": self.timeout_seconds,
            "effective_deadline_boot_ns": self.effective_deadline_boot_ns,
        }

    def canonical(self) -> str:
        return canonical_json(self.to_dict())

    @property
    def final_spec_hash(self) -> str:
        return sha256_hex(self.canonical())


@dataclass(frozen=True, slots=True)
class FenceEvaluation:
    evaluation: LaunchEvaluation
    # Narrowed values (always populated when the prelaunch record is known, even on denial,
    # so a denied row can still be described). `final_spec` only on a permit.
    authority_valid_until_boot_ns: int | None = None
    permitted_classes: tuple[ExecutionClass, ...] = ()
    effective_deadline_boot_ns: int | None = None
    container_timeout_seconds: int | None = None
    final_spec: FinalLaunchSpec | None = None


def narrow_authority(prelaunch_ns: int, live_ns: int) -> int:
    """The fence authority is `min(P, A_live)`: it can only shrink (ADR section 8.2.1)."""
    return min(prelaunch_ns, live_ns)


def narrow_classes(
    live: tuple[ExecutionClass, ...], prelaunch: tuple[ExecutionClass, ...]
) -> tuple[ExecutionClass, ...]:
    """`S_live ∩ S_P`, ordered canonically so the stored JSON array is deterministic."""
    both = set(live) & set(prelaunch)
    return tuple(sorted(both, key=lambda c: c.value))


def container_name_for(execution_id: str) -> str:
    return f"cs-exec-{execution_id}"


def real_slot_shape_reasons(slots: object) -> tuple[str, ...]:
    """Named reasons why the recorded slots of a `real` request are not a shape the builder emits.

    Pure and total: it selects the container by kind (never by position), never raises on a
    malformed value and returns no reason only for exactly one clean `scanner_container`
    (ADR-020 §34). It judges the container's own fields; the network, entries, receipt and host
    stay with the broker and the real fence layers.
    """
    if not isinstance(slots, (tuple, list)) or not slots:
        return (R_REAL_SLOTS_MALFORMED,)
    if not all(isinstance(slot, Mapping) and isinstance(slot.get("kind"), str) for slot in slots):
        return (R_REAL_SLOTS_MALFORMED,)
    kinds = [str(slot["kind"]) for slot in slots]
    reasons: list[str] = []
    if "sidecar_container" in kinds:
        reasons.append(R_REAL_SIDECAR_UNSUPPORTED)
    if any(k not in REAL_SLOT_KINDS and k != "sidecar_container" for k in kinds):
        reasons.append(R_REAL_SLOT_KIND_UNKNOWN)
    containers = [slot for slot in slots if slot["kind"] == "scanner_container"]
    if not containers:
        reasons.append(R_REAL_CONTAINER_MISSING)
    elif len(containers) > 1:
        reasons.append(R_REAL_CONTAINER_AMBIGUOUS)
    else:
        container = containers[0]
        if container.get("privileged") is not False:
            reasons.append(R_REAL_SLOT_PRIVILEGED)
        cap_add = container.get("cap_add")
        if not isinstance(cap_add, (tuple, list)) or cap_add:
            reasons.append(R_REAL_SLOT_CAPABILITIES)
        if container.get("read_only_root") is not True:
            reasons.append(R_REAL_SLOT_ROOTFS_WRITABLE)
        mounts = container.get("mounts")
        if not isinstance(mounts, (tuple, list)):
            reasons.append(R_REAL_SLOT_MOUNT_INVALID)
        else:
            seen: list[object] = []
            for mount in mounts:
                handle = mount.get("handle") if isinstance(mount, Mapping) else None
                mode = mount.get("mode") if isinstance(mount, Mapping) else None
                if (
                    not isinstance(handle, str)
                    or REAL_MOUNT_MODES.get(handle) != mode
                    or handle in seen
                ):
                    reasons.append(R_REAL_SLOT_MOUNT_INVALID)
                    break
                seen.append(handle)
    return tuple(dict.fromkeys(reasons))


def evaluate_fence(facts: FenceFacts) -> FenceEvaluation:
    """Repeat live authorization in full and compute the narrowed, non-widening facts."""
    stage = LaunchStage.FENCE
    reasons: list[str] = []
    required = {
        "prelaunch": facts.prelaunch,
        "stored_request_sha256": facts.stored_request_sha256,
        "stored_request": facts.stored_request,
        "execution_status": facts.execution_status,
        "persisted_class": facts.persisted_class,
        "registry_class": facts.registry_class,
        "execution_network_mode": facts.execution_network_mode,
        "execution_adapter_id": facts.execution_adapter_id,
        "execution_adapter_version": facts.execution_adapter_version,
        "authority_live_boot_ns": facts.authority_live_boot_ns,
        "engagement_permitted_classes": facts.engagement_permitted_classes,
        "stop_latched": facts.stop_latched,
        "cancellation_requested": facts.cancellation_requested,
        "run_binding_ok": facts.run_binding_ok,
        "snapshot_valid": facts.snapshot_valid,
        "current_deployment_fingerprint": facts.current_deployment_fingerprint,
        "current_controls_manifest_hash": facts.current_controls_manifest_hash,
        "current_boot_id": facts.current_boot_id,
        "receipt_present": facts.receipt_present,
        "now_boot_ns": facts.now_boot_ns,
    }
    for name, value in required.items():
        if value is None:
            reasons.append(_missing(name))
    prior = facts.prelaunch
    request = facts.stored_request
    if reasons or prior is None or request is None:
        return FenceEvaluation(_deny(stage, reasons))
    assert facts.persisted_class is not None and facts.registry_class is not None  # noqa: S101
    assert facts.authority_live_boot_ns is not None and facts.now_boot_ns is not None  # noqa: S101
    assert facts.engagement_permitted_classes is not None  # noqa: S101

    narrowed_authority = narrow_authority(
        prior.authority_valid_until_boot_ns, facts.authority_live_boot_ns
    )
    narrowed_classes = narrow_classes(facts.engagement_permitted_classes, prior.permitted_classes)
    base = {
        "authority_valid_until_boot_ns": narrowed_authority,
        "permitted_classes": narrowed_classes,
    }

    def denied() -> FenceEvaluation:
        return FenceEvaluation(_deny(stage, reasons), **base)  # type: ignore[arg-type]

    if prior.stage != LaunchStage.PRELAUNCH.value or prior.outcome != (
        LaunchOutcome.PROVISION_AUTHORIZED.value
    ):
        reasons.append(R_PRELAUNCH_MISSING)

    # The request that was authorized is the request on record, byte for byte.
    if (
        facts.stored_request_sha256 != prior.request_hash
        or request.request_hash != prior.request_hash
        or request.envelope_hash != prior.envelope_hash
        or request.resource_requirements_hash != prior.resource_requirements_hash
    ):
        reasons.append(R_REQUEST_ARTIFACT)

    # Class: registry == persisted == prelaunch; eligible, and permitted after narrowing.
    if not (
        facts.persisted_class is facts.registry_class is prior.execution_class
        and request.execution_class is prior.execution_class
    ):
        reasons.append(R_CLASS_MISMATCH)
    reasons.extend(
        creation_denial_reasons(
            prior.execution_class,
            narrowed_classes,
            adapter=(prior.adapter_id, prior.adapter_version),
        )
    )
    if prior.execution_class is ExecutionClass.REAL:
        if not real_controls_satisfied():
            reasons.append(R_CONTROLS_UNMET)
    if prior.execution_class is ExecutionClass.SIMULATION:
        if prior.network_mode is not RecordedNetworkMode.NONE:
            reasons.append(R_NETWORK_NOT_NONE)
        if prior.hostname_scope_basis != HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK.value:
            reasons.append(R_BASIS_INVALID)
        if facts.receipt_present:
            reasons.append(R_RECEIPT_UNEXPECTED)

    # Frozen identity: the live execution row equals what prelaunch recorded.
    if not (
        facts.execution_network_mode is prior.network_mode
        and facts.execution_adapter_id == prior.adapter_id
        and facts.execution_adapter_version == prior.adapter_version
        and facts.execution_run_id == prior.run_id
        and request.run_id == prior.run_id
    ):
        reasons.append(R_IDENTITY_CHANGED)
    if (
        not facts.execution_runtime_kind
        or not facts.execution_daemon_id
        or facts.execution_runtime_kind != prior.runtime_kind
        or facts.execution_daemon_id != prior.daemon_id
    ):
        reasons.append(R_RUNTIME_IDENTITY)
    if (
        facts.current_deployment_fingerprint != prior.deployment_fingerprint
        or facts.current_controls_manifest_hash != prior.controls_manifest_hash
    ):
        reasons.append(R_DEPLOYMENT_CHANGED)
    if facts.current_boot_id != prior.boot_id:
        reasons.append(R_BOOT_CHANGED)

    # Live checks, never delegated to the prelaunch row.
    if facts.execution_status != "preparing":
        reasons.append(R_NOT_PREPARING)
    if facts.stop_latched:
        reasons.append(R_STOP_LATCHED)
    if facts.cancellation_requested:
        reasons.append(R_CANCELLED)
    if facts.run_binding_ok is not True:
        reasons.append(R_RUN_BINDING)
    if facts.snapshot_valid is not True or not prior.policy_snapshot_id:
        reasons.append(R_SNAPSHOT_INVALID)

    # Time: the deadline is fixed at prelaunch; only the authority can shorten it.
    effective = min(prior.lifetime_deadline_boot_ns, narrowed_authority)
    if prior.pins_valid_until_boot_ns is not None:
        effective = min(effective, prior.pins_valid_until_boot_ns)
    remaining = effective - facts.now_boot_ns
    if remaining <= 0:
        reasons.append(R_NO_AUTHORITY if narrowed_authority <= facts.now_boot_ns else R_NO_TIME)
    elif prior.execution_class is ExecutionClass.REAL and remaining < MIN_REAL_RUNTIME_NS:
        reasons.append(R_NO_TIME)

    if reasons:
        return denied()

    if request.execution_class is ExecutionClass.REAL:
        # ADR-020 §34: a real request records the broker's slots and no per-slot timeout, so the
        # simulation derivation below does not apply. Validate the shape by kind, then derive the
        # timeout from the remaining time exactly as `derive_real_final_spec` does.
        reasons.extend(real_slot_shape_reasons(request.resource_requirements))
        if reasons:
            return denied()
        real_timeout = max(1, remaining // 1_000_000_000)
        return FenceEvaluation(
            LaunchEvaluation(stage, LaunchOutcome.LAUNCH_PERMITTED, ()),
            authority_valid_until_boot_ns=narrowed_authority,
            permitted_classes=narrowed_classes,
            effective_deadline_boot_ns=effective,
            container_timeout_seconds=real_timeout,
            final_spec=FinalLaunchSpec(
                request_hash=request.request_hash,
                envelope_hash=request.envelope_hash,
                execution_id=request.execution_id,
                execution_class=request.execution_class,
                adapter_id=request.adapter_id,
                adapter_version=request.adapter_version,
                network_mode=request.network_mode,
                runtime_kind=request.runtime_kind,
                daemon_id=request.daemon_id,
                boot_id=request.boot_id,
                container_name=container_name_for(request.execution_id),
                mounts=(),
                entries=(),
                timeout_seconds=real_timeout,
                effective_deadline_boot_ns=effective,
            ),
        )

    # Derive the final specification from the request and check it adds nothing.
    request_slot_timeout = int(request.resource_requirements[0]["timeout_seconds"])
    remaining_seconds = max(1, remaining // 1_000_000_000)
    timeout = min(request_slot_timeout, remaining_seconds)
    spec = FinalLaunchSpec(
        request_hash=request.request_hash,
        envelope_hash=request.envelope_hash,
        execution_id=request.execution_id,
        execution_class=request.execution_class,
        adapter_id=request.adapter_id,
        adapter_version=request.adapter_version,
        network_mode=request.network_mode,
        runtime_kind=request.runtime_kind,
        daemon_id=request.daemon_id,
        boot_id=request.boot_id,
        container_name=container_name_for(request.execution_id),
        mounts=(),
        entries=(),
        timeout_seconds=timeout,
        effective_deadline_boot_ns=effective,
    )
    slots = request.resource_requirements
    if (
        len(slots) != 1
        or slots[0].get("kind") != "scanner_container"
        or slots[0].get("network") != "none"
        or slots[0].get("mounts")
        or slots[0].get("privileged")
        or slots[0].get("capabilities")
        or spec.timeout_seconds > request_slot_timeout
    ):
        reasons.append(R_SPEC_WIDENS)
        return denied()
    return FenceEvaluation(
        LaunchEvaluation(stage, LaunchOutcome.LAUNCH_PERMITTED, ()),
        authority_valid_until_boot_ns=narrowed_authority,
        permitted_classes=narrowed_classes,
        effective_deadline_boot_ns=effective,
        container_timeout_seconds=timeout,
        final_spec=spec,
    )


def fence_row_not_wider(prelaunch: Mapping[str, Any], fence: Mapping[str, Any]) -> bool:
    """The non-widening table of ADR-020 section 8.2.1 over *stored* column values.

    Mirrors trigger `trg_launch_decisions_fence_not_wider_insert` exactly (a property test
    requires identical accept/reject results). Pure: it sees only the two rows, never live
    state, so passing it is not authorization.
    """
    equal_fields = (
        "execution_id",
        "assessment_id",
        "engagement_id",
        "target_id",
        "run_id",
        "execution_class",
        "adapter_id",
        "adapter_version",
        "network_mode",
        "runtime_kind",
        "daemon_id",
        "deployment_fingerprint",
        "controls_manifest_hash",
        "boot_id",
        "policy_snapshot_id",
        "pinned_target_set_hash",
        "pins_valid_until_boot_ns",
        "lifetime_deadline_boot_ns",
        "hostname_scope_basis",
        "provision_request_hash",
        "envelope_hash",
        "resource_requirements_hash",
    )
    if prelaunch.get("stage") != "prelaunch" or prelaunch.get("outcome") != "provision_authorized":
        return False
    if fence.get("provision_decision_id") != prelaunch.get("id"):
        return False
    if any(fence.get(name) != prelaunch.get(name) for name in equal_fields):
        return False
    if fence["authority_valid_until_boot_ns"] > prelaunch["authority_valid_until_boot_ns"]:
        return False
    narrowed = json.loads(fence["engagement_permitted_classes_json"])
    allowed = json.loads(prelaunch["engagement_permitted_classes_json"])
    return all(c in allowed for c in narrowed) and fence["execution_class"] in narrowed
