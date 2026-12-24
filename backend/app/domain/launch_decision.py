"""Launch decisions: one pure evaluator and the canonical provision request (ADR-020 s6, s8).

Stage 3 scope: the **prelaunch** stage for **simulation** executions. `evaluate` is pure (no
I/O, deterministic). A required fact that is missing is a denial, never a skip. The fence
stage is not implemented here and denies (`stage_not_available`) so nothing can treat a
prelaunch verdict as launch authority.

A `provision_authorized` verdict is **not** permission to start. Only a persisted
`(fence, launch_permitted)` decision authorizes a start, and that arrives with the fence.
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


def evaluate(stage: LaunchStage, facts: PrelaunchFacts) -> LaunchEvaluation:
    """Pure verdict for one stage. Each stage can return only its own positive outcome."""
    if stage is not LaunchStage.PRELAUNCH:
        return _deny(stage, [R_STAGE_NOT_AVAILABLE])
    return _evaluate_prelaunch(facts)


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
        creation_denial_reasons(request.execution_class, facts.engagement_permitted_classes)
    )
    if request.execution_class is ExecutionClass.REAL:
        # A real launch needs every control satisfied and a real builder (not in this stage).
        reasons.append(R_REAL_NOT_SUPPORTED)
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
