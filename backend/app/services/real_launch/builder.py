"""The real launch builder (ADR-020 §7.2.2, §6.5).

Input is a *declaration* (adapter capabilities plus validated context), never an
``AdapterExecutionPlan``: that carries host paths and secret-bearing environment,
which a real launch must not use. Output is two views of one request:

* the broker's closed ``ProvisionRequest`` (the artifact the broker validates), and
* the backend's ``launch_decision.ProvisionRequest`` (the artifact the prelaunch
  decision binds).

``requests_agree`` proves the two describe the same launch, so authorizing one can
never authorize something different from the other.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from pydantic import ValidationError

from app.creation_broker.canonical import canonical_bytes, sha256_hex
from app.creation_broker.policy import SECRET_NAME, SECRET_VALUE, network_name
from app.creation_broker.posix_acl import RT_PROTECTED_FILE_ACL_V1, RT_SOCKET_ACL_V1
from app.creation_broker.records import (
    ContainerSlot,
    EntrySlot,
    MountRef,
    NetworkSlot,
    OutputStagingSlot,
    ProvisionRecord,
    RuntimeDirSlot,
    Slot,
)
from app.creation_broker.records import ProvisionRequest as BrokerRequest
from app.creation_broker.signing import RecordSigner, SignedRecord
from app.domain.execution_adapters import AdapterCapabilities
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.domain.hostname_attestation import (
    AttestationExpectation,
    AttestationFact,
    attestation_reasons,
)
from app.domain.launch_decision import (
    MIN_REAL_RUNTIME_NS,
    HostnameScopeBasis,
)
from app.domain.launch_decision import ProvisionRequest as BackendRequest
from app.services.network_policy import ExecutionNetworkMode

T_PROV_MAX_NS = 60 * 1_000_000_000  # provisional (ADR-020 §6.6)
NS_PER_MS = 1_000_000
SCANNER_SECURITY_PROFILE = "scanner-v1"
OUTPUT_HANDLE = "output"
# The egress path of an ``internal_only`` run (ADR-020 §7.3, §22.12): a backend-created socket the
# scanner connects to and a protected file holding the proxy credential, both entries of the
# reaper-owned runtime directory, which the container sees read-only at ``/mnt/runtime``.
RUNTIME_HANDLE = "runtime"
EGRESS_SOCKET = "egress.sock"
EGRESS_AUTH = "egress.auth"
# The Tool LLM Broker path (ADR-020 §24.2): the same kind of pair and the same closed profiles.
LLM_SOCKET = "llm.sock"
LLM_AUTH = "llm.auth"
SOCKET_PROFILE_ID = "rt-socket-v1"
FILE_PROFILE_ID = "rt-file-v1"
# Literal closed policies; the broker compares them with its own table (``permission_profiles``).
SOCKET_POLICY = {"owner": "backend", "mode": "0620", "acl": RT_SOCKET_ACL_V1}
FILE_POLICY = {"owner": "backend", "mode": "0440", "acl": RT_PROTECTED_FILE_ACL_V1}
EMPTY_PINNED_SET_HASH = sha256_hex([])
MAX_ARGS = 128
MAX_ARG_LEN = 4096


# The broker records how targets were pinned; the backend records how hostnames are scoped.
# Only these pairs describe the same fact; anything else (including ``not_enforced``) is refused.
_BROKER_BASIS: dict[HostnameScopeBasis, str] = {
    HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK: "not_applicable_no_network",
    HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET: "ip_literal_only",
    HostnameScopeBasis.HTTP_HOST_HEADER: "resolved_pins",
    HostnameScopeBasis.TLS_INTERCEPT: "resolved_pins",
    HostnameScopeBasis.ATTESTED_DEDICATED_IP: "resolved_pins",
}


class RealRequestDenied(Exception):
    """The launch cannot be expressed safely; ``reason`` is a stable code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class EgressPins:
    """The one destination an egress-proxied run may reach: a pinned IPv4 literal and port."""

    ip: str
    port: int

    def set_hash(self) -> str:
        return sha256_hex([f"{self.ip}:{self.port}"])


@dataclass(frozen=True, slots=True)
class LlmGrant:
    """What an LLM-using run is granted (ADR-020 §24.2): a provider, a model and a budget.

    Chosen by the engagement and the planner, never by a tool or a model. It carries no credential;
    the lease is issued by the broker after the fence.
    """

    provider_id: str
    model: str
    max_requests: int = 50
    max_tokens: int = 100_000
    ttl_seconds: int = 900


@dataclass(frozen=True, slots=True)
class RealLaunchContext:
    execution_id: str
    assessment_id: str
    engagement_id: str
    target_id: str
    run_id: str | None
    image_digest: str | None
    entrypoint_id: str
    args: tuple[str, ...]
    env: Mapping[str, str]
    timeout_seconds: int
    daemon_id: str
    deployment_fingerprint: str
    controls_hash: str
    pinned_target_set_hash: str | None
    hostname_scope_basis: HostnameScopeBasis
    boot_id: str
    now_boot_ns: int
    lifetime_deadline_boot_ns: int
    request_id: str  # random 64-hex nonce chosen by the caller
    runtime_kind: str = "rootless"
    egress: EgressPins | None = (
        None  # ``internal_only`` only: reach the pinned target via the proxy
    )
    llm: LlmGrant | None = None  # an adapter that declares ``requires_llm_broker`` needs one
    # HTTPS to a hostname target (ADR-020 §7.7): refused unless Model B's attestation holds.
    https: bool = False
    hostnames: tuple[str, ...] = ()  # the hostnames the target is reached by
    attestation: AttestationFact | None = None  # read now by the caller, never by a tool
    now_wall: datetime | None = None  # UTC wall clock for the attestation window


@dataclass(frozen=True, slots=True)
class RealRequestBundle:
    backend_request: BackendRequest
    broker_request: BrokerRequest


def _check_capabilities(adapter: AdapterCapabilities, ctx: RealLaunchContext) -> None:
    if adapter.is_simulated:
        raise RealRequestDenied("adapter_simulated")
    if adapter.requires_source_mount_ro:
        raise RealRequestDenied("source_mount_unsupported")
    if adapter.requires_temporal_sidecar:
        raise RealRequestDenied("sidecar_unsupported")
    if adapter.requires_llm_broker and ctx.llm is None:
        raise RealRequestDenied("llm_grant_required")
    if ctx.llm is not None and not adapter.requires_llm_broker:
        raise RealRequestDenied("llm_not_declared")
    if adapter.network_mode is ExecutionNetworkMode.RESTRICTED_EGRESS:
        raise RealRequestDenied("restricted_egress_unsupported")
    if ctx.runtime_kind != "rootless":
        raise RealRequestDenied("runtime_kind_unsupported")
    if not ctx.image_digest or not ctx.image_digest.startswith("sha256:"):
        raise RealRequestDenied("image_digest_required")
    if not 1 <= ctx.timeout_seconds <= adapter.resource_limits.max_timeout_seconds:
        raise RealRequestDenied("timeout_invalid")


def _check_inputs(ctx: RealLaunchContext) -> None:
    if len(ctx.args) > MAX_ARGS or any(len(a) > MAX_ARG_LEN or "\x00" in a for a in ctx.args):
        raise RealRequestDenied("args_invalid")
    for name, value in ctx.env.items():
        if SECRET_NAME.search(name) or SECRET_VALUE.search(value):
            raise RealRequestDenied("env_secret_denied")
    for arg in ctx.args:
        if SECRET_VALUE.search(arg):
            raise RealRequestDenied("arg_secret_denied")
    if not (ctx.boot_id and ctx.daemon_id and ctx.entrypoint_id):
        raise RealRequestDenied("identity_incomplete")
    runway = ctx.lifetime_deadline_boot_ns - (ctx.now_boot_ns + T_PROV_MAX_NS)
    if runway < MIN_REAL_RUNTIME_NS:
        raise RealRequestDenied("no_time")


def _check_hostname_scope(ctx: RealLaunchContext) -> None:
    """HTTPS to a hostname needs Model B's attestation; Model A (TLS interception) is not built."""
    basis = ctx.hostname_scope_basis
    if basis is HostnameScopeBasis.TLS_INTERCEPT:
        raise RealRequestDenied("tls_intercept_unavailable")
    if basis is not HostnameScopeBasis.ATTESTED_DEDICATED_IP:
        if ctx.https and ctx.hostnames:
            raise RealRequestDenied("https_hostname_enforcement_unavailable")
        if ctx.attestation is not None:
            raise RealRequestDenied("attestation_not_required")
        return
    if not (ctx.https and ctx.hostnames) or ctx.egress is None:
        raise RealRequestDenied("attestation_not_applicable")
    if ctx.now_wall is None:
        raise RealRequestDenied("attestation_clock_missing")
    reasons = attestation_reasons(
        ctx.attestation,
        AttestationExpectation(ctx.engagement_id, (ctx.egress.ip,), ctx.hostnames),
        now=ctx.now_wall,
    )
    if reasons:
        raise RealRequestDenied(reasons[0])


def build_real_request(adapter: AdapterCapabilities, ctx: RealLaunchContext) -> RealRequestBundle:
    """Builds both views, or raises ``RealRequestDenied``. Never touches Docker or the host."""
    _check_capabilities(adapter, ctx)
    _check_inputs(ctx)
    _check_hostname_scope(ctx)

    limits = adapter.resource_limits
    network_mode = adapter.network_mode.value
    if network_mode not in ("none", "internal_only"):
        raise RealRequestDenied("network_mode_unsupported")
    if ctx.egress is not None:
        if network_mode != "internal_only":
            raise RealRequestDenied("egress_requires_internal_only")
        if ctx.pinned_target_set_hash != ctx.egress.set_hash():
            raise RealRequestDenied("egress_pin_mismatch")
    if network_mode == "none":
        if ctx.hostname_scope_basis is not HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK:
            raise RealRequestDenied("hostname_basis_invalid")
        pinned = ctx.pinned_target_set_hash or EMPTY_PINNED_SET_HASH
    else:
        if ctx.hostname_scope_basis not in _BROKER_BASIS or (
            ctx.hostname_scope_basis is HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK
        ):
            raise RealRequestDenied("hostname_basis_invalid")
        if not ctx.pinned_target_set_hash:
            raise RealRequestDenied("pinned_set_required")
        pinned = ctx.pinned_target_set_hash

    broker_mode: Literal["none", "internal_only"] = (
        "none" if network_mode == "none" else "internal_only"
    )
    try:
        net: tuple[NetworkSlot, ...] = ()
        # An egress run reaches its one target through the runtime-directory socket, so it needs no
        # interface at all (ADR-020 §22.13). Any other ``internal_only`` run keeps the internal net.
        if network_mode == "internal_only" and ctx.egress is None:
            net = (
                NetworkSlot(
                    slot_id="net",
                    mode="internal_only",
                    name=network_name(ctx.execution_id),
                    icc=False,
                ),
            )
        entries: tuple[EntrySlot, ...] = ()
        mounts: tuple[MountRef, ...] = (MountRef(handle=OUTPUT_HANDLE, mode="rw"),)
        if ctx.egress is not None:
            entries = (
                EntrySlot(
                    slot_id="egress",
                    name=EGRESS_SOCKET,
                    entry_kind="socket",
                    permission_profile_id=SOCKET_PROFILE_ID,
                    policy=dict(SOCKET_POLICY),
                ),
                EntrySlot(
                    slot_id="egressauth",
                    name=EGRESS_AUTH,
                    entry_kind="file",
                    permission_profile_id=FILE_PROFILE_ID,
                    policy=dict(FILE_POLICY),
                ),
            )
        if ctx.llm is not None:
            entries = (
                *entries,
                EntrySlot(
                    slot_id="llm",
                    name=LLM_SOCKET,
                    entry_kind="socket",
                    permission_profile_id=SOCKET_PROFILE_ID,
                    policy=dict(SOCKET_POLICY),
                ),
                EntrySlot(
                    slot_id="llmauth",
                    name=LLM_AUTH,
                    entry_kind="file",
                    permission_profile_id=FILE_PROFILE_ID,
                    policy=dict(FILE_POLICY),
                ),
            )
        if entries:  # one read-only runtime mount serves every entry
            mounts = (MountRef(handle=RUNTIME_HANDLE, mode="ro"), *mounts)
        container = ContainerSlot(
            kind="scanner_container",
            slot_id="scanner",
            role="scanner",
            image_digest=ctx.image_digest or "",
            user="65532:65532",
            cpu_millis=int(limits.cpu_quota * 1000),
            memory_bytes=limits.memory_mb << 20,
            pids=limits.pids_limit,
            security_profile=SCANNER_SECURITY_PROFILE,
            entrypoint_id=ctx.entrypoint_id,
            args=ctx.args,
            env=dict(ctx.env),
            mounts=mounts,
            network_slot_ids=tuple(n.slot_id for n in net),
        )
        slots: tuple[Slot, ...] = (
            RuntimeDirSlot(slot_id="rtdir"),
            *entries,
            *net,
            container,
            OutputStagingSlot(slot_id="output", handle_id=OUTPUT_HANDLE),
        )
        broker = BrokerRequest(
            execution_id=ctx.execution_id,
            assessment_id=ctx.assessment_id,
            engagement_id=ctx.engagement_id,
            target_id=ctx.target_id,
            run_id=ctx.run_id,
            request_id=ctx.request_id,
            execution_class="real",
            adapter_id=adapter.tool_id,
            adapter_version=adapter.tool_version,
            runtime_kind="rootless",
            daemon_id=ctx.daemon_id,
            deployment_fingerprint=ctx.deployment_fingerprint,
            controls_hash=ctx.controls_hash,
            pinned_target_set_hash=pinned,
            lifetime_deadline=ctx.lifetime_deadline_boot_ns // NS_PER_MS,
            t_prov_max_deadline=(ctx.now_boot_ns + T_PROV_MAX_NS) // NS_PER_MS,
            network_mode=broker_mode,
            hostname_scope_basis=_BROKER_BASIS[ctx.hostname_scope_basis],  # type: ignore[arg-type]
            boot_id=ctx.boot_id,
            slots=slots,
        )
    except ValidationError as exc:
        raise RealRequestDenied("request_invalid") from exc

    backend = BackendRequest(
        execution_id=ctx.execution_id,
        assessment_id=ctx.assessment_id,
        engagement_id=ctx.engagement_id,
        target_id=ctx.target_id,
        run_id=ctx.run_id,
        execution_class=ExecutionClass.REAL,
        adapter_id=adapter.tool_id,
        adapter_version=adapter.tool_version,
        network_mode=RecordedNetworkMode(network_mode),
        runtime_kind=ctx.runtime_kind,
        daemon_id=ctx.daemon_id,
        deployment_fingerprint=ctx.deployment_fingerprint,
        controls_manifest_hash=ctx.controls_hash,
        pinned_target_set_hash=pinned,
        lifetime_deadline_boot_ns=ctx.lifetime_deadline_boot_ns,
        hostname_scope_basis=ctx.hostname_scope_basis,
        boot_id=ctx.boot_id,
        resource_requirements=tuple(s.canonical() for s in slots),
    )
    bundle = RealRequestBundle(backend, broker)
    problems = requests_agree(bundle)
    if problems:
        raise RealRequestDenied(problems[0])
    return bundle


def requests_agree(bundle: RealRequestBundle) -> tuple[str, ...]:
    """Reasons the two views do not describe the same launch (empty when they do)."""
    b, k = bundle.backend_request, bundle.broker_request
    pairs: list[tuple[str, Any, Any]] = [
        ("execution_id", b.execution_id, k.execution_id),
        ("assessment_id", b.assessment_id, k.assessment_id),
        ("engagement_id", b.engagement_id, k.engagement_id),
        ("target_id", b.target_id, k.target_id),
        ("run_id", b.run_id, k.run_id),
        ("class", b.execution_class.value, k.execution_class),
        ("adapter_id", b.adapter_id, k.adapter_id),
        ("adapter_version", b.adapter_version, k.adapter_version),
        ("network_mode", b.network_mode.value, k.network_mode),
        ("runtime_kind", b.runtime_kind, k.runtime_kind),
        ("daemon_id", b.daemon_id, k.daemon_id),
        ("fingerprint", b.deployment_fingerprint, k.deployment_fingerprint),
        ("controls_hash", b.controls_manifest_hash, k.controls_hash),
        ("pinned_set", b.pinned_target_set_hash, k.pinned_target_set_hash),
        ("deadline", b.lifetime_deadline_boot_ns // NS_PER_MS, k.lifetime_deadline),
        ("hostname_basis", _BROKER_BASIS.get(b.hostname_scope_basis), k.hostname_scope_basis),
        ("boot_id", b.boot_id, k.boot_id),
        (
            "slots",
            canonical_bytes([dict(s) for s in b.resource_requirements]),
            canonical_bytes([s.canonical() for s in k.slots]),
        ),
    ]
    return tuple(f"request_mismatch_{name}" for name, left, right in pairs if left != right)


def make_provision_record(
    bundle: RealRequestBundle,
    *,
    prelaunch_decision_id: str,
    prelaunch_decision_hash: str,
    now_ms: int,
    nonce: str,
    validity_ms: int = 60_000,
) -> ProvisionRecord:
    """The provision record for exactly this bundle. Refuses a disagreeing bundle."""
    problems = requests_agree(bundle)
    if problems:
        raise RealRequestDenied(problems[0])
    k = bundle.broker_request
    expires = min(now_ms + validity_ms, k.lifetime_deadline)
    if expires <= now_ms:
        raise RealRequestDenied("no_time")
    return ProvisionRecord(
        execution_id=k.execution_id,
        execution_class="real",
        deployment_fingerprint=k.deployment_fingerprint,
        controls_hash=k.controls_hash,
        lifetime_deadline=k.lifetime_deadline,
        boot_id=k.boot_id,
        issued_at=now_ms,
        expires_at=expires,
        nonce=nonce,
        request_hash=k.request_hash(),
        prelaunch_decision_id=prelaunch_decision_id,
        prelaunch_decision_hash=prelaunch_decision_hash,
    )


def build_provision_record(
    signer: RecordSigner,
    bundle: RealRequestBundle,
    *,
    prelaunch_decision_id: str,
    prelaunch_decision_hash: str,
    now_ms: int,
    nonce: str,
    validity_ms: int = 60_000,
) -> SignedRecord:
    """Sign a provision record for exactly this bundle. Refuses a disagreeing bundle."""
    record = make_provision_record(
        bundle,
        prelaunch_decision_id=prelaunch_decision_id,
        prelaunch_decision_hash=prelaunch_decision_hash,
        now_ms=now_ms,
        nonce=nonce,
        validity_ms=validity_ms,
    )
    return signer.sign(record)
