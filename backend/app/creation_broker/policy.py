"""The broker's own closed policy (ADR-020 §6.5 items 4, 5, 7).

Built from root-owned configuration in the real deployment; nothing here is
read from a request. Defaults deny: ``real_enabled`` is False, so a broker
constructed without explicit configuration accepts nothing.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from app.creation_broker.records import (
    ContainerSlot,
    EntrySlot,
    NetworkSlot,
    OutputStagingSlot,
    ProvisionRequest,
)

# Names and values that must never reach a container environment.
SECRET_NAME = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|credential|private[_-]?key|cookie|auth)",
    re.IGNORECASE,
)
SECRET_VALUE = re.compile(
    r"(-----BEGIN [A-Z ]*PRIVATE KEY-----|\bsk-[A-Za-z0-9_-]{16,}|\bAKIA[0-9A-Z]{16}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{20,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)",
)
MAX_ENV_VALUE = 1024
MAX_ARG = 4096
MAX_ARGS = 128
# The runtime directory handle an egress-only run mounts read-only (ADR-020 §7.3, §22.13).
EGRESS_RUNTIME_HANDLE = "runtime"
# The only runtime-directory entries a request may declare, and the kind each must be (ADR-020
# §24.2). Code-owned, never configuration: the AppArmor profile names the same four files.
RUNTIME_ENTRY_KINDS: Mapping[str, str] = MappingProxyType(
    {
        "egress.sock": "socket",
        "egress.auth": "file",
        "llm.sock": "socket",
        "llm.auth": "file",
    }
)


@dataclass(frozen=True)
class BrokerPolicy:
    real_enabled: bool = False
    controls_hash: str = ""
    max_lifetime_ms: int = 0
    max_containers: int = 0
    user: str = "65532:65532"
    approved_images: frozenset[str] = frozenset()
    security_profiles: frozenset[str] = frozenset()
    entrypoints: frozenset[str] = frozenset()
    env_allowlist: frozenset[str] = frozenset()
    # handle -> mode the broker allows for that handle.
    mount_handles: Mapping[str, str] = field(default_factory=dict)
    output_handles: frozenset[str] = frozenset()
    # profile id -> literal policy (§7.8.3); the declared policy must equal it.
    permission_profiles: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    max_cpu_millis: int = 0
    max_memory_bytes: int = 0
    max_pids: int = 0
    # ADR-020 §25: no `real` run may carry a sidecar container. Code-owned and deliberately not a
    # configuration key (``config.py`` rejects unknown keys), so no deployment file can enable it.
    allow_sidecars: bool = False
    provision_validity_ms: int = 60_000
    launch_validity_ms: int = 30_000
    clock_skew_ms: int = 2_000


def network_name(execution_id: str) -> str:
    return f"cs-net-{execution_id}"


def _env_reason(env: Mapping[str, str], policy: BrokerPolicy) -> str | None:
    for name, value in env.items():
        if name not in policy.env_allowlist:
            return "env_not_allowed"
        if SECRET_NAME.search(name) or SECRET_VALUE.search(value):
            return "env_secret_denied"
        if len(value) > MAX_ENV_VALUE or "\x00" in value:
            return "env_value_invalid"
    return None


def _container_reason(
    slot: ContainerSlot, policy: BrokerPolicy, network_ids: set[str]
) -> str | None:
    if slot.privileged:
        return "privileged_denied"
    if slot.cap_add:
        return "capability_added"
    if not slot.read_only_root:
        return "root_filesystem_writable"
    if slot.user != policy.user:
        return "user_not_allowed"
    if slot.image_digest not in policy.approved_images:
        return "image_not_approved"
    if slot.security_profile not in policy.security_profiles:
        return "security_profile_not_allowed"
    if slot.entrypoint_id not in policy.entrypoints:
        return "entrypoint_not_allowed"
    if len(slot.args) > MAX_ARGS or any(len(a) > MAX_ARG or "\x00" in a for a in slot.args):
        return "args_invalid"
    if (
        slot.cpu_millis > policy.max_cpu_millis
        or slot.memory_bytes > policy.max_memory_bytes
        or slot.pids > policy.max_pids
    ):
        return "resource_limit_exceeded"
    env = _env_reason(slot.env, policy)
    if env:
        return env
    for mount in slot.mounts:
        allowed = policy.mount_handles.get(mount.handle)
        if allowed is None or (mount.mode == "rw" and allowed != "rw"):
            return "mount_not_allowed"
    for ref in slot.network_slot_ids:
        if ref not in network_ids:
            return "network_reference_unknown"
    return None


def _egress_only_shape(containers: list[ContainerSlot], request: ProvisionRequest) -> bool:
    """True when ``internal_only`` without a network slot is the one accepted shape (§22.13).

    The run reaches its target only through a backend-hosted socket in the runtime directory: the
    request declares a socket entry, every container is the scanner (no sidecar needs a network),
    none is attached to a network, and each mounts the runtime directory read-only.
    """
    if not any(isinstance(s, EntrySlot) and s.entry_kind == "socket" for s in request.slots):
        return False
    return all(
        c.kind == "scanner_container"
        and not c.network_slot_ids
        and any(m.handle == EGRESS_RUNTIME_HANDLE and m.mode == "ro" for m in c.mounts)
        for c in containers
    )


def _entry_reason(request: ProvisionRequest, containers: list[ContainerSlot]) -> str | None:
    """Fixed names and kinds; the LLM pair only together and only with the runtime mounted ro."""
    entries = [s for s in request.slots if isinstance(s, EntrySlot)]
    names = [e.name for e in entries]
    if len(set(names)) != len(names):
        return "entry_name_duplicate"
    if any(RUNTIME_ENTRY_KINDS.get(e.name) != e.entry_kind for e in entries):
        return "entry_name_not_allowed"
    if ("llm.sock" in names) != ("llm.auth" in names):
        return "llm_entries_incomplete"
    if "llm.sock" in names and not all(
        any(m.handle == EGRESS_RUNTIME_HANDLE and m.mode == "ro" for m in c.mounts)
        for c in containers
        if c.kind == "scanner_container"
    ):
        return "llm_without_runtime_mount"
    return None


def slot_policy_reason(request: ProvisionRequest, policy: BrokerPolicy) -> str | None:
    """First reason a request's slots exceed the broker's policy, or None."""
    networks = [s for s in request.slots if isinstance(s, NetworkSlot)]
    containers = [s for s in request.slots if isinstance(s, ContainerSlot)]
    if len(containers) > policy.max_containers or not any(
        c.kind == "scanner_container" for c in containers
    ):
        return "container_count_invalid"
    network_ids = {n.slot_id for n in networks}
    for net in networks:
        if net.name != network_name(request.execution_id):
            return "network_name_invalid"
        if net.icc:
            return "network_icc_denied"
    declared_mode = "internal_only" if any(n.mode == "internal_only" for n in networks) else "none"
    egress_only = request.network_mode == "internal_only" and not networks
    if request.network_mode != declared_mode and not (
        egress_only and _egress_only_shape(containers, request)
    ):
        return "network_mode_mismatch"
    if request.network_mode == "none" and any(c.network_slot_ids for c in containers):
        return "network_attachment_with_mode_none"
    if not policy.allow_sidecars and any(c.kind == "sidecar_container" for c in containers):
        return "sidecar_denied"
    for container in containers:
        reason = _container_reason(container, policy, network_ids)
        if reason:
            return reason
    entry_reason = _entry_reason(request, containers)
    if entry_reason:
        return entry_reason
    for slot in request.slots:
        if isinstance(slot, EntrySlot):
            expected = policy.permission_profiles.get(slot.permission_profile_id)
            if expected is None or dict(expected) != dict(slot.policy):
                return "permission_profile_mismatch"
        elif isinstance(slot, OutputStagingSlot) and slot.handle_id not in policy.output_handles:
            return "output_handle_not_allowed"
    return None
