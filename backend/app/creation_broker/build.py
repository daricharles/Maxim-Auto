"""Turning declared slots into daemon requests, and reading created objects back (ADR-020 §7.2.3).

Pure functions over data. The create bodies are built only from the broker's own configuration and
the already-validated slots; the verifiers recompute everything from ``inspect`` output, so a
widened privilege, mount, capability, attachment, runtime, profile or network changes the result.
Nothing here talks to the daemon.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.creation_broker.canonical import sha256_hex
from app.creation_broker.policy import network_name
from app.creation_broker.records import ContainerSlot, NetworkSlot, ProvisionRequest

LABEL_INSTALLATION = "cybersentinel.installation_id"
LABEL_EXECUTION = "cybersentinel.execution_id"
LABEL_SLOT = "cybersentinel.slot_id"
LABEL_REQUEST = "cybersentinel.request_hash"
# The reaper deletes only resources carrying these (ADR-017 §3); they must equal reaper.models.
LABEL_OWNER = "cybersentinel.owner"
LABEL_RUNTIME = "cybersentinel.runtime_kind"
OWNER_BROKER = "creation-broker"
APPARMOR_ANNOTATION = "io.cybersentinel.apparmor-profile"
ICC_OPTION = "com.docker.network.bridge.enable_icc"
_NS = 1_000_000


@dataclass(frozen=True)
class BuildConfig:
    """From root-owned configuration, never from a request."""

    installation_id: str
    runtime_name: str  # "cs-runc"
    apparmor_by_profile: Mapping[str, str]  # security_profile -> AppArmor profile name
    entrypoints: Mapping[str, tuple[str, ...]]  # entrypoint_id -> argv
    mount_paths: Mapping[str, str]  # handle -> absolute host path
    # handles whose source is ``<path>/<execution_id>`` (reaper-created per-execution directories)
    per_execution: frozenset[str] = frozenset()


def mount_source(cfg: BuildConfig, request: ProvisionRequest, handle: str) -> str:
    base = cfg.mount_paths[handle]
    return f"{base}/{request.execution_id}" if handle in cfg.per_execution else base


def labels_for(
    cfg: BuildConfig, request: ProvisionRequest, slot_id: str, *, kind: str
) -> dict[str, str]:
    return {
        LABEL_INSTALLATION: cfg.installation_id,
        LABEL_EXECUTION: request.execution_id,
        LABEL_SLOT: slot_id,
        LABEL_REQUEST: request.request_hash(),
        LABEL_OWNER: OWNER_BROKER,
        LABEL_RUNTIME: request.runtime_kind,
        "cybersentinel.kind": kind,
    }


def labels_digest(labels: Mapping[str, str]) -> str:
    return sha256_hex({k: v for k, v in sorted(labels.items()) if k.startswith("cybersentinel.")})


def network_body(cfg: BuildConfig, request: ProvisionRequest, slot: NetworkSlot) -> dict[str, Any]:
    return {
        "Name": network_name(request.execution_id),
        "Driver": "bridge",
        "Internal": True,
        "EnableIPv6": False,
        "Attachable": False,
        "CheckDuplicate": True,
        "Options": {ICC_OPTION: "false"},
        "Labels": labels_for(cfg, request, slot.slot_id, kind="network"),
    }


def container_body(
    cfg: BuildConfig,
    request: ProvisionRequest,
    slot: ContainerSlot,
    networks: Mapping[str, str],  # network slot id -> network name
) -> dict[str, Any]:
    attached = [networks[n] for n in slot.network_slot_ids]
    host: dict[str, Any] = {
        "Runtime": cfg.runtime_name,
        "Annotations": {APPARMOR_ANNOTATION: cfg.apparmor_by_profile[slot.security_profile]},
        "CapDrop": ["ALL"],
        "Privileged": False,
        "ReadonlyRootfs": slot.read_only_root,
        "SecurityOpt": ["no-new-privileges"],
        "NetworkMode": attached[0] if attached else "none",
        "NanoCpus": slot.cpu_millis * _NS,
        "Memory": slot.memory_bytes,
        "PidsLimit": slot.pids,
        "AutoRemove": False,
        "RestartPolicy": {"Name": "no"},
        "Mounts": [
            {
                "Type": "bind",
                "Source": mount_source(cfg, request, m.handle),
                "Target": f"/mnt/{m.handle}",
                "ReadOnly": m.mode == "ro",
                "BindOptions": {"CreateMountpoint": False},
            }
            for m in slot.mounts
        ],
    }
    body: dict[str, Any] = {
        "Image": slot.image_digest,
        "User": slot.user,
        "Entrypoint": list(cfg.entrypoints[slot.entrypoint_id]),
        "Cmd": list(slot.args),
        "Env": [f"{k}={v}" for k, v in sorted(slot.env.items())],
        "Labels": labels_for(cfg, request, slot.slot_id, kind=slot.kind),
        "HostConfig": host,
        "NetworkDisabled": False,
    }
    if attached:
        body["NetworkingConfig"] = {"EndpointsConfig": {attached[0]: {}}}
    return body


def _names(env: Any) -> set[str]:
    return {str(e).split("=", 1)[0] for e in (env or [])}


# -- reading back ---------------------------------------------------------------------------------


def container_findings(
    cfg: BuildConfig,
    request: ProvisionRequest,
    slot: ContainerSlot,
    networks: Mapping[str, str],  # network slot id -> network name
    doc: Mapping[str, Any],
    image: Mapping[str, Any],
) -> list[str]:
    """Every way ``doc`` differs from what ``slot`` allows. Empty means it matches."""
    out: list[str] = []
    host = doc.get("HostConfig") or {}
    conf = doc.get("Config") or {}
    state = doc.get("State") or {}

    def need(ok: bool, code: str) -> None:
        if not ok:
            out.append(code)

    need(state.get("Status") == "created", "not_in_created_state")
    need(doc.get("Image") == slot.image_digest, "image_mismatch")
    need(conf.get("User") == slot.user, "user_mismatch")
    need(host.get("Runtime") == cfg.runtime_name, "runtime_mismatch")
    ann = host.get("Annotations") or {}
    need(
        ann == {APPARMOR_ANNOTATION: cfg.apparmor_by_profile.get(slot.security_profile, "?")},
        "apparmor_annotation_mismatch",
    )
    need(sorted(host.get("CapDrop") or []) == ["ALL"], "caps_not_dropped")
    need(not host.get("CapAdd"), "capability_added")
    need(host.get("Privileged") is False, "privileged")
    need(host.get("ReadonlyRootfs") is slot.read_only_root, "root_filesystem_mismatch")
    secopt = host.get("SecurityOpt") or []
    need("no-new-privileges" in secopt or "no-new-privileges:true" in secopt, "new_privileges")
    need(not any("unconfined" in str(o) for o in secopt), "unconfined_security_option")
    for key in ("PidMode", "IpcMode", "UsernsMode", "UTSMode", "CgroupnsMode"):
        need(host.get(key) in ("", None, "private", "none"), f"{key.lower()}_shared")
    for key in ("Devices", "DeviceRequests", "Binds", "VolumesFrom", "Links", "ExtraHosts", "Dns"):
        need(not host.get(key), f"{key.lower()}_present")
    need(not host.get("PortBindings"), "ports_published")
    need(not host.get("Sysctls") and not host.get("Tmpfs"), "sysctl_or_tmpfs_present")
    need(not host.get("CgroupParent"), "cgroup_parent_set")
    need(not host.get("AutoRemove"), "auto_remove_set")
    need((host.get("RestartPolicy") or {}).get("Name") in ("no", "", None), "restart_policy_set")
    need(
        [host.get("NanoCpus"), host.get("Memory"), host.get("PidsLimit")]
        == [slot.cpu_millis * _NS, slot.memory_bytes, slot.pids],
        "limits_mismatch",
    )
    need(conf.get("Entrypoint") == list(cfg.entrypoints[slot.entrypoint_id]), "entrypoint_mismatch")
    need((conf.get("Cmd") or []) == list(slot.args), "args_mismatch")

    expected_labels = labels_for(cfg, request, slot.slot_id, kind=slot.kind)
    seen = {k: v for k, v in (conf.get("Labels") or {}).items() if k.startswith("cybersentinel.")}
    need(seen == expected_labels, "labels_mismatch")

    declared_env = {k: v for k, v in slot.env.items()}
    env = {
        str(e).split("=", 1)[0]: str(e).split("=", 1)[1] for e in conf.get("Env") or [] if "=" in e
    }
    base = _names((image.get("Config") or {}).get("Env"))
    need(all(env.get(k) == v for k, v in declared_env.items()), "env_declared_missing")
    need(set(env) - base - set(declared_env) == set(), "env_extra")

    want_mounts = sorted(
        (mount_source(cfg, request, m.handle), f"/mnt/{m.handle}", m.mode == "ro")
        for m in slot.mounts
    )
    got_mounts: list[tuple[str, str, bool]] = []
    bad_mount = False
    for m in doc.get("Mounts") or []:
        if m.get("Type") != "bind":
            bad_mount = True
        else:
            got_mounts.append((str(m.get("Source")), str(m.get("Destination")), not m.get("RW")))
    need(not bad_mount and sorted(got_mounts) == want_mounts, "mounts_mismatch")

    want_nets = sorted(networks[n] for n in slot.network_slot_ids)
    nets = sorted((doc.get("NetworkSettings") or {}).get("Networks") or {})
    need(nets == (want_nets or ["none"]), "attachments_mismatch")
    need(
        host.get("NetworkMode") == (want_nets[0] if want_nets else "none"), "network_mode_mismatch"
    )
    return out


def network_findings(
    cfg: BuildConfig, request: ProvisionRequest, slot: NetworkSlot, doc: Mapping[str, Any]
) -> list[str]:
    out: list[str] = []

    def need(ok: bool, code: str) -> None:
        if not ok:
            out.append(code)

    need(doc.get("Name") == network_name(request.execution_id), "network_name_mismatch")
    need(doc.get("Internal") is True, "network_not_internal")
    need(doc.get("Driver") == "bridge", "network_driver_mismatch")
    need(not doc.get("EnableIPv6"), "network_ipv6")
    need(not doc.get("Attachable") and not doc.get("Ingress"), "network_attachable")
    need(
        not doc.get("ConfigOnly") and not doc.get("ConfigFrom", {}).get("Network"), "network_config"
    )
    need((doc.get("Options") or {}).get(ICC_OPTION) == "false", "network_icc")
    seen = {k: v for k, v in (doc.get("Labels") or {}).items() if k.startswith("cybersentinel.")}
    need(seen == labels_for(cfg, request, slot.slot_id, kind="network"), "labels_mismatch")
    return out


def container_name(request: ProvisionRequest, slot: ContainerSlot) -> str:
    """The daemon-side name of a container slot (also declared to the reaper as an intent)."""
    stem = slot.kind.split("_")[0]
    return f"cs-{stem}-{request.execution_id}-{slot.slot_id}".replace("_", "-")[:100]
