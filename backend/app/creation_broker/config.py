"""Root-owned creation-broker configuration (ADR-020 §6.5 items 2, 4, 5, 7). Validated at startup.

Everything the broker trusts about a request comes from here, never from the request: the pinned
backend key, the closed policy (images, profiles, entrypoints, mounts, limits), the daemon id, and
the class gate ``real_enabled`` (false by default, so a broker built from an empty policy refuses
everything). A single unknown key, a wrong type or an unsafe file refuses to start.
"""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.creation_broker.broker import BrokerConfig
from app.creation_broker.build import BuildConfig
from app.creation_broker.policy import BrokerPolicy
from app.creation_broker.records import DIGEST, HEX64, UUID_RE
from app.phase_switch.nft import MatchKey

_MAX = 128 * 1024
_REQUIRED = {
    "installation_id", "backend_uid", "daemon_id", "daemon_socket", "api_version", "phase_socket",
    "state_dir", "k1_pin", "k4_pin", "k2", "nft_match",
}  # fmt: skip
_OPTIONAL = {
    "runtime_path", "real_enabled", "controls_hash", "max_lifetime_seconds", "max_containers",
    "approved_images", "security_profiles", "entrypoints", "env_allowlist", "mount_handles",
    "output_handles", "permission_profiles", "max_cpu_millis", "max_memory_bytes", "max_pids",
    "reaper_socket", "k3_pin", "deployment_fingerprint", "per_execution_mounts", "host_class_path",
}  # fmt: skip
_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
_PROFILE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class K2Source:
    kind: str  # "credential" | "file"
    value: str  # credential name, or absolute path


@dataclass(frozen=True)
class ServiceConfig:
    core: BrokerConfig
    daemon_socket: Path
    api_version: str
    phase_socket: Path
    state_dir: Path
    k1_pin: Path
    k4_pin: Path
    k2: K2Source
    nft_match: MatchKey
    reaper_socket: Path | None = None
    k3_pin: Path | None = None
    host_class_path: Path | None = None


def _need(ok: bool, why: str) -> None:
    if not ok:
        raise ConfigError(why)


def _int(doc: dict[str, Any], key: str, lo: int, hi: int, default: int) -> int:
    v = doc.get(key, default)
    _need(isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi, f"{key} is invalid")
    return int(v)


def _abs(v: Any, what: str) -> Path:
    _need(isinstance(v, str) and v.startswith("/") and "\x00" not in v, f"{what} must be absolute")
    return Path(v)


def _read(path: Path, root_uid: int) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ConfigError(f"configuration cannot be opened: {path.name}") from exc
    try:
        st = os.fstat(fd)
        _need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "configuration is not a regular file")
        _need(
            st.st_uid == root_uid and not st.st_mode & 0o022,
            "configuration must be root-owned and not writable by others",
        )
        raw = os.read(fd, _MAX + 1)
    finally:
        os.close(fd)
    _need(len(raw) <= _MAX, "configuration is too large")
    return raw


def load_config(path: Path, *, root_uid: int = 0) -> ServiceConfig:
    try:
        doc = json.loads(_read(path, root_uid))
    except ValueError as exc:
        raise ConfigError("configuration is not JSON") from exc
    _need(isinstance(doc, dict), "configuration is not an object")
    _need(_REQUIRED <= set(doc) and not set(doc) - _REQUIRED - _OPTIONAL, "missing or unknown keys")

    install = doc["installation_id"]
    _need(isinstance(install, str) and bool(UUID_RE.match(install)), "installation_id")
    backend_uid = _int(doc, "backend_uid", 1, 2**31 - 1, 0)
    daemon_id = doc["daemon_id"]
    _need(isinstance(daemon_id, str) and 0 < len(daemon_id) <= 128, "daemon_id")
    api = doc["api_version"]
    _need(
        isinstance(api, str) and bool(re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,3}", api)), "api_version"
    )
    runtime_path = doc.get("runtime_path", "/usr/local/sbin/cs-runc")
    _need(isinstance(runtime_path, str) and runtime_path.startswith("/"), "runtime_path")

    k2 = doc["k2"]
    _need(isinstance(k2, dict) and set(k2) == {"source", "value"}, "k2 must be {source, value}")
    _need(k2["source"] in ("credential", "file"), "k2.source")
    if k2["source"] == "credential":
        _need(
            isinstance(k2["value"], str)
            and bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", k2["value"])),
            "k2 credential name",
        )
    else:
        _abs(k2["value"], "k2 file")
    m = doc["nft_match"]
    _need(isinstance(m, dict) and set(m) == {"kind", "value"}, "nft_match must be {kind, value}")
    try:
        match = MatchKey(m["kind"], str(m["value"]))
    except (ValueError, TypeError) as exc:
        raise ConfigError("nft_match is invalid") from exc

    real = doc.get("real_enabled", False)
    _need(isinstance(real, bool), "real_enabled must be a boolean")
    controls = doc.get("controls_hash", "")
    _need(
        isinstance(controls, str) and (controls == "" or bool(HEX64.match(controls))),
        "controls_hash",
    )
    fingerprint = doc.get("deployment_fingerprint", "")
    _need(
        isinstance(fingerprint, str) and (fingerprint == "" or bool(HEX64.match(fingerprint))),
        "deployment_fingerprint must be 64 lowercase hex characters",
    )
    images = doc.get("approved_images", [])
    _need(
        isinstance(images, list) and all(isinstance(i, str) and DIGEST.match(i) for i in images),
        "approved_images must be sha256 digests",
    )
    profiles = doc.get("security_profiles", {})
    _need(
        isinstance(profiles, dict)
        and all(
            _NAME.match(k) and isinstance(v, str) and _PROFILE.match(v) for k, v in profiles.items()
        ),
        "security_profiles must map a name to an AppArmor profile",
    )
    entry = doc.get("entrypoints", {})
    _need(
        isinstance(entry, dict)
        and all(
            _NAME.match(k) and isinstance(v, list) and 0 < len(v) <= 16
            and all((isinstance(a, str) and a.startswith("/")) or isinstance(a, str) for a in v)
            and str(v[0]).startswith("/")
            for k, v in entry.items()
        ),
        "entrypoints must map an id to an absolute argv",
    )  # fmt: skip
    env = doc.get("env_allowlist", [])
    _need(
        isinstance(env, list)
        and all(isinstance(e, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", e) for e in env),
        "env_allowlist",
    )
    mounts_raw = doc.get("mount_handles", {})
    _need(isinstance(mounts_raw, dict), "mount_handles")
    mount_modes: dict[str, str] = {}
    mount_paths: dict[str, str] = {}
    for handle, spec in mounts_raw.items():
        _need(
            bool(_NAME.match(handle)) and isinstance(spec, dict) and set(spec) == {"mode", "path"}
            and spec["mode"] in ("ro", "rw"),
            "mount_handles entries are {mode, path}",
        )  # fmt: skip
        mount_modes[handle] = spec["mode"]
        mount_paths[handle] = str(_abs(spec["path"], "mount path"))
    outputs = doc.get("output_handles", [])
    _need(
        isinstance(outputs, list) and all(isinstance(o, str) and _NAME.match(o) for o in outputs),
        "output_handles",
    )
    perms = doc.get("permission_profiles", {})
    _need(
        isinstance(perms, dict)
        and all(
            bool(_NAME.match(k)) and isinstance(v, dict)
            and all(isinstance(a, str) and isinstance(b, str) for a, b in v.items())
            for k, v in perms.items()
        ),
        "permission_profiles",
    )  # fmt: skip

    policy = BrokerPolicy(
        real_enabled=real,
        controls_hash=controls,
        max_lifetime_ms=_int(doc, "max_lifetime_seconds", 1, 86_400, 3600) * 1000,
        max_containers=_int(doc, "max_containers", 0, 16, 0),
        approved_images=frozenset(images),
        security_profiles=frozenset(profiles),
        entrypoints=frozenset(entry),
        env_allowlist=frozenset(env),
        mount_handles=mount_modes,
        output_handles=frozenset(outputs),
        permission_profiles={k: dict(v) for k, v in perms.items()},
        max_cpu_millis=_int(doc, "max_cpu_millis", 0, 64_000, 0),
        max_memory_bytes=_int(doc, "max_memory_bytes", 0, 1 << 40, 0),
        max_pids=_int(doc, "max_pids", 0, 65_536, 0),
    )
    per_exec = doc.get("per_execution_mounts", [])
    _need(
        isinstance(per_exec, list)
        and len(set(per_exec)) == len(per_exec)
        and all(isinstance(h, str) and h in mount_paths for h in per_exec),
        "per_execution_mounts must name declared mount handles",
    )
    build = BuildConfig(
        installation_id=install,
        runtime_name="cs-runc",
        apparmor_by_profile=dict(profiles),
        entrypoints={k: tuple(v) for k, v in entry.items()},
        mount_paths=mount_paths,
        per_execution=frozenset(per_exec),
    )
    core = BrokerConfig(install, backend_uid, daemon_id, runtime_path, build, policy, fingerprint)
    has_reaper = "reaper_socket" in doc
    _need(has_reaper == ("k3_pin" in doc), "reaper_socket and k3_pin go together")
    return ServiceConfig(
        core=core,
        daemon_socket=_abs(doc["daemon_socket"], "daemon_socket"),
        api_version=api,
        phase_socket=_abs(doc["phase_socket"], "phase_socket"),
        state_dir=_abs(doc["state_dir"], "state_dir"),
        k1_pin=_abs(doc["k1_pin"], "k1_pin"),
        k4_pin=_abs(doc["k4_pin"], "k4_pin"),
        k2=K2Source(k2["source"], k2["value"]),
        nft_match=match,
        reaper_socket=_abs(doc["reaper_socket"], "reaper_socket")
        if "reaper_socket" in doc
        else None,
        k3_pin=_abs(doc["k3_pin"], "k3_pin") if "k3_pin" in doc else None,
        host_class_path=_abs(doc["host_class_path"], "host_class_path")
        if "host_class_path" in doc
        else None,
    )
