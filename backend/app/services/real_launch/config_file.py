"""Strict loader for the real-launch configuration file (ADR-020 §6, §20).

The file names sockets, key sources, pins and account ids. It carries no secret itself (K1 is a
systemd credential name or an owner-only key file path). It must be a regular, root-owned file
that no group or other can write, so the backend cannot rewrite its own launch configuration.
Unknown keys, wrong types, relative paths and a missing field all raise ``RealLaunchConfigError``;
there is no default for anything that grants capability.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

from app.core.transport import TransportMode
from app.services.real_launch.factory import (
    EntryGrantConfig,
    KeySource,
    RealLaunchConfig,
    RealLaunchConfigError,
)

MAX_BYTES = 16 * 1024
_TOP = {
    "broker_socket",
    "reaper_socket",
    "k1",
    "k2_pin",
    "daemon_id",
    "deployment_fingerprint",
    "expected_epoch",
    "host_class_path",
    "entry_grants",
}
_GRANTS = {
    "runtime_root",
    "reaper_uid",
    "daemon_uid",
    "runtime_account",
    "container_uid",
    "subuid_path",
    "content_dir",
}


def _read(path: Path, root_uid: int) -> bytes:
    if not path.is_absolute():
        raise RealLaunchConfigError("config path must be absolute")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise RealLaunchConfigError("config file is not readable") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise RealLaunchConfigError("config must be a regular file")
        if st.st_uid != root_uid or st.st_mode & 0o022:
            raise RealLaunchConfigError("config must be root-owned and not group/other writable")
        if st.st_size > MAX_BYTES:
            raise RealLaunchConfigError("config is too large")
        return os.read(fd, MAX_BYTES + 1)
    finally:
        os.close(fd)


def _obj(value: Any, allowed: set[str], what: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not set(value) <= allowed:
        raise RealLaunchConfigError(f"{what}: unexpected shape or key")
    return value


def _str(d: dict[str, Any], key: str, *, required: bool = True) -> str | None:
    v = d.get(key)
    if v is None and not required:
        return None
    if not isinstance(v, str) or not v:
        raise RealLaunchConfigError(f"{key} must be a non-empty string")
    return v


def _int(d: dict[str, Any], key: str) -> int:
    v = d.get(key)
    if isinstance(v, bool) or not isinstance(v, int):
        raise RealLaunchConfigError(f"{key} must be an integer")
    return v


def _path(d: dict[str, Any], key: str, *, required: bool = True) -> Path | None:
    s = _str(d, key, required=required)
    return None if s is None else Path(s)


def load_real_launch_config(
    path: Path, *, transport: TransportMode, root_uid: int = 0
) -> RealLaunchConfig:
    try:
        doc = json.loads(_read(path, root_uid))
    except (ValueError, UnicodeDecodeError) as exc:
        raise RealLaunchConfigError("config is not valid JSON") from exc
    top = _obj(doc, _TOP, "config")
    k1 = _obj(top.get("k1"), {"kind", "value"}, "k1")
    kind = k1.get("kind")
    if kind not in ("credential", "file"):
        raise RealLaunchConfigError("k1.kind must be 'credential' or 'file'")
    grants: EntryGrantConfig | None = None
    if top.get("entry_grants") is not None:
        g = _obj(top["entry_grants"], _GRANTS, "entry_grants")
        grants = EntryGrantConfig(
            runtime_root=_path(g, "runtime_root"),  # type: ignore[arg-type]
            reaper_uid=_int(g, "reaper_uid"),
            daemon_uid=_int(g, "daemon_uid"),
            runtime_account=_str(g, "runtime_account"),  # type: ignore[arg-type]
            container_uid=_int(g, "container_uid"),
            subuid_path=_path(g, "subuid_path", required=False) or Path("/etc/subuid"),
            content_dir=_path(g, "content_dir", required=False),
        )
    return RealLaunchConfig(
        broker_socket=_path(top, "broker_socket"),  # type: ignore[arg-type]
        reaper_socket=_path(top, "reaper_socket"),  # type: ignore[arg-type]
        k1=KeySource(kind=kind, value=_str(k1, "value")),  # type: ignore[arg-type]
        k2_pin=_path(top, "k2_pin"),  # type: ignore[arg-type]
        daemon_id=_str(top, "daemon_id"),  # type: ignore[arg-type]
        deployment_fingerprint=_str(top, "deployment_fingerprint"),  # type: ignore[arg-type]
        expected_epoch=_str(top, "expected_epoch"),  # type: ignore[arg-type]
        transport=transport,
        host_class_path=_path(top, "host_class_path", required=False),
        entry_grants=grants,
    )
