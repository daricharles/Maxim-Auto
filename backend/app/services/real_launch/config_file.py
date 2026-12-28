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
import re
import stat
from pathlib import Path
from typing import Any

from app.core.transport import TransportMode
from app.services.real_launch.factory import (
    AttestationConfig,
    CheckpointConfig,
    EntryGrantConfig,
    HttpProbeConfig,
    KeySource,
    RealLaunchConfig,
    RealLaunchConfigError,
)
from app.services.real_launch.http_probe import BROKER_ENTRYPOINT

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
    "http_probe",
    "attestation",
    "checkpoint",
}
_ATTEST = {"k3_pin", "installation_id"}
_PROBE = {"image_digest", "harvest_dir", "entrypoint"}
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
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


def _probe(d: dict[str, Any]) -> HttpProbeConfig:
    digest = _str(d, "image_digest")
    if digest is None or not _DIGEST.fullmatch(digest):
        raise RealLaunchConfigError("http_probe.image_digest must be sha256:<64 lowercase hex>")
    harvest = _path(d, "harvest_dir")
    if harvest is None or not harvest.is_absolute():
        raise RealLaunchConfigError("http_probe.harvest_dir must be an absolute path")
    entry = d.get("entrypoint")
    if (
        not isinstance(entry, list)
        or not all(isinstance(a, str) for a in entry)
        or tuple(entry) != BROKER_ENTRYPOINT
    ):
        raise RealLaunchConfigError("http_probe.entrypoint does not match the reviewed argv")
    return HttpProbeConfig(image_digest=digest, harvest_dir=harvest, entrypoint=tuple(entry))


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
    probe: HttpProbeConfig | None = None
    if top.get("http_probe") is not None:
        probe = _probe(_obj(top["http_probe"], _PROBE, "http_probe"))
    attestation: AttestationConfig | None = None
    if top.get("attestation") is not None:
        a = _obj(top["attestation"], _ATTEST, "attestation")
        pin = _path(a, "k3_pin")
        if pin is None or not pin.is_absolute():
            raise RealLaunchConfigError("attestation.k3_pin must be an absolute path")
        attestation = AttestationConfig(
            k3_pin=pin,
            installation_id=_str(a, "installation_id"),  # type: ignore[arg-type]
        )
    checkpoint: CheckpointConfig | None = None
    if top.get("checkpoint") is not None:
        c = _obj(top["checkpoint"], {"installation_id"}, "checkpoint")
        checkpoint = CheckpointConfig(installation_id=_str(c, "installation_id"))  # type: ignore[arg-type]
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
        http_probe=probe,
        attestation=attestation,
        checkpoint=checkpoint,
    )
