"""Root-owned reaper configuration. Holds no secret; any doubt refuses to start."""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.reaper.models import UUID_RE

_MAX = 16 * 1024
_KEYS = {
    "installation_id", "backend_uid", "broker_uid", "forwarder_socket", "state_dir",
    "runtime_root", "k3", "deployment_fingerprint",
}  # fmt: skip
_OPTIONAL = {
    "accepted_classes", "staging_root", "daemon_uid", "runtime_account", "container_uid",
    "subuid_path",
}  # fmt: skip
_ACL_KEYS = {"daemon_uid", "runtime_account", "container_uid"}
_CLASSES = {"real"}


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class ServiceConfig:
    installation_id: str
    backend_uid: int
    broker_uid: int
    forwarder_socket: Path
    state_dir: Path
    runtime_root: Path
    k3_source: str
    k3_value: str
    deployment_fingerprint: str
    accepted_classes: frozenset[str]
    staging_root: Path | None = None
    # ACL subjects (ADR-020 §22.2): all of daemon_uid/runtime_account/container_uid, or none
    daemon_uid: int | None = None
    runtime_account: str | None = None
    container_uid: int | None = None
    subuid_path: Path = Path("/etc/subuid")


def _need(ok: bool, why: str) -> None:
    if not ok:
        raise ConfigError(why)


def _uid(doc: dict[str, Any], key: str) -> int:
    v = doc[key]
    _need(isinstance(v, int) and not isinstance(v, bool) and 1 <= v < 2**31 - 1, f"{key}")
    return int(v)


def _abs(doc: dict[str, Any], key: str) -> Path:
    v = doc[key]
    _need(isinstance(v, str) and v.startswith("/") and "\x00" not in v, f"{key} must be absolute")
    return Path(v)


def load_config(path: Path, *, root_uid: int = 0) -> ServiceConfig:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ConfigError(f"configuration cannot be opened: {path.name}") from exc
    try:
        st = os.fstat(fd)
        _need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "not a single-link regular file")
        _need(
            st.st_uid == root_uid and not st.st_mode & 0o022,
            "configuration must be root-owned and not writable by others",
        )
        raw = os.read(fd, _MAX + 1)
    finally:
        os.close(fd)
    _need(len(raw) <= _MAX, "configuration is too large")
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ConfigError("configuration is not JSON") from exc
    _need(
        isinstance(doc, dict) and _KEYS <= set(doc) and not set(doc) - _KEYS - _OPTIONAL,
        "missing or unknown keys",
    )
    fp = doc["deployment_fingerprint"]
    _need(isinstance(fp, str) and bool(re.fullmatch(r"[0-9a-f]{64}", fp)), "deployment_fingerprint")
    classes = doc.get("accepted_classes", [])
    _need(
        isinstance(classes, list) and all(c in _CLASSES for c in classes),
        "accepted_classes must list known classes",
    )
    _need(isinstance(doc["installation_id"], str) and bool(UUID_RE.match(doc["installation_id"])),
          "installation_id")  # fmt: skip
    backend, broker = _uid(doc, "backend_uid"), _uid(doc, "broker_uid")
    _need(backend != broker, "backend_uid and broker_uid must differ")
    present = _ACL_KEYS & set(doc)
    _need(
        not present or present == _ACL_KEYS,
        "daemon_uid, runtime_account and container_uid go together",
    )
    daemon_uid = container_uid = None
    account: str | None = None
    if present:
        daemon_uid = _uid(doc, "daemon_uid")
        container_uid = doc["container_uid"]
        _need(
            isinstance(container_uid, int) and not isinstance(container_uid, bool)
            and 1 <= container_uid < 1 << 31,
            "container_uid must be a non-zero id",
        )  # fmt: skip
        account = doc["runtime_account"]
        _need(isinstance(account, str) and bool(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", account)),
              "runtime_account")  # fmt: skip
    k3 = doc["k3"]
    _need(isinstance(k3, dict) and set(k3) == {"source", "value"}, "k3 must be {source, value}")
    _need(k3["source"] in ("credential", "file") and isinstance(k3["value"], str), "k3.source")
    if k3["source"] == "credential":
        _need(bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", k3["value"])), "k3 credential name")
    else:
        _need(k3["value"].startswith("/"), "k3 file must be absolute")
    if "staging_root" in doc and daemon_uid is not None:
        # With ACL grants configured the daemon account may traverse the staging root, so it must
        # not be the state directory (ledger, epoch marker) or sit inside it or the runtime root.
        staging = _abs(doc, "staging_root")
        for other, label in ((_abs(doc, "state_dir"), "state_dir"),
                             (_abs(doc, "runtime_root"), "runtime_root")):  # fmt: skip
            _need(
                staging != other and other not in staging.parents and staging not in other.parents,
                f"staging_root must be separate from {label} when ACL grants are configured",
            )
    return ServiceConfig(
        installation_id=doc["installation_id"],
        backend_uid=backend,
        broker_uid=broker,
        forwarder_socket=_abs(doc, "forwarder_socket"),
        state_dir=_abs(doc, "state_dir"),
        runtime_root=_abs(doc, "runtime_root"),
        k3_source=k3["source"],
        k3_value=k3["value"],
        deployment_fingerprint=fp,
        accepted_classes=frozenset(classes),
        staging_root=_abs(doc, "staging_root") if "staging_root" in doc else None,
        daemon_uid=daemon_uid,
        runtime_account=account,
        container_uid=container_uid,
        subuid_path=_abs(doc, "subuid_path") if "subuid_path" in doc else Path("/etc/subuid"),
    )
