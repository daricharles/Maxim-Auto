"""Root-owned phase-switch configuration. No message or other account can set any of it."""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from app.phase_switch.core import DEFAULT_MAX_RELAXED_NS, PhaseConfig
from app.phase_switch.nft import MatchKey
from app.reaper.models import UUID_RE

_MAX = 16 * 1024
_EPOCH = re.compile(r"^[0-9a-f]{32}$")
_REQUIRED = {"installation_id", "broker_uid", "match", "k2_pin", "k3_pin"}
_OPTIONAL = {"accepted_epoch", "daemon_id", "max_relaxed_seconds", "k4_credential"}


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class ServiceConfig:
    core: PhaseConfig
    k2_pin: Path
    k3_pin: Path
    k4_credential: str


def load_config(path: Path, *, root_uid: int = 0) -> ServiceConfig:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ConfigError(f"configuration cannot be opened: {path.name}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ConfigError("configuration is not a single-link regular file")
        if st.st_uid != root_uid or st.st_mode & 0o022:
            raise ConfigError("configuration must be root-owned and not writable by others")
        raw = os.read(fd, _MAX + 1)
    finally:
        os.close(fd)
    if len(raw) > _MAX:
        raise ConfigError("configuration is too large")
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise ConfigError("configuration is not JSON") from exc
    if not isinstance(doc, dict) or not _REQUIRED <= set(doc) or set(doc) - _REQUIRED - _OPTIONAL:
        raise ConfigError("configuration has missing or unknown keys")
    install, uid, epoch = doc["installation_id"], doc["broker_uid"], doc.get("accepted_epoch")
    if not isinstance(install, str) or not UUID_RE.match(install):
        raise ConfigError("installation_id must be a lowercase UUID")
    if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
        raise ConfigError("broker_uid must be a positive integer")
    if epoch is not None and (not isinstance(epoch, str) or not _EPOCH.match(epoch)):
        raise ConfigError("accepted_epoch must be 32 lowercase hex characters or null")
    m = doc["match"]
    if not isinstance(m, dict) or set(m) != {"kind", "value"}:
        raise ConfigError("match must be {kind, value}")
    try:
        match = MatchKey(m["kind"], str(m["value"]))
    except (ValueError, TypeError) as exc:
        raise ConfigError("match key is invalid") from exc
    daemon = doc.get("daemon_id")
    if daemon is not None and (not isinstance(daemon, str) or not 0 < len(daemon) <= 128):
        raise ConfigError("daemon_id is invalid")
    max_ns = DEFAULT_MAX_RELAXED_NS
    if "max_relaxed_seconds" in doc:
        sec = doc["max_relaxed_seconds"]
        if not isinstance(sec, int) or isinstance(sec, bool) or not 1 <= sec <= 3600:
            raise ConfigError("max_relaxed_seconds must be an integer from 1 to 3600")
        max_ns = sec * 1_000_000_000
    cred = doc.get("k4_credential", "K4")
    if not isinstance(cred, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", cred):
        raise ConfigError("k4_credential is not a plain credential name")
    for key in ("k2_pin", "k3_pin"):
        if not isinstance(doc[key], str) or not doc[key].startswith("/"):
            raise ConfigError(f"{key} must be an absolute path")
    core = PhaseConfig(
        installation_id=install,
        broker_uid=uid,
        match=match,
        accepted_epoch=epoch,
        daemon_id=daemon,
        max_relaxed_ns=max_ns,
    )
    return ServiceConfig(core, Path(doc["k2_pin"]), Path(doc["k3_pin"]), cred)
