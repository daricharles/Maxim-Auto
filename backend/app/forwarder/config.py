"""Root-owned forwarder configuration (spec §9, §10). Validated at startup; doubt refuses to start.

The file is JSON, root-owned and not writable by others. It holds no secret: the verifier key comes
from the pin file, and nothing here can be set by the reaper, the backend or any message.
"""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from app.forwarder.models import ForwarderConfig
from app.reaper.models import UUID_RE

_EPOCH = re.compile(r"^[0-9a-f]{32}$")
_MAX = 16 * 1024
_KEYS = {
    "installation_id",
    "reaper_uid",
    "accepted_epoch",
    "daemon_socket",
    "pin_path",
    "api_version",
}


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class ServiceConfig:
    core: ForwarderConfig
    daemon_socket: Path
    pin_path: Path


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
    if (
        not isinstance(doc, dict)
        or set(doc) - _KEYS
        or not {"installation_id", "reaper_uid", "daemon_socket", "pin_path"} <= set(doc)
    ):
        raise ConfigError("configuration has missing or unknown keys")
    install, uid, epoch = doc["installation_id"], doc["reaper_uid"], doc.get("accepted_epoch")
    if not isinstance(install, str) or not UUID_RE.match(install):
        raise ConfigError("installation_id must be a lowercase UUID")
    if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
        raise ConfigError("reaper_uid must be a positive integer")
    if epoch is not None and (not isinstance(epoch, str) or not _EPOCH.match(epoch)):
        raise ConfigError("accepted_epoch must be 32 lowercase hex characters or null")
    for key in ("daemon_socket", "pin_path"):
        if not isinstance(doc[key], str) or not doc[key].startswith("/"):
            raise ConfigError(f"{key} must be an absolute path")
    kwargs = {}
    if "api_version" in doc:
        kwargs["api_version"] = doc["api_version"]
    try:
        core = ForwarderConfig(
            installation_id=install, reaper_uid=uid, accepted_epoch=epoch, **kwargs
        )
    except (ValueError, TypeError) as exc:
        raise ConfigError("configuration values are invalid") from exc
    return ServiceConfig(core, Path(doc["daemon_socket"]), Path(doc["pin_path"]))
