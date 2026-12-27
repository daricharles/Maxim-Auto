"""K3 delivery: a systemd credential (A2) or an owner-only ``0600`` file (A1). No fallback."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class KeyLoadError(Exception):
    pass


_CRED = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def load_signing_key(
    kind: str, value: str, env: Mapping[str, str] | None = None
) -> Ed25519PrivateKey:
    env = os.environ if env is None else env
    if kind == "credential":
        base = env.get("CREDENTIALS_DIRECTORY")
        if not base or not _CRED.match(value):
            raise KeyLoadError("the key must be delivered as a systemd credential")
        path = Path(base) / value
    elif kind == "file":
        if not value.startswith("/"):
            raise KeyLoadError("the key file path must be absolute")
        path = Path(value)
    else:
        raise KeyLoadError("unknown key source")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise KeyLoadError("the signing key is missing") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise KeyLoadError("the signing key is not a single-link regular file")
        if kind == "file" and (st.st_uid != os.geteuid() or st.st_mode & 0o077):
            raise KeyLoadError("the key file must be owned by this account and mode 0600")
        raw = os.read(fd, 65)
    finally:
        os.close(fd)
    if len(raw) != 32:
        raise KeyLoadError("the signing key is not a raw 32-byte Ed25519 key")
    return Ed25519PrivateKey.from_private_bytes(raw)
