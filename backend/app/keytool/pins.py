"""Load a verifier's pin file written by ``cybersentinel-keys pin-file`` (spec A.5).

Used by the root-owned services at startup only. The file must be a regular, single-link file
owned by root and not writable by anyone else; its ``key_id`` must be the SHA-256 of its public
key; and it must list every domain the service will verify in. Anything else refuses to start.
"""

from __future__ import annotations

import base64
import json
import os
import stat
from collections.abc import Iterable
from pathlib import Path

from app.creation_broker.signing import key_id

_MAX = 16 * 1024


class PinError(Exception):
    """The pin file is missing, unsafe, inconsistent or does not cover the needed domains."""


def load_pin(path: Path, *, required_domains: Iterable[str], root_uid: int = 0) -> bytes:
    """Return the pinned raw public key (32 bytes)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise PinError(f"pin file cannot be opened: {path.name}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise PinError("pin file is not a single-link regular file")
        if st.st_uid != root_uid or st.st_mode & 0o022:
            raise PinError("pin file must be root-owned and not writable by others")
        raw = os.read(fd, _MAX + 1)
    finally:
        os.close(fd)
    if len(raw) > _MAX:
        raise PinError("pin file is too large")
    try:
        doc = json.loads(raw)
        pub = base64.b64decode(doc["public_key"], validate=True)
        domains = set(doc["domains"])
        kid = doc["key_id"]
    except (ValueError, KeyError, TypeError) as exc:
        raise PinError("pin file is unreadable") from exc
    if len(pub) != 32 or key_id(pub) != kid:
        raise PinError("pin file key_id is not the hash of its public key")
    missing = set(required_domains) - domains
    if missing:
        raise PinError("pin file does not list a domain this service verifies in")
    return pub
