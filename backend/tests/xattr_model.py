"""An in-memory model of the kernel's POSIX-ACL extended attributes, for host-free tests.

The test sandbox runs in a user namespace where arbitrary ACL qualifiers are refused, so a real
filesystem cannot carry the closed ACLs. The model keeps the one kernel effect these checks depend
on: a stored access ACL rewrites the file's mode bits (owner from ``user::``, group from the mask,
other from ``other::``).
"""

from __future__ import annotations

import errno
import os
from typing import Any

from app.creation_broker.posix_acl import parse_xattr


def install_fake_xattrs(monkeypatch: Any) -> None:
    store: dict[tuple[int, int, str], bytes] = {}

    def key(target: Any, attr: str) -> tuple[int, int, str]:
        st = os.fstat(target) if isinstance(target, int) else os.stat(target)
        return st.st_dev, st.st_ino, attr

    def setx(target: Any, attr: str, value: bytes) -> None:
        entries = parse_xattr(value)
        store[key(target, attr)] = bytes(value)
        if attr == "system.posix_acl_access":  # what the kernel does to the mode bits
            by = {(e.tag, e.qualifier): e.perm for e in entries}
            owner, other = by[(0x01, 0xFFFFFFFF)], by[(0x20, 0xFFFFFFFF)]
            group = by.get((0x10, 0xFFFFFFFF), by[(0x04, 0xFFFFFFFF)])
            mode = (owner << 6) | (group << 3) | other
            os.chmod(target, mode) if isinstance(target, int) is False else os.fchmod(target, mode)

    def getx(target: Any, attr: str) -> bytes:
        try:
            return store[key(target, attr)]
        except KeyError:
            raise OSError(errno.ENODATA, "no attribute") from None

    monkeypatch.setattr(os, "setxattr", setx)
    monkeypatch.setattr(os, "getxattr", getx)
