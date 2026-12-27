"""Apply and read back a closed POSIX ACL (ADR-020 §22). The only code that writes one.

Both the reaper (its runtime directory and the parent of all of them) and the backend (its own
socket and protected file) use ``apply_closed_acl``. It encodes only the closed symbolic profile
(``encode_xattr``), so nothing outside the table can be applied, and it reads the attribute back so
the caller knows what the kernel actually stored (the mask is recomputed from the entries).
"""

from __future__ import annotations

import errno
import os
from pathlib import Path

from app.creation_broker.posix_acl import (
    AclSubjects,
    encode_xattr,
    mapped_uid_from_subuid,
    observe_acl,
)

ACCESS = "system.posix_acl_access"
DEFAULT = "system.posix_acl_default"


class AclApplyError(Exception):
    """The ACL could not be applied or did not read back as declared."""


def read_acl_text(target: int | str, subjects: AclSubjects) -> str:
    """Canonical text of the access ACL: ``""`` for none, ``unparseable`` for anything else."""
    try:
        return observe_acl(os.getxattr(target, ACCESS), subjects)
    except OSError as exc:
        if exc.errno in (errno.ENODATA, errno.ENOTSUP):
            return ""
        raise AclApplyError("acl attribute cannot be read") from exc


def has_default_acl(target: int | str) -> bool:
    try:
        os.getxattr(target, DEFAULT)
    except OSError as exc:
        if exc.errno in (errno.ENODATA, errno.ENOTSUP):
            return False
        raise AclApplyError("acl attribute cannot be read") from exc
    return True


def apply_closed_acl(target: int | str, text: str, subjects: AclSubjects) -> None:
    """Set the access ACL to ``text`` and verify it reads back equal. Raises ``AclApplyError``.

    ``target`` is a path or a file descriptor the caller opened without following links (for an
    ``O_PATH`` descriptor use ``/proc/self/fd/<n>``).
    """
    try:
        blob = encode_xattr(text, subjects)
    except ValueError as exc:
        raise AclApplyError("the acl is not the closed profile") from exc
    try:
        os.setxattr(target, ACCESS, blob)
    except OSError as exc:
        raise AclApplyError("the acl cannot be applied") from exc
    if read_acl_text(target, subjects) != text:
        raise AclApplyError("the acl did not read back as declared")


def resolve_subjects(
    *, backend_uid: int, daemon_uid: int, account: str, container_uid: int, subuid_path: Path
) -> AclSubjects:
    """The numeric ids behind the symbolic subjects. An unusable ``/etc/subuid`` leaves ``mapped``
    unresolved (never guessed), so nothing can then be applied or matched for it."""
    mapped: int | None
    try:
        text = subuid_path.read_text(encoding="ascii")
        mapped = mapped_uid_from_subuid(text, account, container_uid)
    except (OSError, UnicodeError, ValueError):
        mapped = None
    return AclSubjects(backend_uid, daemon_uid, mapped)
