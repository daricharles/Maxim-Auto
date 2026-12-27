"""Closed POSIX ACL profile (ADR-020 §22): parse, render and compare. Pure, no filesystem access.

The reaper reads ``system.posix_acl_access`` and turns it into canonical text with symbolic
subjects; every verifier compares that text for **equality** with a declared (hashed) policy or with
the closed table below. Anything that is not exactly the closed profile denies: the binary form must
have the kernel's version-2 shape, the text must be in canonical order, and a uid that is not
``backend``, ``daemon`` or ``mapped`` stays numeric and so can never equal a declared policy.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

ACL_VERSION = 2
UNDEFINED_ID = 0xFFFFFFFF
MAX_ACL_ENTRIES = 32
MAX_ACL_BYTES = 4 + 8 * MAX_ACL_ENTRIES

TAG_USER_OBJ, TAG_USER, TAG_GROUP_OBJ, TAG_GROUP, TAG_MASK, TAG_OTHER = (
    0x01,
    0x02,
    0x04,
    0x08,
    0x10,
    0x20,
)
_UNQUALIFIED = frozenset({TAG_USER_OBJ, TAG_GROUP_OBJ, TAG_MASK, TAG_OTHER})
_TAGS = _UNQUALIFIED | {TAG_USER, TAG_GROUP}

UNPARSEABLE = "unparseable"

# The closed table (`*_acl_v1`). A different value is a new table version, never a runtime choice.
RT_DIR_ACL_V1 = (
    "user::rwx,user:backend:rwx,user:daemon:--x,user:mapped:--x,group::---,mask::rwx,other::---"
)
RT_PARENT_ACL_V1 = "user::rwx,user:backend:--x,user:daemon:--x,group::---,mask::--x,other::---"
RT_SOCKET_ACL_V1 = "user::rw-,user:mapped:-w-,group::---,mask::-w-,other::---"
RT_PROTECTED_FILE_ACL_V1 = "user::r--,user:mapped:r--,group::---,mask::r--,other::---"
# Output staging (ADR-020 §22.6). The daemon may traverse to the bind-mount source and nothing else;
# the mapped id may create and read flat files in its own execution directory (the seccomp
# ``mkdir`` denial keeps it flat). The backend has no entry: it harvests through the reaper only.
# No default ACL anywhere, so files the container creates carry no ACL and harvest accepts them.
RT_STAGING_PARENT_ACL_V1 = "user::rwx,user:daemon:--x,group::---,mask::--x,other::---"
RT_STAGING_DIR_ACL_V1 = "user::rwx,user:daemon:--x,user:mapped:rwx,group::---,mask::rwx,other::---"

STAGING_ACL_REASON = "staging_acl_mismatch"
DIR_ACL_REASON = "runtime_dir_acl_mismatch"
PARENT_ACL_REASON = "runtime_parent_acl_mismatch"


class AclError(ValueError):
    """The attribute or the text does not have the closed shape."""


@dataclass(frozen=True)
class AclEntry:
    tag: int
    perm: int
    qualifier: int


@dataclass(frozen=True)
class AclSubjects:
    """The numeric ids the reaper resolves symbolic subjects with. ``None`` never matches."""

    backend_uid: int | None = None
    daemon_uid: int | None = None
    mapped_uid: int | None = None


def parse_xattr(raw: bytes) -> tuple[AclEntry, ...]:
    """The kernel's ``posix_acl_xattr`` (version 2). Anything else raises ``AclError``."""
    if len(raw) < 4 or len(raw) > MAX_ACL_BYTES or (len(raw) - 4) % 8:
        raise AclError("bad acl size")
    (version,) = struct.unpack_from("<I", raw, 0)
    if version != ACL_VERSION:
        raise AclError("bad acl version")
    entries: list[AclEntry] = []
    for off in range(4, len(raw), 8):
        tag, perm, qualifier = struct.unpack_from("<HHI", raw, off)
        if tag not in _TAGS or perm > 7:
            raise AclError("bad acl entry")
        if (tag in _UNQUALIFIED) != (qualifier == UNDEFINED_ID):
            raise AclError("bad acl qualifier")
        entries.append(AclEntry(tag, perm, qualifier))
    keys = [(e.tag, e.qualifier) for e in entries]
    if len(set(keys)) != len(keys):
        raise AclError("duplicate acl entry")
    tags = [e.tag for e in entries]
    if any(tags.count(t) != 1 for t in (TAG_USER_OBJ, TAG_GROUP_OBJ, TAG_OTHER)):
        raise AclError("incomplete acl")
    named = TAG_USER in tags or TAG_GROUP in tags
    if named != (TAG_MASK in tags):
        raise AclError("mask does not match named entries")
    return tuple(entries)


def perm_text(perm: int) -> str:
    return ("r" if perm & 4 else "-") + ("w" if perm & 2 else "-") + ("x" if perm & 1 else "-")


def _subject(uid: int, subjects: AclSubjects) -> str:
    if subjects.backend_uid is not None and uid == subjects.backend_uid:
        return "backend"
    if subjects.daemon_uid is not None and uid == subjects.daemon_uid:
        return "daemon"
    if subjects.mapped_uid is not None and uid == subjects.mapped_uid:
        return "mapped"
    return f"uid:{uid}"


_USER_ORDER = {"backend": 0, "daemon": 1, "mapped": 2}


def render(entries: tuple[AclEntry, ...], subjects: AclSubjects) -> str:
    """Canonical text with symbolic subjects, in the fixed order of ADR-020 §22.2."""
    by = {(e.tag, e.qualifier): e for e in entries}
    out = [f"user::{perm_text(by[(TAG_USER_OBJ, UNDEFINED_ID)].perm)}"]
    named_users = sorted(
        (e for e in entries if e.tag == TAG_USER),
        key=lambda e: (_USER_ORDER.get(_subject(e.qualifier, subjects), 3), e.qualifier),
    )
    out += [f"user:{_subject(e.qualifier, subjects)}:{perm_text(e.perm)}" for e in named_users]
    out.append(f"group::{perm_text(by[(TAG_GROUP_OBJ, UNDEFINED_ID)].perm)}")
    out += [
        f"group:gid:{e.qualifier}:{perm_text(e.perm)}"
        for e in sorted((e for e in entries if e.tag == TAG_GROUP), key=lambda e: e.qualifier)
    ]
    if (TAG_MASK, UNDEFINED_ID) in by:
        out.append(f"mask::{perm_text(by[(TAG_MASK, UNDEFINED_ID)].perm)}")
    out.append(f"other::{perm_text(by[(TAG_OTHER, UNDEFINED_ID)].perm)}")
    return ",".join(out)


def observe_acl(raw: bytes | None, subjects: AclSubjects) -> str:
    """What an observer reports: ``""`` for no ACL, canonical text, or ``unparseable``."""
    if raw is None:
        return ""
    try:
        return render(parse_xattr(raw), subjects)
    except AclError:
        return UNPARSEABLE


_PERM = r"[r-][w-][x-]"
_TEXT_ENTRY = re.compile(
    rf"^(?:user::{_PERM}|user:(?:backend|daemon|mapped|uid:[0-9]{{1,10}}):{_PERM}"
    rf"|group::{_PERM}|group:gid:[0-9]{{1,10}}:{_PERM}|mask::{_PERM}|other::{_PERM})$"
)
_TAG_RANK = {"user": 0, "group": 2, "mask": 4, "other": 5}


def is_canonical(text: str) -> bool:
    """A declared ACL must itself be canonical, so ``unparseable`` can never be declared."""
    if not text or len(text) > 512:
        return False
    parts = text.split(",")
    if not all(_TEXT_ENTRY.match(p) for p in parts):
        return False
    bases = [p.split(":")[0] for p in parts if p.split(":")[1] == ""]
    if sorted(b for b in bases if b != "mask") != ["group", "other", "user"]:
        return False
    named = len(parts) - len(bases)
    if (named > 0) != ("mask" in bases):
        return False
    try:
        return _reorder(parts) == parts
    except AclError:
        return False


def _reorder(parts: list[str]) -> list[str]:
    def key(p: str) -> tuple[int, int, int]:
        tag, subject = p.split(":")[0], p.split(":")[1]
        if tag == "user" and subject:
            if subject in _USER_ORDER:
                return (1, _USER_ORDER[subject], 0)
            return (1, 3, int(p.split(":")[2]))
        if tag == "group" and subject:
            return (3, 0, int(p.split(":")[2]))
        return (_TAG_RANK[tag], 0, 0)

    if len({p.rsplit(":", 1)[0] for p in parts}) != len(parts):
        raise AclError("duplicate acl entry")
    return sorted(parts, key=key)


def dir_acl_problem(dir_acl: str, parent_acl: str) -> str | None:
    """Reason the runtime directory or its parent deviates from the closed table, else ``None``."""
    if dir_acl != RT_DIR_ACL_V1:
        return DIR_ACL_REASON
    if parent_acl != RT_PARENT_ACL_V1:
        return PARENT_ACL_REASON
    return None


def mapped_uid_from_subuid(text: str, account: str, container_uid: int) -> int:
    """Host uid of ``container_uid`` in the account's rootless user namespace.

    Exactly one ``account:start:count`` line must exist. Container uid 0 is the account itself, not
    an id from the range, and is refused.
    """
    if not 1 <= container_uid < 1 << 31:
        raise AclError("container uid must be a non-zero id")
    ranges: list[tuple[int, int]] = []
    for line in text.splitlines():
        fields = line.strip().split(":")
        if len(fields) != 3 or fields[0] != account:
            continue
        if not (fields[1].isdecimal() and fields[2].isdecimal()):
            raise AclError("malformed subuid line")
        ranges.append((int(fields[1]), int(fields[2])))
    if len(ranges) != 1:
        raise AclError("the account needs exactly one subuid range")
    start, count = ranges[0]
    if container_uid > count or start + container_uid - 1 >= 1 << 32:
        raise AclError("container uid is outside the subuid range")
    return start + container_uid - 1


_TEXT_TAGS = {"user": TAG_USER, "group": TAG_GROUP}


def encode_xattr(text: str, subjects: AclSubjects) -> bytes:
    """Binary ``system.posix_acl_access`` for a closed, symbolic ACL text.

    Only the symbolic subjects (``backend``, ``daemon``, ``mapped``) are encodable, and each must be
    resolved: a numeric ``uid:``/``gid:`` form, an unresolved subject or a non-canonical text raises
    ``AclError``, so nothing but the closed profile can ever be applied. Entries are emitted in the
    order the kernel requires (by tag, then by id).
    """
    if not is_canonical(text):
        raise AclError("acl text is not canonical")
    ids = {
        "backend": subjects.backend_uid,
        "daemon": subjects.daemon_uid,
        "mapped": subjects.mapped_uid,
    }
    out: list[AclEntry] = []
    for part in text.split(","):
        fields = part.split(":")
        tag, subject, perm = fields[0], fields[1], fields[-1]
        bits = (
            (4 if perm[0] == "r" else 0)
            | (2 if perm[1] == "w" else 0)
            | (1 if perm[2] == "x" else 0)
        )
        if subject == "":
            code = {
                "user": TAG_USER_OBJ,
                "group": TAG_GROUP_OBJ,
                "mask": TAG_MASK,
                "other": TAG_OTHER,
            }[tag]
            out.append(AclEntry(code, bits, UNDEFINED_ID))
        elif tag == "user" and subject in ids:
            uid = ids[subject]
            if uid is None:
                raise AclError("acl subject is not resolved")
            out.append(AclEntry(TAG_USER, bits, uid))
        else:
            raise AclError("acl subject is not encodable")
    out.sort(key=lambda e: (e.tag, e.qualifier if e.qualifier != UNDEFINED_ID else 0))
    keys = [(e.tag, e.qualifier) for e in out]
    if len(set(keys)) != len(keys):
        raise AclError("two subjects resolve to the same uid")
    raw = struct.pack("<I", ACL_VERSION) + b"".join(
        struct.pack("<HHI", e.tag, e.perm, e.qualifier) for e in out
    )
    parse_xattr(raw)  # the encoder never emits what the parser would refuse
    return raw


def staging_acl_problem(dir_acl: str | None, parent_acl: str | None) -> str | None:
    """Reason the output-staging directory or its parent deviates from the closed table."""
    if dir_acl != RT_STAGING_DIR_ACL_V1 or parent_acl != RT_STAGING_PARENT_ACL_V1:
        return STAGING_ACL_REASON
    return None
