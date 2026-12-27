"""The c0 host-class record and the lab gate (ADR-018 §5, ADR-020 §20).

Software running inside a host cannot verify that the host is a VM boundary or holds no real data.
Class ``operator_attested_lab`` therefore records an *operator's assertion*, never a verified fact,
and it is shown everywhere as ``host_boundary: operator_attested_lab (unverified)``. It is never
rendered as "isolated", "verified" or "secure".

The record is a root-owned, read-only file written by an operator-run step. It names the fixed
assertion text, the operator, the issue date, an expiry of **at most 90 days**, and a binding to
this
machine's identity, so a copy on another host is invalid. Missing, unsafe, expired, malformed or
machine-mismatched means class ``none``, with a stable reason; there is no downgrade and no repair.
The record is re-read at every check (startup, prepare, fence, start); nothing is cached.

A c0 host may run only an engagement that carries the owner-set lab flag. The gate reads the flag as
an input it cannot set; an unset (``None``) flag denies. The host class never changes a scope
decision (that stays with the engagement policy engine) and never satisfies the real-launch
controls on its own: it is one input among them. Stdlib only, so the broker and the backend
share it.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

BOUNDARY_ATTESTED = "operator_attested_lab"
BOUNDARY_NONE = "none"
WORDING = "operator_attested_lab (unverified)"
LABEL = f"host_boundary: {WORDING}"
ASSERTION = (
    "this host is disposable, holds no real data, and has no route to production or "
    "management networks"
)
MAX_VALIDITY_S = 90 * 86_400
CLOCK_SKEW_S = 300
BINDING_DOMAIN = b"cybersentinel.host-class.v1\x00"
DEFAULT_PATH = Path("/etc/cybersentinel/host-class.json")
DEFAULT_MACHINE_ID = Path("/etc/machine-id")
_MAX = 4096
_KEYS = {"version", "assertion", "operator", "issued_at", "expires_at", "machine_binding"}
_MACHINE = re.compile(r"^[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_OPERATOR = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,63}$")


@dataclass(frozen=True, slots=True)
class HostClass:
    """The outcome of one check. ``boundary`` is ``none`` unless every rule held."""

    boundary: str  # BOUNDARY_ATTESTED or BOUNDARY_NONE
    reason: str  # "ok" or the first rule that failed
    digest: str = ""  # of the record that was valid; empty for ``none``
    expires_at: int = 0
    operator: str = ""

    @property
    def attested(self) -> bool:
        return self.boundary == BOUNDARY_ATTESTED

    @property
    def label(self) -> str:
        """The only wording any report, audit record or UI may use for this class."""
        return LABEL if self.attested else f"host_boundary: {BOUNDARY_NONE}"


NONE_MISSING = HostClass(BOUNDARY_NONE, "host_class_missing")


class HostClassPort(Protocol):
    def current(self) -> HostClass: ...


class NoHostClass:
    """The default: nothing was configured, so the class is ``none``."""

    def current(self) -> HostClass:
        return NONE_MISSING


def machine_binding(machine_id: str) -> str:
    return hashlib.sha256(BINDING_DOMAIN + machine_id.strip().encode("ascii")).hexdigest()


def read_machine_id(path: Path = DEFAULT_MACHINE_ID) -> str | None:
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return None
    return text if _MACHINE.match(text) else None


def record_digest(doc: dict[str, Any]) -> str:
    body = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(body.encode("ascii")).hexdigest()


def _none(reason: str) -> HostClass:
    return HostClass(BOUNDARY_NONE, reason)


def _read_safely(path: Path, root_uid: int) -> bytes | str:
    """The file's bytes, or the reason it cannot be trusted. Never follows a link."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return "host_class_missing"
    except OSError:
        return "host_class_unreadable"
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_uid != root_uid
            or st.st_mode & 0o022
        ):
            return "host_class_unsafe_file"
        raw = os.read(fd, _MAX + 1)
    except OSError:
        return "host_class_unreadable"
    finally:
        os.close(fd)
    return raw if len(raw) <= _MAX else "host_class_malformed"


def evaluate(path: Path, *, now_unix: int, machine_id: str | None, root_uid: int = 0) -> HostClass:
    """Check the record as it is *now*. Any doubt is class ``none``."""
    raw = _read_safely(path, root_uid)
    if isinstance(raw, str):
        return _none(raw)
    try:
        doc = json.loads(raw)
    except ValueError:
        return _none("host_class_malformed")
    if (
        not isinstance(doc, dict)
        or set(doc) != _KEYS
        or doc["version"] != 1
        or isinstance(doc["version"], bool)
        or not isinstance(doc["operator"], str)
        or not _OPERATOR.match(doc["operator"])
        or not _is_int(doc["issued_at"])
        or not _is_int(doc["expires_at"])
        or not isinstance(doc["machine_binding"], str)
        or not _HEX64.match(doc["machine_binding"])
    ):
        return _none("host_class_malformed")
    if doc["assertion"] != ASSERTION:
        return _none("host_class_assertion_mismatch")
    issued, expires = int(doc["issued_at"]), int(doc["expires_at"])
    if expires <= issued or expires - issued > MAX_VALIDITY_S:
        return _none("host_class_validity_invalid")
    if issued > now_unix + CLOCK_SKEW_S:
        return _none("host_class_not_yet_valid")
    if expires <= now_unix:
        return _none("host_class_expired")
    if machine_id is None or not _MACHINE.match(machine_id):
        return _none("host_class_machine_unreadable")
    if doc["machine_binding"] != machine_binding(machine_id):
        return _none("host_class_machine_mismatch")
    return HostClass(BOUNDARY_ATTESTED, "ok", record_digest(doc), expires, doc["operator"])


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2**40


class HostClassFile:
    """Re-reads the record on every ``current()``: no cache, so expiry and replacement are seen."""

    def __init__(
        self,
        path: Path,
        *,
        clock: Callable[[], float],
        machine_id_path: Path = DEFAULT_MACHINE_ID,
        root_uid: int = 0,
    ) -> None:
        self._path, self._clock = path, clock
        self._machine_id_path, self._root_uid = machine_id_path, root_uid

    def current(self) -> HostClass:
        return evaluate(
            self._path,
            now_unix=int(self._clock()),
            machine_id=read_machine_id(self._machine_id_path),
            root_uid=self._root_uid,
        )


# -- the lab gate ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LabGate:
    allowed: bool
    reasons: tuple[str, ...]
    label: str  # the fixed wording for reports, audit records and the UI


def lab_gate(host: HostClass, *, engagement_lab_flag: bool | None) -> LabGate:
    """Host class and the owner-set engagement lab flag, both required; every reason is reported.

    ``engagement_lab_flag`` is ``None`` while the field does not exist or could not be read, which
    denies exactly like ``False``. Nothing here grants ``real``.
    """
    reasons: list[str] = []
    if not host.attested:
        reasons.append(host.reason)
    if engagement_lab_flag is None:
        reasons.append("lab_flag_unset")
    elif engagement_lab_flag is not True:
        reasons.append("engagement_not_lab")
    return LabGate(not reasons, tuple(reasons), host.label)


# -- the operator step ----------------------------------------------------------------------------


class WriteError(Exception):
    pass


def build_record(operator: str, *, now_unix: int, days: int, machine_id: str) -> dict[str, Any]:
    if not _OPERATOR.match(operator):
        raise WriteError("the operator name is not acceptable")
    if not 1 <= days <= 90:
        raise WriteError("validity must be between 1 and 90 days")
    if not _MACHINE.match(machine_id):
        raise WriteError("the machine id is not readable")
    return {
        "version": 1,
        "assertion": ASSERTION,
        "operator": operator,
        "issued_at": now_unix,
        "expires_at": now_unix + days * 86_400,
        "machine_binding": machine_binding(machine_id),
    }


def write_record(path: Path, doc: dict[str, Any], *, root_uid: int = 0) -> None:
    """Atomically replace the record: root-owned, ``0644``, validated by the real checker first."""
    if os.geteuid() != root_uid:
        raise WriteError("only the owning root account may write the host-class record")
    body = (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode("ascii")
    tmp = path.with_name(path.name + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd, body)
        os.fchmod(fd, 0o644)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        os.unlink(tmp)
        raise
    os.close(fd)
    try:
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
