"""Runtime-directory entry verification (ADR-020 §7.8.3, §7.8.4): the pure part.

Who looks is decided elsewhere (the reaper, which owns the directory and is neither the backend nor
the broker); this module only turns one observation into the vocabulary of a declared policy and
compares. **Observed must equal declared**: a wider mode, an extra link or an ACL, and equally a
narrower mode, is a mismatch, never "observed ⊆ declared".

Encoding (until a profile table version says otherwise, §7.8.5): a policy is the closed mapping
``{"owner": <class>, "mode": "<4 octal digits>"}``. An observed entry maps to the same keys, plus
``"nlink"`` when it is not 1 and ``"acl": "present"`` when it carries any POSIX ACL entry, so those
can never equal a declared policy. ACL-based grants are not assumed to work (§7.8.5 Q), so a
declared policy cannot express one and any ACL on an entry fails closed.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from app.creation_broker.canonical import sha256_hex
from app.creation_broker.ports import PortError
from app.creation_broker.records import EntrySlot, ProvisionRequest

VERIFIER_ID = "reaper"
MAX_ENTRIES = 64
_KEYS = {"name", "kind", "owner", "mode", "nlink", "size", "has_acl"}
_NAME = re.compile(r"^[a-z][a-z0-9_.-]{0,62}$")
_OWNER = re.compile(r"^(reaper|backend|uid:[0-9]{1,10})$")
_KINDS = frozenset({"socket", "file", "dir", "symlink", "other"})


class ObservationError(Exception):
    """The observation does not have the closed shape; treat the verifier as unavailable."""


def parse_observation(data: object) -> tuple[bool, tuple[dict[str, Any], ...]]:
    if not isinstance(data, Mapping) or set(data) != {"identity_matches", "entries"}:
        raise ObservationError("observation has an unexpected shape")
    ok, raw = data["identity_matches"], data["entries"]
    if not isinstance(ok, bool) or not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise ObservationError("observation has an unexpected shape")
    entries: list[dict[str, Any]] = []
    for e in raw:
        if not isinstance(e, Mapping) or set(e) != _KEYS:
            raise ObservationError("an observed entry has an unexpected shape")
        if (
            not isinstance(e["name"], str) or not _NAME.match(e["name"])
            or e["kind"] not in _KINDS
            or not isinstance(e["owner"], str) or not _OWNER.match(e["owner"])
            or not _int(e["mode"], 0o7777) or not _int(e["nlink"], 1 << 31)
            or not _int(e["size"], 1 << 40) or not isinstance(e["has_acl"], bool)
        ):  # fmt: skip
            raise ObservationError("an observed entry is malformed")
        entries.append(dict(e))
    if len({e["name"] for e in entries}) != len(entries):
        raise ObservationError("an observed entry is repeated")
    return ok, tuple(entries)


def _int(v: object, hi: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= hi


def observed_policy(entry: Mapping[str, Any]) -> dict[str, str]:
    policy = {"owner": str(entry["owner"]), "mode": f"{int(entry['mode']):04o}"}
    if entry["nlink"] != 1:
        policy["nlink"] = str(entry["nlink"])
    if entry["has_acl"]:
        policy["acl"] = "present"
    return policy


def identity_digest(execution_id: str, entry: Mapping[str, Any]) -> str:
    """Binds what was observed (not only what matched), so a later change is detectable."""
    return sha256_hex({"execution_id": execution_id, **{k: entry[k] for k in sorted(_KEYS)}})


def declared_entries(request: ProvisionRequest) -> dict[str, EntrySlot]:
    return {s.name: s for s in request.slots if isinstance(s, EntrySlot)}


class ReaperEntryVerifier:
    """Broker-side re-verification at ``start`` through the reaper (§7.8.4 step 9)."""

    def __init__(self, observe: Callable[[str], Mapping[str, Any]]) -> None:
        self._observe = observe

    def verify(self, request: ProvisionRequest, entry_bindings: list[Any]) -> str | None:
        declared = declared_entries(request)
        if not declared and not entry_bindings:
            return None  # nothing declared, nothing bound: there is nothing to look at
        try:
            identity_ok, observed = parse_observation(self._observe(request.execution_id))
        except (PortError, ObservationError):
            return "entry_verifier_unavailable"
        if not identity_ok:
            return "runtime_dir_replaced"
        by_name = {e["name"]: e for e in observed}
        if set(by_name) != set(declared):
            return "entry_set_mismatch"
        try:
            bound = {str(b[0]): b for b in entry_bindings}
        except (TypeError, IndexError, KeyError):
            return "entry_binding_invalid"
        if set(bound) != set(declared) or len(bound) != len(entry_bindings):
            return "entry_binding_mismatch"
        for name, slot in declared.items():
            seen = by_name[name]
            if seen["kind"] != slot.entry_kind or observed_policy(seen) != dict(slot.policy):
                return "entry_permission_mismatch"
            b = bound[name]
            try:
                if (
                    b[4] != VERIFIER_ID
                    or b[5] != identity_digest(request.execution_id, seen)
                    or b[2] != slot.permission_profile_id
                ):
                    return "entry_changed"
            except IndexError:
                return "entry_binding_invalid"
        return None
