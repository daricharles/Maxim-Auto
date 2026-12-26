"""The ``nft`` boundary: a driver protocol, the match key, and pure ruleset rendering (spec B.3).

Only the ``meta skuid <uid> drop`` rule was measured on a host. The device form is an unverified
proposal for the S1-c VM shape. No real driver exists yet; applying real rules is host work.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Literal, Protocol

TABLE = "cybersentinel_egress"
_IFNAME = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
Mode = Literal["deny_all", "relaxed", "unknown"]


@dataclass(frozen=True)
class MatchKey:
    """What the drop rule matches on. ``skuid`` today; a host-owned VM device later."""

    kind: Literal["skuid", "device"]
    value: str

    def __post_init__(self) -> None:
        if self.kind == "skuid":
            if not self.value.isdigit() or int(self.value) == 0 or len(self.value) > 10:
                raise ValueError("skuid must be a positive decimal uid (never root)")
        elif self.kind == "device":
            if not _IFNAME.match(self.value):
                raise ValueError("device must be a plain interface name")
        else:
            raise ValueError("unknown match key kind")

    def rule(self) -> str:
        if self.kind == "skuid":
            return f"meta skuid {self.value} drop"
        return f'oifname "{self.value}" drop'  # [Unverified] VM-device form


def render_ruleset(match: MatchKey, mode: Literal["deny_all", "relaxed"]) -> str:
    """The table's full text. Deny-all is the default content; relaxed removes only the one rule."""
    rule = f"    {match.rule()}\n" if mode == "deny_all" else ""
    return (
        f"table inet {TABLE} {{\n  chain output {{\n"
        f"    type filter hook output priority 0; policy accept;\n{rule}  }}\n}}\n"
    )


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class NftState:
    mode: Mode
    table_digest: str


class NftDriver(Protocol):
    """Reads the real state and applies one of the two states. Errors raise ``NftError``."""

    def read_state(self) -> NftState: ...

    def apply_deny_all(self) -> None: ...

    def apply_relaxed(self) -> None: ...


class NftError(Exception):
    pass
