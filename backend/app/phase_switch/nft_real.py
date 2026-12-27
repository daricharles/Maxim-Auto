"""``SystemNftDriver``: the real ``nft`` boundary for the phase switch (backlog B.3).

Everything that is not measured is marked. Measured on ``wp0s-lab``: only that
``meta skuid <uid> drop`` in an output-hook chain blocked a rootless container's IPv4 and DNS and
left the Docker API working.
**Verified on wp0s-lab (Session B, nft 1.1.6, kernel 7.0.0-48):** the ``nft -j`` JSON shape parsed
below, and the ``add``/``delete``/recreate batch (35 re-applies while a uid 999 probe ran: no
connection got through; a small sample, not a proof). **Still unverified:** the device form.

Fail-closed by construction: any state this driver does not fully recognise reads as ``unknown``,
which the state machine answers by restoring deny-all (and refusing to relax in that call). A JSON
shape mismatch therefore makes the service refuse to start rather than misreport a state.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from app.phase_switch.nft import (
    TABLE,
    MatchKey,
    NftError,
    NftState,
    digest,
    render_ruleset,
)

NFT_PATH = "/usr/sbin/nft"  # verified on wp0s-lab
TIMEOUT_S = 10.0
MAX_OUTPUT = 1 << 20


@dataclass(frozen=True)
class RunResult:
    returncode: int
    stdout: str
    stderr: str


class Runner(Protocol):
    def run(self, argv: Sequence[str], stdin: str | None) -> RunResult: ...


class SubprocessRunner:
    """Fixed argv, no shell, minimal environment, bounded time. The only code that runs ``nft``."""

    def run(self, argv: Sequence[str], stdin: str | None) -> RunResult:
        try:
            r = subprocess.run(  # noqa: S603 - argv is built by this module, never from messages
                list(argv),
                input=stdin,
                capture_output=True,
                text=True,
                timeout=TIMEOUT_S,
                check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise NftError("nft could not be run") from exc
        return RunResult(r.returncode, r.stdout[:MAX_OUTPUT], r.stderr[:4096])


def transaction(match: MatchKey, mode: Literal["deny_all", "relaxed"]) -> str:
    """One ``nft -f`` batch: create-if-absent, delete, recreate. Replaces only this one table."""
    return f"add table inet {TABLE}\ndelete table inet {TABLE}\n{render_ruleset(match, mode)}"


def _rule_matches(rule: dict[str, Any], match: MatchKey) -> bool:
    expr = rule.get("expr")
    if not isinstance(expr, list) or len(expr) != 2 or expr[1] != {"drop": None}:
        return False
    m = expr[0].get("match") if isinstance(expr[0], dict) else None
    if not isinstance(m, dict) or m.get("op") != "==" or set(expr[0]) != {"match"}:
        return False
    left = m.get("left")
    if not isinstance(left, dict) or set(left) != {"meta"}:
        return False
    meta = left["meta"]
    right = m.get("right")
    if match.kind == "skuid":
        return (
            isinstance(meta, dict)
            and meta.get("key") == "skuid"
            and isinstance(right, int)
            and not isinstance(right, bool)
            and right == int(match.value)
        )
    return isinstance(meta, dict) and meta.get("key") == "oifname" and right == match.value


def classify(doc: Any, match: MatchKey) -> Literal["deny_all", "relaxed", "unknown"]:
    """Recognise exactly the two states this driver writes; anything else is ``unknown``."""
    items = doc.get("nftables") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        return "unknown"
    tables: list[dict[str, Any]] = []
    chains: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict) or len(item) != 1:
            return "unknown"
        (kind, body), *_ = item.items()
        if kind == "metainfo":
            continue
        if not isinstance(body, dict):
            return "unknown"
        if kind == "table":
            tables.append(body)
        elif kind == "chain":
            chains.append(body)
        elif kind == "rule":
            rules.append(body)
        else:
            return "unknown"  # sets, maps, flowtables, anything else
    if len(tables) != 1 or len(chains) != 1:
        return "unknown"
    t, c = tables[0], chains[0]
    if t.get("family") != "inet" or t.get("name") != TABLE:
        return "unknown"
    ok_chain = (
        c.get("family") == "inet"
        and c.get("table") == TABLE
        and c.get("name") == "output"
        and c.get("type") == "filter"
        and c.get("hook") == "output"
        and c.get("prio") == 0
        and c.get("policy") == "accept"
    )
    if not ok_chain:
        return "unknown"
    for r in rules:
        if r.get("family") != "inet" or r.get("table") != TABLE or r.get("chain") != "output":
            return "unknown"
    if not rules:
        return "relaxed"
    if len(rules) == 1 and _rule_matches(rules[0], match):
        return "deny_all"
    return "unknown"


class SystemNftDriver:
    def __init__(self, match: MatchKey, runner: Runner | None = None, nft: str = NFT_PATH) -> None:
        self._match = match
        self._runner = runner or SubprocessRunner()
        self._nft = nft

    def read_state(self) -> NftState:
        r = self._runner.run([self._nft, "-j", "list", "table", "inet", TABLE], None)
        if r.returncode != 0:
            if "No such file or directory" in r.stderr:  # the table is not loaded
                return NftState("unknown", digest("missing"))
            raise NftError("nft could not list the table")
        try:
            doc = json.loads(r.stdout)
        except ValueError as exc:
            raise NftError("nft output is not JSON") from exc
        mode = classify(doc, self._match)
        if mode == "unknown":
            canon = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
            return NftState("unknown", hashlib.sha256(canon).hexdigest())
        return NftState(mode, digest(render_ruleset(self._match, mode)))

    def _apply(self, mode: Literal["deny_all", "relaxed"]) -> None:
        r = self._runner.run([self._nft, "-f", "-"], transaction(self._match, mode))
        if r.returncode != 0:
            raise NftError("nft refused the ruleset")

    def apply_deny_all(self) -> None:
        self._apply("deny_all")

    def apply_relaxed(self) -> None:
        self._apply("relaxed")
