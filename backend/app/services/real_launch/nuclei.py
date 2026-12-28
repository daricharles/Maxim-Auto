"""Nuclei adapter skeleton: planner, environment policy and a strict flat-output parser.

Status: a *skeleton*, not wired. Nothing in the live path imports this module, the default adapter
registry does not contain it, and the planner seam (``app.state.real_launch_planner``) is left at
``NoPlanner``. A plan from here can only ever become a launch through the hand-off, which still
needs ``assess_prelaunch``, every ``REAL_REQUIRED_CONTROLS`` flag, an engagement permitting
``real``, and ``"real"`` in the reaper's ``accepted_classes``. This module decides none of those.

What is deliberately *not* here (docs/adr/DRAFT-nuclei-first-adapter.md): no flag name, image
digest, checksum or template hash is hard-coded. They are not verified yet, and a value copied from
memory must never be pinned. They arrive as data in an :class:`ApprovedNucleiImage` (built from the
pinned binary's ``nuclei -h`` and an official checksum file); the shipped list is empty, which
denies. The JSONL field allow-list below is likewise a *candidate* until it is compared with the
output of the pinned binary; the parser rejects anything outside it rather than guessing.

Output contract (ADR-020 §22, owner decision "flat output"): the tool writes one regular file
directly in the output directory. The runtime's seccomp profile denies ``mkdir``/``mkdirat``, so a
tool that needs subdirectories is unsupported. The entrypoint must run under ``umask 022`` so the
file is ``0644`` and the reaper can harvest it without default ACLs (a ``0600`` file is refused
fail-closed by the harvester).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import stat
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.domain.execution_adapters import AdapterCapabilities
from app.domain.launch_decision import HostnameScopeBasis
from app.domain.scanners import (
    MAX_SCANNER_OUTPUT_BYTES,
    FindingSeverity,
    ParsedScannerFinding,
    ParsedScannerOutput,
    ScannerResourceLimits,
)
from app.services.network_policy import ExecutionNetworkMode
from app.services.real_launch.handoff import RealPlan

log = logging.getLogger(__name__)

TOOL_ID = "nuclei"
ADAPTER_VERSION = "0.0.0-skeleton"
ENTRYPOINT_ID = "nuclei-http-v1"
OUTPUT_FILE = "results.jsonl"  # the one file, directly in the output directory
REQUIRED_UMASK = "022"

# Resource and output bounds (the runtime enforces them; the parser repeats the output bound).
LIMITS = ScannerResourceLimits(
    cpu_quota=1.0,
    memory_mb=512,
    pids_limit=128,
    tmpfs_mb=32,
    max_output_bytes=MAX_SCANNER_OUTPUT_BYTES,
    default_timeout_seconds=120,
    max_timeout_seconds=600,
)

CAPABILITIES = AdapterCapabilities(
    tool_id=TOOL_ID,
    tool_version=ADAPTER_VERSION,
    display_name="Nuclei (HTTP, loopback fixture)",
    pinned_commit_sha=None,  # set from the verified release; unknown today
    supported_target_types=("url",),
    requires_llm_broker=False,
    requires_temporal_sidecar=False,
    requires_source_mount_ro=False,
    network_mode=ExecutionNetworkMode.INTERNAL_ONLY,
    output_formats=("jsonl",),
    resource_limits=LIMITS,
    is_simulated=False,
)

# -- approved image entry (data, not code) ---------------------------------------------------------

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_FLAG = re.compile(r"^-{1,2}[a-z][a-z0-9-]{0,40}$")
_VALUE = re.compile(r"^[A-Za-z0-9._:/=,@+-]{1,128}$")

# Every slot a closed argument registry must fill (the ADR's "needed from `nuclei -h`" list).
FIXED_SLOTS = (
    "jsonl",
    "no_update_check",
    "no_template_update",
    "no_interactsh",
    "no_config",
    "protocol_http",
    "templates",
    "rate_limit",
    "concurrency",
    "timeout",
)
VALUE_SLOTS = ("target", "output")  # a flag only; the planner appends the checked value
REQUIRED_SLOTS = (*FIXED_SLOTS, *VALUE_SLOTS)

# Words that name an intrusive or out-of-band mode. A registry fragment containing one is refused,
# whatever flag spelling the pinned binary uses (templates of these kinds are excluded by design).
PROHIBITED_WORDS = (
    "headless",
    "code",
    "dast",
    "fuzz",
    "javascript",
    "interactsh",
    "oast",
    "proxy",
    "update",
    "upload",
    "dashboard",
    "cloud",
    "stream",
    "exec",
    "shell",
    "file-protocol",
    "ssl",
    "tls",
    "dns",
    "tcp",
    "whois",
    "websocket",
)
# These words are the *negations* ("-no-interactsh", "-duc", "-disable-update-check"): allowed only
# when the fragment is the registry slot that disables the feature.
_NEGATING_SLOTS = {
    "no_update_check": ("update",),
    "no_template_update": ("update",),
    "no_interactsh": ("interactsh", "oast"),
}


@dataclass(frozen=True, slots=True)
class ApprovedNucleiImage:
    """One reviewed image. All fields are attestations a human verified; none is discovered."""

    image_digest: str
    binary_version: str
    template_set_hash: str  # one hash over the copied-in template files (build time only)
    entrypoint_umask: str  # what the baked entrypoint sets; must be REQUIRED_UMASK
    arg_registry: Mapping[str, tuple[str, ...]]  # slot -> argv fragment (closed)
    entrypoint_id: str = ENTRYPOINT_ID
    output_file: str = OUTPUT_FILE
    non_root: bool = True
    read_only_root: bool = True
    has_shell_entrypoint: bool = False


APPROVED_IMAGES: tuple[ApprovedNucleiImage, ...] = ()  # shipped empty: everything is denied


# -- environment policy ----------------------------------------------------------------------------


def flat_output_violation(name: str) -> str | None:
    """A reason when ``name`` is not one plain file name directly in the output directory."""
    if "/" in name or "\\" in name or "\x00" in name:
        return "output_path_nested"
    if not name or name in (".", "..") or name.startswith("."):
        return "output_name_invalid"
    if len(name) > 64 or not re.fullmatch(r"[A-Za-z0-9._-]+", name):
        return "output_name_invalid"
    return None


def reaper_readable(mode: int) -> bool:
    """Whether a harvested file's mode is acceptable: a regular, group/other-readable file.

    Mirrors the harvester's fail-closed rule: a ``0600`` file (a tool that did not run under
    ``umask 022``) is refused.
    """
    return stat.S_ISREG(mode) and bool(mode & stat.S_IRGRP) and bool(mode & stat.S_IROTH)


def environment_violations(
    adapter: AdapterCapabilities, image: ApprovedNucleiImage, observed_digest: str | None
) -> tuple[str, ...]:
    """Reasons the adapter or image breaks the environment policy. Empty means none found.

    This is a *check on our own declaration*, not an authorization: the engagement policy, the
    fence and the reaper still decide independently.
    """
    out: list[str] = []
    if adapter.is_simulated:
        out.append("adapter_simulated")
    if adapter.network_mode is not ExecutionNetworkMode.INTERNAL_ONLY:
        out.append("network_mode_not_internal_only")
    if adapter.requires_source_mount_ro:
        out.append("source_mount_declared")
    if adapter.requires_temporal_sidecar:
        out.append("sidecar_declared")
    if adapter.requires_llm_broker:
        out.append("llm_broker_declared")
    if adapter.supported_target_types != ("url",):
        out.append("target_types_not_url_only")
    if not _DIGEST.fullmatch(image.image_digest):
        out.append("image_digest_invalid")
    elif observed_digest is None or observed_digest != image.image_digest:
        out.append("image_digest_mismatch")
    if not _HEX64.fullmatch(image.template_set_hash):
        out.append("template_set_hash_invalid")
    if image.entrypoint_umask != REQUIRED_UMASK:
        out.append("entrypoint_umask_not_022")
    if image.has_shell_entrypoint:
        out.append("shell_entrypoint")
    if not image.non_root:
        out.append("image_runs_as_root")
    if not image.read_only_root:
        out.append("root_filesystem_writable")
    if (why := flat_output_violation(image.output_file)) is not None:
        out.append(why)
    out.extend(_registry_violations(image.arg_registry))
    return tuple(dict.fromkeys(out))


def _registry_violations(registry: Mapping[str, tuple[str, ...]]) -> list[str]:
    out: list[str] = []
    if set(registry) != set(REQUIRED_SLOTS):
        out.append("arg_registry_not_closed")  # a missing slot, or one we never defined
    for slot, fragment in registry.items():
        if slot not in REQUIRED_SLOTS:
            continue
        if not fragment or len(fragment) > 4:
            out.append(f"arg_registry_slot_invalid:{slot}")
            continue
        for index, part in enumerate(fragment):
            ok = _FLAG.fullmatch(part) if index == 0 else _VALUE.fullmatch(part)
            if not ok or part.startswith("-") != (index == 0):
                out.append(f"arg_registry_slot_invalid:{slot}")
                break
        if slot in VALUE_SLOTS and len(fragment) != 1:
            out.append(f"arg_registry_slot_invalid:{slot}")  # a flag only; the value is checked
        allowed = _NEGATING_SLOTS.get(slot, ())
        lowered = " ".join(fragment).lower()
        for word in PROHIBITED_WORDS:
            if word in lowered and word not in allowed:
                out.append(f"arg_prohibited:{slot}")
                break
    return out


# -- target shape (not authorization) --------------------------------------------------------------

_LOOPBACK = "127.0.0.1"


def loopback_target_violation(url: str) -> str | None:
    """The first target is a plain-HTTP loopback fixture; anything else is not planned here.

    Shape only. Whether the target is authorized and in scope is the engagement policy's decision,
    taken again at the fence; reachability or a matching shape proves nothing.
    """
    if len(url) > 256 or any(ord(c) < 0x21 or ord(c) > 0x7E for c in url):
        return "target_invalid"
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return "target_invalid"
    if parts.scheme != "http":
        return "target_scheme_not_http"
    if parts.username is not None or parts.password is not None or parts.hostname != _LOOPBACK:
        return "target_not_loopback_fixture"
    if port is None or not 1024 <= port <= 65535:
        return "target_port_invalid"
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return "target_not_a_bare_origin"
    return None


# -- planner ---------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PlannedTarget:
    """What the policy layer supplies for an execution (this module never invents either field)."""

    url: str
    pinned_target_set_hash: str  # of the resolved, authorized destination set


TargetSource = Callable[[str], Awaitable[PlannedTarget | None]]
ObservedDigest = Callable[[ApprovedNucleiImage], Awaitable[str | None]]


@dataclass(slots=True)
class NucleiPlanner:
    """Implements ``RealLaunchPlanner``. Refuses (returns ``None``) on any doubt; never raises."""

    targets: TargetSource
    observed_digest: ObservedDigest  # asks the runtime for the digest of the local image
    approved: tuple[ApprovedNucleiImage, ...] = field(default_factory=lambda: APPROVED_IMAGES)
    refusals: dict[str, str] = field(default_factory=dict)  # execution_id -> last reason

    async def plan(self, execution_id: str) -> RealPlan | None:
        plan, reason = await self.plan_or_reason(execution_id)
        if plan is None:
            self.refusals[execution_id] = reason
            log.warning("nuclei_plan_refused", extra={"reason": reason})
        return plan

    async def plan_or_reason(self, execution_id: str) -> tuple[RealPlan | None, str]:
        if not self.approved:
            return None, "no_approved_image"
        image = self.approved[0]  # one reviewed image at a time; the first is the only candidate
        target = await self.targets(execution_id)
        if target is None:
            return None, "target_unavailable"
        if (why := loopback_target_violation(target.url)) is not None:
            return None, why
        if not _HEX64.fullmatch(target.pinned_target_set_hash):
            return None, "pinned_target_set_invalid"
        observed = await self.observed_digest(image)
        if violations := environment_violations(CAPABILITIES, image, observed):
            return None, violations[0]
        return (
            RealPlan(
                adapter=CAPABILITIES,
                image_digest=image.image_digest,
                entrypoint_id=image.entrypoint_id,
                args=build_args(image, target.url),
                env={},  # nothing from the host reaches the tool
                hostname_scope_basis=HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET,
                pinned_target_set_hash=target.pinned_target_set_hash,
            ),
            "",
        )


def build_args(image: ApprovedNucleiImage, target_url: str) -> tuple[str, ...]:
    """Registry fragments in a fixed order, then the checked target and the flat output name."""
    reg = image.arg_registry
    args: list[str] = []
    for slot in FIXED_SLOTS:
        args.extend(reg[slot])
    args.extend((*reg["target"], target_url))
    args.extend((*reg["output"], image.output_file))  # relative: the entrypoint's cwd is the output
    return tuple(args)


# -- strict flat-output JSONL parser ---------------------------------------------------------------

MAX_LINE_BYTES = 16 * 1024
MAX_LINES = 1000
MAX_DEPTH = 6
MAX_STRING = 2048
MAX_TAGS = 32

# CANDIDATE allow-list: compare with the pinned binary's output before relying on it.
_TOP_FIELDS = frozenset(
    {
        "template-id",
        "info",
        "type",
        "host",
        "matched-at",
        "ip",
        "timestamp",
        "matcher-name",
        "matcher-status",
        "extracted-results",
    }
)
_REQUIRED_TOP = frozenset({"template-id", "info", "type", "host", "timestamp"})
_INFO_FIELDS = frozenset({"name", "severity", "description", "tags", "reference", "author"})
_SEVERITY = {s.value: s for s in FindingSeverity}


@dataclass(frozen=True, slots=True)
class NucleiRecord:
    line: int
    template_id: str
    name: str
    severity: FindingSeverity
    type: str
    host: str
    matched_at: str
    timestamp: str
    ip: str | None = None
    description: str = ""
    tags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ParseError:
    line: int  # 0 for a whole-output refusal
    code: str


@dataclass(frozen=True, slots=True)
class NucleiParseResult:
    """Records and errors side by side; the caller keeps the raw bytes, this holds their hash."""

    records: tuple[NucleiRecord, ...]
    errors: tuple[ParseError, ...]
    raw_sha256: str
    raw_bytes: int

    @property
    def clean(self) -> bool:
        return not self.errors


def parse_flat_output(
    raw: bytes, *, target_url: str, max_bytes: int = LIMITS.max_output_bytes
) -> NucleiParseResult:
    """Parse the one output file. Never raises; every rejected line becomes a ``ParseError``.

    Oversized output is refused as a whole (no partial trust in a truncated file). Records whose
    host is not the planned target are rejected too: tool output never widens scope.
    """
    digest, size = hashlib.sha256(raw).hexdigest(), len(raw)
    if size > max_bytes:
        return NucleiParseResult((), (ParseError(0, "output_too_large"),), digest, size)
    try:
        target = urlsplit(target_url)
        target_host, target_port = target.hostname, target.port
    except ValueError:
        return NucleiParseResult((), (ParseError(0, "target_invalid"),), digest, size)
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()  # one trailing newline is normal
    if len(lines) > MAX_LINES:
        return NucleiParseResult((), (ParseError(0, "too_many_lines"),), digest, size)
    records: list[NucleiRecord] = []
    errors: list[ParseError] = []
    for number, line in enumerate(lines, start=1):
        outcome = _parse_line(number, line, target_host, target_port)
        if isinstance(outcome, ParseError):
            errors.append(outcome)
        else:
            records.append(outcome)
    return NucleiParseResult(tuple(records), tuple(errors), digest, size)


def _parse_line(
    number: int, line: bytes, target_host: str | None, target_port: int | None
) -> NucleiRecord | ParseError:
    def bad(code: str) -> ParseError:
        return ParseError(number, code)

    if not line.strip():
        return bad("empty_line")
    if len(line) > MAX_LINE_BYTES:
        return bad("line_too_long")
    try:
        text = line.decode("utf-8")
        doc = json.loads(text, object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return bad("malformed_json")
    if not isinstance(doc, dict):
        return bad("not_an_object")
    if _depth(doc) > MAX_DEPTH:
        return bad("too_deep")
    if unexpected := set(doc) - _TOP_FIELDS:
        return bad(f"unexpected_field:{sorted(unexpected)[0][:40]}")
    if missing := _REQUIRED_TOP - set(doc):
        return bad(f"missing_field:{sorted(missing)[0]}")
    info = doc["info"]
    if not isinstance(info, dict):
        return bad("info_not_an_object")
    if unexpected_info := set(info) - _INFO_FIELDS:
        return bad(f"unexpected_info_field:{sorted(unexpected_info)[0][:40]}")
    if "name" not in info or "severity" not in info:
        return bad("missing_info_field")
    severity = _SEVERITY.get(info["severity"]) if isinstance(info["severity"], str) else None
    if severity is None:
        return bad("severity_unknown")
    strings = {
        "template-id": doc["template-id"],
        "type": doc["type"],
        "host": doc["host"],
        "timestamp": doc["timestamp"],
        "name": info["name"],
        "matched-at": doc.get("matched-at", doc["host"]),
        "ip": doc.get("ip", ""),
        "description": info.get("description", ""),
    }
    for key, value in strings.items():
        if not isinstance(value, str) or len(value) > MAX_STRING or _has_control(value):
            return bad(f"field_invalid:{key}")
    for key in ("template-id", "type", "host", "timestamp", "name"):
        if not strings[key]:
            return bad(f"field_empty:{key}")
    tags = info.get("tags", [])
    if (
        not isinstance(tags, list)
        or len(tags) > MAX_TAGS
        or any(not isinstance(t, str) or len(t) > 64 or _has_control(t) for t in tags)
    ):
        return bad("tags_invalid")
    for hostkey in ("host", "matched-at"):
        if not _same_origin(strings[hostkey], target_host, target_port):
            return bad("host_outside_target")
    return NucleiRecord(
        line=number,
        template_id=strings["template-id"],
        name=strings["name"],
        severity=severity,
        type=strings["type"],
        host=strings["host"],
        matched_at=strings["matched-at"],
        timestamp=strings["timestamp"],
        ip=strings["ip"] or None,
        description=strings["description"],
        tags=tuple(tags),
    )


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _depth(value: object, level: int = 1) -> int:
    if isinstance(value, dict):
        return max((_depth(v, level + 1) for v in value.values()), default=level)
    if isinstance(value, list):
        return max((_depth(v, level + 1) for v in value), default=level)
    return level


def _has_control(value: str) -> bool:
    return any(ord(c) < 0x20 or ord(c) == 0x7F for c in value)


def _same_origin(value: str, host: str | None, port: int | None) -> bool:
    """``host`` or ``matched-at`` must name the planned origin (bare ``host:port`` or a URL)."""
    try:
        parts = urlsplit(value if "://" in value else f"http://{value}")
        return (
            parts.scheme == "http"
            and parts.username is None
            and parts.hostname == host
            and parts.port == port
        )
    except ValueError:
        return False


def to_scanner_output(result: NucleiParseResult, *, tool_version: str) -> ParsedScannerOutput:
    """Normalized findings (analysis input); the raw file and the parse errors stay separate."""
    findings = tuple(
        ParsedScannerFinding(
            stable_key=hashlib.sha256(f"{r.template_id}\n{r.matched_at}".encode()).hexdigest()[:32],
            title=r.name,
            description=r.description,
            severity=r.severity,
            affected_asset=r.matched_at,
            is_simulated=False,
            metadata={
                "template_id": r.template_id,
                "type": r.type,
                "source_line": r.line,
                "tags": list(r.tags),
                "verification": "unverified",  # the tool's claim; nothing re-checked it
            },
        )
        for r in result.records
    )
    return ParsedScannerOutput(
        scanner_id=TOOL_ID,
        scanner_version=tool_version,
        is_simulated=False,
        findings=findings,
        summary=(
            f"{len(findings)} finding(s) parsed, {len(result.errors)} line(s) rejected; "
            f"raw output sha256 {result.raw_sha256}"
        ),
    )
