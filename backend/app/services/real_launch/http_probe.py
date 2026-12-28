"""The first real tool: ``cs-http-probe``, a minimal flat-output HTTP probe (ADR-020 U-1).

Status: *not wired*. The shipped approved-image list is empty and the planner seam stays at
``NoPlanner`` unless a deployment installs :class:`HttpProbePlanner`; a plan from here can only
become a launch through the hand-off, which still needs ``assess_prelaunch``, every
``REAL_REQUIRED_CONTROLS`` flag, an engagement permitting ``real`` and ``"real"`` in the reaper's
``accepted_classes``. This module decides none of those and invents no digest.

Why this tool: it needs no directory, no writable HOME and no ``mkdir``, so it runs under the
runtime's global seccomp ``mkdir``/``mkdirat`` denial and the flat output mount without weakening
either (Nuclei v3.11.1 does not; see deploy/lab/README.md, Session F). It writes one line of
``cs-http-probe/1`` JSON to ``/mnt/output/results.jsonl`` and nothing else. The recipe is in
``execution/images/http-probe``.

Everything the tool wrote is untrusted: the parser accepts exactly the schema below, rejects extra,
duplicate or mistyped fields, and the planned target must equal the reported ``url``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from app.domain.execution_adapters import AdapterCapabilities
from app.domain.launch_decision import HostnameScopeBasis
from app.domain.scanners import (
    FindingSeverity,
    ParsedScannerFinding,
    ParsedScannerOutput,
    ScannerResourceLimits,
)
from app.services.network_policy import ExecutionNetworkMode
from app.services.real_launch.builder import EgressPins
from app.services.real_launch.handoff import RealPlan
from app.services.real_launch.harvest import HarvestResult
from app.services.real_launch.nuclei import (
    REQUIRED_UMASK,
    PlannedTarget,
    TargetSource,
    flat_output_violation,
)
from app.services.real_launch.supervisor import Interpreted, Interpreter

log = logging.getLogger(__name__)

TOOL_ID = "http-probe"
ADAPTER_VERSION = "1.0.0"
ENTRYPOINT_ID = "http-probe-v1"
# The argv the creation broker's closed ``entrypoints`` map must hold for ENTRYPOINT_ID. The backend
# config repeats it and startup refuses a mismatch (the broker's own policy still decides).
BROKER_ENTRYPOINT = ("/usr/local/bin/cs-umask-exec", "/usr/local/bin/cs-http-probe")
# The probe reaches its target only through the egress proxy: the broker mounts the runtime
# directory at /mnt/runtime and the probe finds the socket and the credential file there (fixed
# paths in the binary, so no path comes from a request). ``--egress`` selects that mode.
EGRESS_ARGS = ("--egress",)
OUTPUT_FILE = "results.jsonl"
SCHEMA = "cs-http-probe/1"
MAX_OUTPUT_BYTES = 4096

LIMITS = ScannerResourceLimits(
    cpu_quota=0.5,
    memory_mb=64,
    pids_limit=16,
    tmpfs_mb=4,
    max_output_bytes=MAX_OUTPUT_BYTES,
    default_timeout_seconds=60,
    max_timeout_seconds=120,
)

CAPABILITIES = AdapterCapabilities(
    tool_id=TOOL_ID,
    tool_version=ADAPTER_VERSION,
    display_name="HTTP probe (loopback fixture)",
    pinned_commit_sha=None,
    supported_target_types=("url",),
    requires_llm_broker=False,
    requires_temporal_sidecar=False,
    requires_source_mount_ro=False,
    network_mode=ExecutionNetworkMode.INTERNAL_ONLY,
    output_formats=("jsonl",),
    resource_limits=LIMITS,
    is_simulated=False,
)

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class ApprovedProbeImage:
    """One reviewed image: an attestation a human verified, supplied as data, never discovered."""

    image_digest: str
    entrypoint_umask: str  # what the baked cs-umask-exec sets; must be REQUIRED_UMASK
    entrypoint_id: str = ENTRYPOINT_ID
    output_file: str = OUTPUT_FILE
    non_root: bool = True
    read_only_root: bool = True
    has_shell_entrypoint: bool = False


APPROVED_IMAGES: tuple[ApprovedProbeImage, ...] = ()  # shipped empty: everything is denied

ObservedDigest = Callable[[ApprovedProbeImage], Awaitable[str | None]]


def target_violation(url: str) -> tuple[str | None, EgressPins | None]:
    """Shape of a probe target: a bare ``http://<IPv4 literal>:<port>`` origin, never loopback.

    Returns the pinned destination the egress proxy will be allowed to dial. Shape only: whether
    the address is reachable by policy (private ranges need the engagement's opt-in; link-local and
    metadata addresses never) is the egress scope's check, and whether the target is authorized is
    the engagement policy's decision, taken again at the fence.
    """
    if len(url) > 64 or any(ord(c) < 0x21 or ord(c) > 0x7E for c in url):
        return "target_invalid", None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return "target_invalid", None
    if parts.scheme != "http":
        return "target_scheme_not_http", None
    if parts.username is not None or parts.password is not None:
        return "target_invalid", None
    try:
        ip = ipaddress.IPv4Address(parts.hostname or "")
    except ValueError:
        return "target_not_ipv4_literal", None
    if str(ip) != parts.hostname:
        return "target_invalid", None
    if ip.is_loopback:
        return "target_loopback_not_proxyable", None  # the proxy's address policy refuses it
    if port is None or not 1 <= port <= 65535:
        return "target_port_invalid", None
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return "target_not_a_bare_origin", None
    return None, EgressPins(str(ip), port)


def environment_violations(
    adapter: AdapterCapabilities, image: ApprovedProbeImage, observed_digest: str | None
) -> tuple[str, ...]:
    """Reasons our own declaration breaks the environment policy. Not an authorization."""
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
    return tuple(dict.fromkeys(out))


@dataclass(slots=True)
class HttpProbePlanner:
    """Implements ``RealLaunchPlanner``. Refuses (returns ``None``) on any doubt; never raises."""

    targets: TargetSource
    observed_digest: ObservedDigest
    approved: tuple[ApprovedProbeImage, ...] = field(default_factory=lambda: APPROVED_IMAGES)
    refusals: dict[str, str] = field(default_factory=dict)
    planned_urls: dict[str, str] = field(default_factory=dict)  # execution_id -> planned target

    async def plan(self, execution_id: str) -> RealPlan | None:
        plan, reason = await self.plan_or_reason(execution_id)
        if plan is None:
            self.refusals[execution_id] = reason
            log.warning("http_probe_plan_refused", extra={"reason": reason})
        return plan

    async def plan_or_reason(self, execution_id: str) -> tuple[RealPlan | None, str]:
        if not self.approved:
            return None, "no_approved_image"
        image = self.approved[0]
        target: PlannedTarget | None = await self.targets(execution_id)
        if target is None:
            return None, "target_unavailable"
        why, pins = target_violation(target.url)
        if why is not None or pins is None:
            return None, why or "target_invalid"
        if not _HEX64.fullmatch(target.pinned_target_set_hash):
            return None, "pinned_target_set_invalid"
        if target.pinned_target_set_hash != pins.set_hash():
            return None, "pinned_target_set_mismatch"
        observed = await self.observed_digest(image)
        if violations := environment_violations(CAPABILITIES, image, observed):
            return None, violations[0]
        self.planned_urls[execution_id] = target.url
        return (
            RealPlan(
                adapter=CAPABILITIES,
                image_digest=image.image_digest,
                entrypoint_id=image.entrypoint_id,
                args=(*EGRESS_ARGS, target.url),  # the broker owns the entrypoint argv
                env={},
                hostname_scope_basis=HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET,
                pinned_target_set_hash=target.pinned_target_set_hash,
                egress=pins,
            ),
            "",
        )


# -- strict parser ---------------------------------------------------------------------------------

_ERRORS = frozenset({"invalid_target", "connect_failed", "timeout", "bad_response", "io_error"})
_OK_FIELDS = frozenset({"schema", "url", "status", "bytes", "server", "elapsed_ms"})
_ERR_FIELDS = frozenset({"schema", "url", "error"})
_SERVER = re.compile(r"^[\x20-\x7e]{0,128}$")


@dataclass(frozen=True, slots=True)
class ProbeRecord:
    url: str
    status: int | None  # None for a tool-reported failure
    bytes_read: int | None
    server: str | None
    elapsed_ms: int | None
    error: str | None


@dataclass(frozen=True, slots=True)
class ProbeParseResult:
    record: ProbeRecord | None
    errors: tuple[str, ...]  # stable reason codes; recorded, never dropped
    raw_sha256: str


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate_key")
        out[key] = value
    return out


def _is_int(value: object, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def parse_output(raw: bytes, *, planned_url: str) -> ProbeParseResult:
    """Exactly one ``cs-http-probe/1`` line whose ``url`` is the planned target, else errors."""
    digest = hashlib.sha256(raw).hexdigest()

    def bad(code: str) -> ProbeParseResult:
        return ProbeParseResult(None, (code,), digest)

    if not raw:
        return bad("output_empty")
    if len(raw) > MAX_OUTPUT_BYTES:
        return bad("output_too_large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return bad("output_not_utf8")
    if not text.endswith("\n") or "\n" in text[:-1] or "\r" in text:
        return bad("output_not_one_line")
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicates)
    except ValueError:
        return bad("line_not_json")
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        return bad("schema_mismatch")
    url = doc.get("url")
    if not isinstance(url, str) or url != planned_url:
        return bad("url_not_the_planned_target")
    keys = set(doc)
    if keys == _ERR_FIELDS:
        error = doc["error"]
        if not isinstance(error, str) or error not in _ERRORS:
            return bad("error_code_unknown")
        return ProbeParseResult(ProbeRecord(url, None, None, None, None, error), (), digest)
    if keys != _OK_FIELDS:
        return bad("fields_not_exact")
    status, size, server, elapsed = doc["status"], doc["bytes"], doc["server"], doc["elapsed_ms"]
    if not _is_int(status, 100, 599):
        return bad("status_invalid")
    if not _is_int(size, 0, 65536):
        return bad("bytes_invalid")
    if not _is_int(elapsed, 0, 3_600_000):
        return bad("elapsed_invalid")
    if not isinstance(server, str) or not _SERVER.fullmatch(server):
        return bad("server_invalid")
    return ProbeParseResult(ProbeRecord(url, status, size, server, elapsed, None), (), digest)


def to_scanner_output(result: ProbeParseResult) -> ParsedScannerOutput:
    """An informational, unverified finding for a response; nothing for a tool-reported failure."""
    rec = result.record
    findings: tuple[ParsedScannerFinding, ...] = ()
    if rec is not None and rec.status is not None:
        findings = (
            ParsedScannerFinding(
                stable_key=hashlib.sha256(f"{TOOL_ID}\n{rec.url}".encode()).hexdigest()[:32],
                title=f"HTTP service answered with status {rec.status}",
                description=(
                    f"A GET / to {rec.url} returned status {rec.status} ({rec.bytes_read} bytes "
                    f"read, server banner {rec.server!r}). This is an observation, not a "
                    "vulnerability."
                ),
                severity=FindingSeverity.INFO,
                affected_asset=rec.url,
                is_simulated=False,
                metadata={
                    "status": rec.status,
                    "bytes": rec.bytes_read,
                    "server": rec.server,
                    "elapsed_ms": rec.elapsed_ms,
                    "verification": "unverified",  # the tool's claim; nothing re-checked it
                },
            ),
        )
    outcome = (
        "no record"
        if rec is None
        else f"tool reported {rec.error}"
        if rec.error is not None
        else f"status {rec.status}"
    )
    return ParsedScannerOutput(
        scanner_id=TOOL_ID,
        scanner_version=ADAPTER_VERSION,
        is_simulated=False,
        findings=findings,
        summary=(
            f"{len(findings)} finding(s); probe outcome: {outcome}; "
            f"{len(result.errors)} parse error(s); raw output sha256 {result.raw_sha256}"
        ),
    )


# -- harvest -> result -----------------------------------------------------------------------------


def interpret_harvest(planned_url: Callable[[str], str | None]) -> Interpreter:
    """The supervisor's interpreter for this tool (see ``supervisor.Interpreted``)."""

    def interpret(execution_id: str, harvest: HarvestResult) -> Interpreted:
        codes = [f"harvest_rejected_{reason}" for _path, reason in harvest.rejected]
        names = sorted(path for path, _size, _digest in harvest.files)
        if names != [OUTPUT_FILE]:
            return Interpreted(None, b"", (*codes, "output_files_unexpected"))
        url = planned_url(execution_id)
        if url is None:
            return Interpreted(None, b"", (*codes, "planned_target_unknown"))
        try:
            with (harvest.destination / OUTPUT_FILE).open("rb") as fh:
                raw = fh.read(MAX_OUTPUT_BYTES + 1)
        except OSError:
            return Interpreted(None, b"", (*codes, "output_unreadable"))
        parsed = parse_output(raw, planned_url=url)
        codes.extend(parsed.errors)
        if parsed.record is not None and parsed.record.error is not None:
            codes.append(f"tool_reported_{parsed.record.error}")
        if codes:
            return Interpreted(None, raw, tuple(codes))
        return Interpreted(to_scanner_output(parsed), raw)

    return interpret
