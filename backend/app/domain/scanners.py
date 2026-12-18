"""Closed, server-controlled scanner registry and deterministic mock scanner (Gate A).

Security invariants:
- Only explicitly allowlisted `(tool_id, tool_version)` pairs can be resolved.
- Callers cannot supply arbitrary executable paths, shell commands, Docker images,
  container flags, mounts, capabilities, or network modes.
- All scanner configuration input is validated against the scanner's strict schema.
- Mock scanner findings are unconditionally flagged `is_simulated=True` and never
  presented as real vulnerability discoveries.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Protocol
from uuid import NAMESPACE_URL, uuid5

from app.core.exceptions import ValidationAppError

MAX_SCANNER_OUTPUT_BYTES = 256 * 1024  # 256 KiB hard ceiling for raw output capture
MAX_PARSED_FINDINGS = 100
MOCK_SCANNER_ID = "mock-scanner"
MOCK_SCANNER_VERSION = "1.0.0"
MOCK_SCANNER_IMAGE = "cybersentinel/mock-scanner:1.0.0"


class ScannerNetworkPolicy(StrEnum):
    """Explicit, server-controlled container network policy."""

    NONE = "none"


class FindingSeverity(StrEnum):
    """Normalized severity levels for structured scanner findings."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class ScannerResourceLimits:
    """Immutable container resource and output bounds enforced by the runtime."""

    cpu_quota: float = 0.5
    memory_mb: int = 128
    pids_limit: int = 64
    tmpfs_mb: int = 16
    max_output_bytes: int = MAX_SCANNER_OUTPUT_BYTES
    default_timeout_seconds: int = 60
    max_timeout_seconds: int = 300

    def __post_init__(self) -> None:
        if self.cpu_quota <= 0 or self.cpu_quota > 2.0:
            raise ValidationAppError("Scanner cpu_quota must be within (0, 2.0].")
        if self.memory_mb < 32 or self.memory_mb > 1024:
            raise ValidationAppError("Scanner memory_mb must be within [32, 1024].")
        if self.pids_limit < 16 or self.pids_limit > 256:
            raise ValidationAppError("Scanner pids_limit must be within [16, 256].")
        if self.tmpfs_mb < 4 or self.tmpfs_mb > 64:
            raise ValidationAppError("Scanner tmpfs_mb must be within [4, 64].")
        if self.max_output_bytes < 1024 or self.max_output_bytes > 1024 * 1024:
            raise ValidationAppError("Scanner max_output_bytes must be within [1024, 1048576].")
        if self.default_timeout_seconds < 1 or (
            self.default_timeout_seconds > self.max_timeout_seconds
        ):
            raise ValidationAppError("Invalid scanner timeout bounds.")


@dataclass(frozen=True, slots=True)
class ScannerProfile:
    """Authoritative, immutable metadata for a registered scanner."""

    tool_id: str
    tool_version: str
    display_name: str
    description: str
    image_ref: str
    image_digest: str | None
    network_policy: ScannerNetworkPolicy
    resource_limits: ScannerResourceLimits
    is_simulated: bool
    output_format: str = "application/json"


@dataclass(frozen=True, slots=True)
class ParsedScannerFinding:
    """Validated structured finding parsed from scanner output."""

    stable_key: str
    title: str
    description: str
    severity: FindingSeverity
    affected_asset: str
    is_simulated: bool
    metadata: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class ParsedScannerOutput:
    """Validated structured output from a scanner execution."""

    scanner_id: str
    scanner_version: str
    is_simulated: bool
    findings: tuple[ParsedScannerFinding, ...]
    summary: str


class ScannerAdapter(Protocol):
    """Protocol implemented by every server-approved scanner adapter."""

    @property
    def profile(self) -> ScannerProfile: ...

    def validate_config(self, config: Mapping[str, Any]) -> Mapping[str, Any]: ...

    def build_container_env(
        self,
        *,
        validated_config: Mapping[str, Any],
        target_value: str,
        execution_id: str,
    ) -> Mapping[str, str]: ...

    def parse_output(
        self,
        *,
        stdout: bytes,
        stderr: bytes,
        target_value: str,
    ) -> ParsedScannerOutput: ...


_MOCK_ALLOWED_SCENARIOS: frozenset[str] = frozenset(
    {"baseline", "empty", "fail", "malformed", "oversized"}
)
_MOCK_ALLOWED_CONFIG_KEYS: frozenset[str] = frozenset({"scenario", "finding_count"})


class MockScannerAdapter:
    """Deterministic, non-network mock scanner running through the full runtime pipeline."""

    def __init__(
        self,
        *,
        image_ref: str = MOCK_SCANNER_IMAGE,
        image_digest: str | None = None,
    ) -> None:
        self._profile = ScannerProfile(
            tool_id=MOCK_SCANNER_ID,
            tool_version=MOCK_SCANNER_VERSION,
            display_name="Deterministic Mock Scanner",
            description=(
                "Isolated, non-network deterministic scanner that emits simulated findings "
                "for pipeline verification."
            ),
            image_ref=image_ref,
            image_digest=image_digest,
            network_policy=ScannerNetworkPolicy.NONE,
            resource_limits=ScannerResourceLimits(
                cpu_quota=0.5,
                memory_mb=128,
                pids_limit=32,
                tmpfs_mb=16,
                max_output_bytes=MAX_SCANNER_OUTPUT_BYTES,
                default_timeout_seconds=30,
                max_timeout_seconds=120,
            ),
            is_simulated=True,
        )

    @property
    def profile(self) -> ScannerProfile:
        return self._profile

    def validate_config(self, config: Mapping[str, Any]) -> Mapping[str, Any]:
        if not isinstance(config, Mapping):
            raise ValidationAppError("Mock scanner config must be a JSON object.")
        unknown = set(config.keys()) - _MOCK_ALLOWED_CONFIG_KEYS
        if unknown:
            raise ValidationAppError(
                f"Mock scanner config contains unsupported keys: {sorted(unknown)}."
            )

        scenario = config.get("scenario", "baseline")
        if not isinstance(scenario, str) or scenario not in _MOCK_ALLOWED_SCENARIOS:
            raise ValidationAppError(
                f"Mock scanner scenario must be one of {sorted(_MOCK_ALLOWED_SCENARIOS)}."
            )

        finding_count = config.get("finding_count", 2)
        if isinstance(finding_count, bool) or not isinstance(finding_count, int):
            raise ValidationAppError("Mock scanner finding_count must be an integer.")
        if finding_count < 0 or finding_count > 5:
            raise ValidationAppError("Mock scanner finding_count must be between 0 and 5.")
        if scenario == "empty":
            finding_count = 0

        return MappingProxyType({"scenario": scenario, "finding_count": finding_count})

    def build_container_env(
        self,
        *,
        validated_config: Mapping[str, Any],
        target_value: str,
        execution_id: str,
    ) -> Mapping[str, str]:
        return MappingProxyType(
            {
                "CS_MOCK_SCENARIO": str(validated_config["scenario"]),
                "CS_MOCK_FINDING_COUNT": str(validated_config["finding_count"]),
                "CS_TARGET_REF": target_value,
                "CS_EXECUTION_ID": execution_id,
            }
        )

    def parse_output(
        self,
        *,
        stdout: bytes,
        stderr: bytes,
        target_value: str,
    ) -> ParsedScannerOutput:
        _ = stderr
        if len(stdout) > self._profile.resource_limits.max_output_bytes:
            raise ValidationAppError("Mock scanner output exceeded maximum allowed size.")
        if not stdout.strip():
            raise ValidationAppError("Mock scanner produced empty output.")

        try:
            payload = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationAppError("Mock scanner output is not valid UTF-8 JSON.") from exc

        if not isinstance(payload, dict):
            raise ValidationAppError("Mock scanner output root must be a JSON object.")
        if payload.get("scanner_id") != MOCK_SCANNER_ID:
            raise ValidationAppError("Mock scanner output scanner_id mismatch.")
        if payload.get("scanner_version") != MOCK_SCANNER_VERSION:
            raise ValidationAppError("Mock scanner output scanner_version mismatch.")
        if payload.get("simulated") is not True:
            raise ValidationAppError("Mock scanner output must explicitly declare simulated=true.")

        raw_findings = payload.get("findings")
        if not isinstance(raw_findings, list):
            raise ValidationAppError("Mock scanner output findings must be a JSON list.")
        if len(raw_findings) > MAX_PARSED_FINDINGS:
            raise ValidationAppError("Mock scanner output exceeded maximum finding count.")

        parsed: list[ParsedScannerFinding] = []
        for idx, item in enumerate(raw_findings):
            if not isinstance(item, dict):
                raise ValidationAppError(f"Finding entry {idx} must be a JSON object.")
            if item.get("simulated") is not True:
                raise ValidationAppError(f"Finding entry {idx} must explicitly set simulated=true.")
            title = item.get("title")
            desc = item.get("description")
            sev_raw = item.get("severity")
            stable_key = item.get("stable_key")
            if (
                not isinstance(title, str)
                or not title.strip()
                or not isinstance(desc, str)
                or not desc.strip()
                or not isinstance(sev_raw, str)
                or not isinstance(stable_key, str)
                or not stable_key.strip()
            ):
                raise ValidationAppError(f"Finding entry {idx} is missing required text fields.")
            try:
                severity = FindingSeverity(sev_raw.lower())
            except ValueError as exc:
                raise ValidationAppError(
                    f"Finding entry {idx} has unsupported severity: {sev_raw!r}."
                ) from exc

            extra_meta = item.get("metadata", {})
            if not isinstance(extra_meta, dict):
                raise ValidationAppError(f"Finding entry {idx} metadata must be a JSON object.")

            parsed.append(
                ParsedScannerFinding(
                    stable_key=stable_key.strip(),
                    title=title.strip(),
                    description=desc.strip(),
                    severity=severity,
                    affected_asset=target_value,
                    is_simulated=True,
                    metadata=MappingProxyType(dict(extra_meta)),
                )
            )

        summary = payload.get("summary", "Deterministic mock scan completed.")
        if not isinstance(summary, str) or not summary.strip():
            raise ValidationAppError("Mock scanner output summary must be a non-empty string.")

        return ParsedScannerOutput(
            scanner_id=MOCK_SCANNER_ID,
            scanner_version=MOCK_SCANNER_VERSION,
            is_simulated=True,
            findings=tuple(parsed),
            summary=summary.strip(),
        )


def build_deterministic_mock_payload(
    *,
    scenario: str,
    finding_count: int,
    target_value: str,
) -> bytes:
    """Generate deterministic mock scanner JSON bytes (shared with container entrypoint)."""
    templates = (
        (
            "SIM-HEADER-001",
            "[SIMULATED] Missing Security Header Baseline",
            "Simulated finding verifying structured medium-severity reporting for target.",
            FindingSeverity.MEDIUM.value,
        ),
        (
            "SIM-TLS-002",
            "[SIMULATED] TLS Configuration Review Advisory",
            "Simulated finding verifying structured low-severity reporting for target.",
            FindingSeverity.LOW.value,
        ),
        (
            "SIM-INFO-003",
            "[SIMULATED] Service Fingerprint Notice",
            "Simulated informational finding for pipeline end-to-end verification.",
            FindingSeverity.INFO.value,
        ),
        (
            "SIM-AUTH-004",
            "[SIMULATED] Session Cookie Hardening Advisory",
            "Simulated high-severity finding for severity-sorting verification.",
            FindingSeverity.HIGH.value,
        ),
        (
            "SIM-CRIT-005",
            "[SIMULATED] Critical Finding Classification Probe",
            "Simulated critical-severity finding for report pipeline verification.",
            FindingSeverity.CRITICAL.value,
        ),
    )
    selected = [] if scenario == "empty" else templates[:finding_count]
    findings = [
        {
            "stable_key": str(uuid5(NAMESPACE_URL, f"{MOCK_SCANNER_ID}:{code}:{target_value}")),
            "code": code,
            "title": title,
            "description": desc,
            "severity": sev,
            "simulated": True,
            "metadata": {
                "scenario": scenario,
                "rule_code": code,
                "simulated_notice": "This finding is simulated by mock-scanner.",
            },
        }
        for code, title, desc, sev in selected
    ]
    payload = {
        "scanner_id": MOCK_SCANNER_ID,
        "scanner_version": MOCK_SCANNER_VERSION,
        "simulated": True,
        "scenario": scenario,
        "target_ref": target_value,
        "summary": f"Simulated mock-scanner ({scenario}) produced {len(findings)} finding(s).",
        "findings": findings,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class ClosedScannerRegistry:
    """Closed, allowlist-only registry of approved scanner adapters."""

    def __init__(self, adapters: tuple[ScannerAdapter, ...] | None = None) -> None:
        resolved = adapters if adapters is not None else (MockScannerAdapter(),)
        by_pair: dict[tuple[str, str], ScannerAdapter] = {}
        for adapter in resolved:
            key = (adapter.profile.tool_id, adapter.profile.tool_version)
            if key in by_pair:
                raise ValidationAppError(f"Duplicate scanner registration: {key!r}.")
            by_pair[key] = adapter
        self._adapters: Mapping[tuple[str, str], ScannerAdapter] = MappingProxyType(by_pair)

    def resolve(self, *, tool_id: str, tool_version: str) -> ScannerAdapter:
        """Resolve an explicitly allowlisted scanner adapter or fail closed."""
        adapter = self._adapters.get((tool_id, tool_version))
        if adapter is None:
            raise ValidationAppError(
                f"Scanner '{tool_id}' version '{tool_version}' is not registered in the "
                "approved scanner registry."
            )
        return adapter

    def list_profiles(self) -> tuple[ScannerProfile, ...]:
        return tuple(adapter.profile for adapter in self._adapters.values())
