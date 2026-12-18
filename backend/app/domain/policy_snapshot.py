"""Versioned, immutable policy snapshot domain models, canonical serializer, and verifier.

Phase 3B.4 — Immutable Policy Snapshots:
- Pure domain logic: zero database, DNS, HTTP, Docker, or system-clock I/O.
- Single authoritative canonical JSON serializer + SHA-256 digest function.
- Explicit schema-version dispatch supporting historical readability without rewriting
  stored payloads or making historical/stale snapshots execution-eligible.
- Important security distinction: SHA-256 provides integrity detection against accidental
  corruption or single-field modification, NOT tamper-proof cryptographic storage against
  a privileged attacker who can modify both payload and stored digest.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any
from uuid import UUID

from app.core.exceptions import ValidationAppError
from app.domain.address_policy import (
    ADDRESS_CLASSIFIER_VERSION,
    AddressCategory,
    AddressFamily,
    AddressPolicyTier,
    normalize_ip_address,
)
from app.domain.dns_policy import (
    DNS_POLICY_VERSION,
    MAX_PIN_TTL_SECONDS,
    DNSRecordType,
    DNSValidationResult,
    DNSValidationStatus,
)
from app.domain.engagements import (
    AuthorizationRecord,
    EngagementRecord,
    EngagementStatus,
    RedirectPolicy,
    TargetRecord,
    TargetType,
)
from app.domain.policy import (
    POLICY_ENGINE_VERSION,
    PolicyCheckpoint,
    PolicyDecision,
    PolicyOutcome,
    PolicyReasonCode,
    ScopeExclusionRecord,
)
from app.domain.scope_matcher import SCOPE_MATCHER_VERSION
from app.domain.target_canonicalizer import canonicalize_hostname, canonicalize_target_value

SNAPSHOT_SCHEMA_VERSION_CURRENT = "1.0"
SUPPORTED_SNAPSHOT_SCHEMA_VERSIONS: frozenset[str] = frozenset({SNAPSHOT_SCHEMA_VERSION_CURRENT})
KNOWN_POLICY_ENGINE_VERSIONS: frozenset[str] = frozenset({"3b.1", POLICY_ENGINE_VERSION})
KNOWN_SCOPE_MATCHER_VERSIONS: frozenset[str] = frozenset({SCOPE_MATCHER_VERSION})
KNOWN_ADDRESS_CLASSIFIER_VERSIONS: frozenset[str] = frozenset({ADDRESS_CLASSIFIER_VERSION})
KNOWN_DNS_POLICY_VERSIONS: frozenset[str] = frozenset({DNS_POLICY_VERSION})

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class SnapshotVerificationStatus(StrEnum):
    """Typed outcome of pure policy-snapshot integrity and version verification."""

    VALID = "valid"
    HASH_MISMATCH = "hash_mismatch"
    INVALID_SCHEMA = "invalid_schema"
    UNSUPPORTED_SCHEMA_VERSION = "unsupported_schema_version"
    INVALID_CONTENT = "invalid_content"
    UNSUPPORTED_POLICY_VERSION = "unsupported_policy_version"
    STALE_POLICY_VERSION = "stale_policy_version"


@dataclass(frozen=True, slots=True)
class StoredPolicySnapshot:
    """Immutable persisted representation of a policy snapshot record."""

    id: str
    engagement_id: str
    target_id: str
    checkpoint: PolicyCheckpoint
    schema_version: str
    policy_engine_version: str
    scope_matcher_version: str
    address_classifier_version: str
    dns_policy_version: str | None
    resolver_version: str | None
    decision_outcome: PolicyOutcome
    allows_execution: bool
    canonical_json: str
    sha256_digest: str
    captured_at: datetime


@dataclass(frozen=True, slots=True)
class SnapshotVerificationResult:
    """Deterministic result of verifying a stored canonical policy snapshot."""

    status: SnapshotVerificationStatus
    snapshot_id: str | None
    schema_version: str | None
    computed_sha256: str | None
    expected_sha256: str | None
    is_current_policy_version: bool
    allows_execution: bool
    reason: str
    parsed_payload: dict[str, Any] | None = None

    @property
    def is_integrity_valid(self) -> bool:
        """Return True iff the stored payload is structurally valid and matches its SHA-256."""
        return self.status in (
            SnapshotVerificationStatus.VALID,
            SnapshotVerificationStatus.STALE_POLICY_VERSION,
        )


def _format_utc(ts: datetime) -> str:
    if not isinstance(ts, datetime) or ts.tzinfo is None:
        raise ValidationAppError("Snapshot timestamps must be timezone-aware UTC datetimes.")
    return ts.astimezone(UTC).isoformat()


def _format_optional_utc(ts: datetime | None) -> str | None:
    return _format_utc(ts) if ts is not None else None


def _parse_tz_aware_iso(value: Any, *, field_name: str) -> datetime:
    """Parse an ISO-8601 timestamp string and require an explicit timezone offset."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationAppError(f"Snapshot timestamp '{field_name}' must be a non-empty string.")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValidationAppError(
            f"Snapshot timestamp '{field_name}' is not a valid ISO-8601 datetime."
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValidationAppError(
            f"Snapshot timestamp '{field_name}' must include an explicit timezone offset."
        )
    return parsed


def _parse_optional_tz_aware_iso(value: Any, *, field_name: str) -> datetime | None:
    if value is None:
        return None
    return _parse_tz_aware_iso(value, field_name=field_name)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """`json.loads` `object_pairs_hook` that fails closed on duplicate keys at any depth."""
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON object key detected: {key!r}")
        obj[key] = val
    return obj


def _validate_uuid_str(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationAppError(f"Snapshot field '{field_name}' must be a valid UUID string.")
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise ValidationAppError(
            f"Snapshot field '{field_name}' must be a valid UUID string."
        ) from exc
    if str(parsed) != value:
        raise ValidationAppError(
            f"Snapshot field '{field_name}' must be in canonical lowercase UUID form."
        )
    return value


def _validate_json_value(value: Any, *, path: str = "$") -> None:
    """Reject NaN, Infinity, non-JSON Python objects, and non-string dict keys."""
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValidationAppError(f"Non-finite float (NaN/Infinity) prohibited at {path}.")
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _validate_json_value(item, path=f"{path}[{idx}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValidationAppError(f"Non-string JSON object key prohibited at {path}.")
            _validate_json_value(v, path=f"{path}.{k}")
        return
    raise ValidationAppError(
        f"Unsupported non-JSON Python object of type {type(value).__name__} at {path}."
    )


def canonicalize_snapshot_payload(payload: dict[str, Any]) -> bytes:
    """Single authoritative canonical JSON serializer (UTF-8, sorted keys, no NaN/Inf)."""
    if not isinstance(payload, dict):
        raise ValidationAppError("Snapshot payload must be a JSON object.")
    _validate_json_value(payload)
    try:
        rendered = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValidationAppError(
            "Snapshot payload cannot be serialized to canonical JSON."
        ) from exc
    return rendered.encode("utf-8")


def compute_snapshot_sha256(canonical_bytes: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest over exact canonical UTF-8 bytes."""
    if not isinstance(canonical_bytes, bytes) or not canonical_bytes:
        raise ValidationAppError("Canonical snapshot bytes must be non-empty.")
    return hashlib.sha256(canonical_bytes).hexdigest()


def build_snapshot_payload(
    *,
    snapshot_id: str,
    engagement: EngagementRecord,
    target: TargetRecord,
    authorizations: Sequence[AuthorizationRecord],
    inclusion_targets: Sequence[TargetRecord],
    exclusions: Sequence[ScopeExclusionRecord],
    decision: PolicyDecision,
    dns_validation: DNSValidationResult | None,
    captured_at: datetime,
    checkpoint: PolicyCheckpoint | None = None,
) -> dict[str, Any]:
    """Construct a deterministic v1.0 canonical snapshot payload dict from domain objects.

    Important security boundaries:
    - Never performs DNS, network, or database I/O.
    - Never manufactures an `ALLOW` decision; preserves `decision.outcome` and
      `allows_execution=False`.
    - Excludes authorization `notes`, secrets, and credentials.
    - Represents process-local monotonic expiry strictly as historical diagnostic metadata
      (`monotonic_expires_at_diagnostic`), never as a reusable runtime deadline.
    """
    _validate_uuid_str(snapshot_id, field_name="snapshot_id")
    _validate_uuid_str(engagement.id, field_name="engagement_id")
    _validate_uuid_str(target.id, field_name="target_id")

    if target.engagement_id != engagement.id:
        raise ValidationAppError("Target does not belong to the specified engagement.")
    if decision.engagement_id != engagement.id:
        raise ValidationAppError("Policy decision does not belong to the specified engagement.")
    if decision.target_id is not None and decision.target_id != target.id:
        raise ValidationAppError("Policy decision target_id does not match the snapshot target.")
    if decision.allows_execution:
        raise ValidationAppError(
            "Phase 3B.4 snapshots cannot record an execution-allowing decision."
        )

    effective_checkpoint = checkpoint or decision.checkpoint

    # Normalize non-semantic collections deterministically by canonical identity
    owned_auths = sorted(
        (a for a in authorizations if a.engagement_id == engagement.id),
        key=lambda a: a.id,
    )
    auth_entries = [
        {
            "id": auth.id,
            "authorization_reference": auth.authorization_reference,
            "authorized_by": auth.authorized_by,
            "valid_from": _format_optional_utc(auth.valid_from),
            "valid_until": _format_optional_utc(auth.valid_until),
            "revoked_at": _format_optional_utc(auth.revoked_at),
            "created_at": _format_utc(auth.created_at),
            "updated_at": _format_utc(auth.updated_at),
        }
        for auth in owned_auths
    ]

    owned_targets = sorted(
        (t for t in inclusion_targets if t.engagement_id == engagement.id),
        key=lambda t: (t.target_type.value, t.value, t.id),
    )
    target_entries = [
        {
            "id": t.id,
            "target_type": t.target_type.value,
            "canonical_value": t.value,
        }
        for t in owned_targets
    ]

    owned_exclusions = sorted(
        (e for e in exclusions if e.engagement_id == engagement.id),
        key=lambda e: (e.exclusion_type.value, e.canonical_value, e.include_subdomains, e.id),
    )
    exclusion_entries = [
        {
            "id": e.id,
            "exclusion_type": e.exclusion_type.value,
            "canonical_value": e.canonical_value,
            "include_subdomains": bool(e.include_subdomains),
        }
        for e in owned_exclusions
    ]

    # Explicit DNS context: either captured DNSValidationResult or explicit `applicable: False`
    dns_context: dict[str, Any]
    if dns_validation is None:
        dns_context = {
            "applicable": False,
            "status": "not_applicable",
            "dns_policy_version": None,
            "classifier_version": None,
            "resolver_version": None,
            "authorized_hostname": None,
            "cname_chain": [],
            "resolved_addresses": [],
            "pinned_destinations": [],
            "effective_ttl_seconds": None,
            "resolved_at": None,
            "expires_at": None,
            "monotonic_expires_at_diagnostic": None,
            "reason_codes": [],
        }
    else:
        if dns_validation.engagement_id != engagement.id or dns_validation.target_id != target.id:
            raise ValidationAppError(
                "DNS validation result does not match the snapshot engagement or target."
            )
        dns_context = {
            "applicable": True,
            "status": dns_validation.status.value,
            "dns_policy_version": dns_validation.dns_policy_version,
            "classifier_version": dns_validation.classifier_version,
            "resolver_version": dns_validation.resolver_version,
            "authorized_hostname": dns_validation.authorized_hostname,
            "cname_chain": [hop.to_audit_dict() for hop in dns_validation.cname_chain],
            "resolved_addresses": sorted(
                [addr.to_audit_dict() for addr in dns_validation.resolved_addresses],
                key=lambda r: (str(r["record_type"]), str(r["ip"])),
            ),
            "pinned_destinations": sorted(
                [pin.to_audit_dict() for pin in dns_validation.pinned_destinations],
                key=lambda p: (str(p["address_family"]), str(p["pinned_ip"])),
            ),
            "effective_ttl_seconds": dns_validation.effective_ttl_seconds,
            "resolved_at": _format_utc(dns_validation.resolved_at),
            "expires_at": _format_optional_utc(dns_validation.expires_at),
            # Strictly historical diagnostic value; never reusable as a runtime deadline
            "monotonic_expires_at_diagnostic": dns_validation.monotonic_expires_at,
            "reason_codes": [code.value for code in dns_validation.reason_codes],
        }

    return {
        "schema_version": SNAPSHOT_SCHEMA_VERSION_CURRENT,
        "snapshot_id": snapshot_id,
        "captured_at": _format_utc(captured_at),
        "checkpoint": effective_checkpoint.value,
        "engagement": {
            "id": engagement.id,
            "status": engagement.status.value,
            "allow_private_targets": bool(engagement.allow_private_targets),
            "redirect_policy": engagement.redirect_policy.value,
        },
        "target": {
            "id": target.id,
            "target_type": target.target_type.value,
            "canonical_value": target.value,
        },
        "authorization_context": {
            "records": auth_entries,
            "matched_authorization_ids": sorted(decision.matched_authorization_ids),
        },
        "scope_context": {
            "inclusion_targets": target_entries,
            "exclusions": exclusion_entries,
        },
        "dns_context": dns_context,
        "policy_decision": {
            "decision_id": decision.decision_id,
            "outcome": decision.outcome.value,
            "allows_execution": False,
            "reason_codes": [code.value for code in decision.reason_codes],
            "evaluated_at": _format_utc(decision.evaluated_at),
            "scope_status": decision.scope_status,
            "address_tier": decision.address_tier,
            "address_category": decision.address_category,
            "dns_verified": bool(decision.dns_verified),
            "policy_engine_version": decision.policy_version,
            "scope_matcher_version": decision.matcher_version or SCOPE_MATCHER_VERSION,
            "address_classifier_version": (
                decision.classifier_version or ADDRESS_CLASSIFIER_VERSION
            ),
            "dns_policy_version": (
                dns_validation.dns_policy_version if dns_validation is not None else None
            ),
            "resolver_version": (
                dns_validation.resolver_version if dns_validation is not None else None
            ),
        },
    }


# ---------------------------------------------------------------------------
# Explicit Schema-Version Dispatch & Pure Integrity Verification
# ---------------------------------------------------------------------------

SchemaValidatorFn = Callable[[dict[str, Any]], tuple[bool, str]]


def _validate_v1_0_schema(payload: dict[str, Any]) -> tuple[bool, str]:
    """Validate required fields and invariants for snapshot schema v1.0."""
    required_top = {
        "schema_version",
        "snapshot_id",
        "captured_at",
        "checkpoint",
        "engagement",
        "target",
        "authorization_context",
        "scope_context",
        "dns_context",
        "policy_decision",
    }
    missing = required_top - set(payload.keys())
    if missing:
        return False, f"Missing required snapshot top-level fields: {sorted(missing)}"

    try:
        _validate_uuid_str(payload["snapshot_id"], field_name="snapshot_id")
        _parse_tz_aware_iso(payload.get("captured_at"), field_name="captured_at")
        PolicyCheckpoint(payload["checkpoint"])
    except (ValueError, TypeError, ValidationAppError):
        return False, "Invalid snapshot metadata fields."

    eng = payload["engagement"]
    tgt = payload["target"]
    auth_ctx = payload["authorization_context"]
    scope_ctx = payload["scope_context"]
    dns_ctx = payload["dns_context"]
    decision = payload["policy_decision"]

    if not all(isinstance(x, dict) for x in (eng, tgt, auth_ctx, scope_ctx, dns_ctx, decision)):
        return False, "Snapshot sections must be JSON objects."

    try:
        _validate_uuid_str(eng.get("id"), field_name="engagement.id")
        EngagementStatus(eng.get("status"))
        if type(eng.get("allow_private_targets")) is not bool:
            return False, "engagement.allow_private_targets must be boolean."
        RedirectPolicy(eng.get("redirect_policy"))

        _validate_uuid_str(tgt.get("id"), field_name="target.id")
        TargetType(tgt.get("target_type"))
        if not isinstance(tgt.get("canonical_value"), str) or not tgt["canonical_value"].strip():
            return False, "target.canonical_value must be a non-empty string."

        if not isinstance(auth_ctx.get("records"), list) or not isinstance(
            auth_ctx.get("matched_authorization_ids"), list
        ):
            return False, "authorization_context must contain lists."

        for idx, rec in enumerate(auth_ctx["records"]):
            if not isinstance(rec, dict):
                return False, f"authorization_context.records[{idx}] must be a JSON object."
            _validate_uuid_str(rec.get("id"), field_name=f"authorization_context.records[{idx}].id")
            _parse_tz_aware_iso(
                rec.get("created_at"),
                field_name=f"authorization_context.records[{idx}].created_at",
            )
            _parse_tz_aware_iso(
                rec.get("updated_at"),
                field_name=f"authorization_context.records[{idx}].updated_at",
            )
            _parse_optional_tz_aware_iso(
                rec.get("valid_from"),
                field_name=f"authorization_context.records[{idx}].valid_from",
            )
            _parse_optional_tz_aware_iso(
                rec.get("valid_until"),
                field_name=f"authorization_context.records[{idx}].valid_until",
            )
            _parse_optional_tz_aware_iso(
                rec.get("revoked_at"),
                field_name=f"authorization_context.records[{idx}].revoked_at",
            )

        if not isinstance(scope_ctx.get("inclusion_targets"), list) or not isinstance(
            scope_ctx.get("exclusions"), list
        ):
            return False, "scope_context must contain lists."

        incl_ok, incl_msg = _validate_v1_0_inclusion_targets(scope_ctx["inclusion_targets"])
        if not incl_ok:
            return False, incl_msg

        excl_ok, excl_msg = _validate_v1_0_exclusions(scope_ctx["exclusions"])
        if not excl_ok:
            return False, excl_msg

        dns_ok, dns_msg = _validate_v1_0_dns_context(dns_ctx)
        if not dns_ok:
            return False, dns_msg

        PolicyOutcome(decision.get("outcome"))
        if type(decision.get("allows_execution")) is not bool:
            return False, "policy_decision.allows_execution must be boolean."
        if not isinstance(decision.get("reason_codes"), list):
            return False, "policy_decision.reason_codes must be a list."
        for code in decision["reason_codes"]:
            PolicyReasonCode(code)
        _parse_tz_aware_iso(
            decision.get("evaluated_at"),
            field_name="policy_decision.evaluated_at",
        )

        # Cross-section DNS version consistency (Phase 3B.5.1)
        if dns_ctx["applicable"]:
            if decision.get("dns_policy_version") != dns_ctx["dns_policy_version"]:
                return (
                    False,
                    "policy_decision.dns_policy_version must match dns_context.dns_policy_version.",
                )
            if decision.get("resolver_version") != dns_ctx["resolver_version"]:
                return (
                    False,
                    "policy_decision.resolver_version must match dns_context.resolver_version.",
                )
        else:
            if decision.get("dns_policy_version") is not None:
                return (
                    False,
                    "policy_decision.dns_policy_version must be null when DNS is not applicable.",
                )
            if decision.get("resolver_version") is not None:
                return (
                    False,
                    "policy_decision.resolver_version must be null when DNS is not applicable.",
                )
    except (ValueError, TypeError, ValidationAppError):
        return False, "Snapshot content failed domain invariant validation."

    return True, "ok"


def _validate_v1_0_inclusion_targets(items: list[Any]) -> tuple[bool, str]:
    """Validate each persisted entry in `scope_context.inclusion_targets`."""
    required_keys = {"id", "target_type", "canonical_value"}
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            return False, f"scope_context.inclusion_targets[{idx}] must be a JSON object."
        if set(item.keys()) != required_keys:
            return (
                False,
                f"scope_context.inclusion_targets[{idx}] has invalid keys.",
            )
        try:
            _validate_uuid_str(item["id"], field_name=f"inclusion_targets[{idx}].id")
            tt = TargetType(item["target_type"])
            val = item["canonical_value"]
            if not isinstance(val, str) or not val.strip():
                return False, f"inclusion_targets[{idx}].canonical_value must be non-empty."
            if canonicalize_target_value(tt, val) != val:
                return False, f"inclusion_targets[{idx}].canonical_value is not canonical."
        except (ValueError, TypeError, ValidationAppError):
            return False, f"scope_context.inclusion_targets[{idx}] failed validation."
    return True, "ok"


def _validate_v1_0_exclusions(items: list[Any]) -> tuple[bool, str]:
    """Validate each persisted entry in `scope_context.exclusions`."""
    required_keys = {"id", "exclusion_type", "canonical_value", "include_subdomains"}
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            return False, f"scope_context.exclusions[{idx}] must be a JSON object."
        if set(item.keys()) != required_keys:
            return False, f"scope_context.exclusions[{idx}] has invalid keys."
        if type(item["include_subdomains"]) is not bool:
            return False, f"scope_context.exclusions[{idx}].include_subdomains must be boolean."
        try:
            _validate_uuid_str(item["id"], field_name=f"exclusions[{idx}].id")
            et = TargetType(item["exclusion_type"])
            if et is not TargetType.HOSTNAME and item["include_subdomains"]:
                return (
                    False,
                    f"scope_context.exclusions[{idx}].include_subdomains requires hostname type.",
                )
            val = item["canonical_value"]
            if not isinstance(val, str) or not val.strip():
                return False, f"exclusions[{idx}].canonical_value must be non-empty."
            if canonicalize_target_value(et, val) != val:
                return False, f"exclusions[{idx}].canonical_value is not canonical."
        except (ValueError, TypeError, ValidationAppError):
            return False, f"scope_context.exclusions[{idx}] failed validation."
    return True, "ok"


def _validate_v1_0_cname_chain(items: list[Any]) -> tuple[bool, str]:
    """Validate each persisted entry in `dns_context.cname_chain`."""
    required_keys = {"alias", "target", "ttl"}
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            return False, f"dns_context.cname_chain[{idx}] must be a JSON object."
        if set(item.keys()) != required_keys:
            return False, f"dns_context.cname_chain[{idx}] has invalid keys."
        alias = item["alias"]
        target = item["target"]
        ttl = item["ttl"]
        if type(ttl) is not int or ttl <= 0:
            return False, f"dns_context.cname_chain[{idx}].ttl must be a positive integer."
        if not isinstance(alias, str) or not isinstance(target, str):
            return False, f"dns_context.cname_chain[{idx}] hostnames must be strings."
        try:
            if canonicalize_hostname(alias) != alias or canonicalize_hostname(target) != target:
                return False, f"dns_context.cname_chain[{idx}] hostnames must be canonical."
        except ValidationAppError:
            return False, f"dns_context.cname_chain[{idx}] contains invalid hostname."
        if alias == target:
            return False, f"dns_context.cname_chain[{idx}] must not self-reference."
    return True, "ok"


def _validate_v1_0_resolved_addresses(items: list[Any]) -> tuple[bool, str]:
    """Validate each persisted entry in `dns_context.resolved_addresses`."""
    required_keys = {
        "ip",
        "record_type",
        "raw_ttl",
        "address_family",
        "tier",
        "category",
        "was_ipv4_mapped",
    }
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            return False, f"dns_context.resolved_addresses[{idx}] must be a JSON object."
        if set(item.keys()) != required_keys:
            return False, f"dns_context.resolved_addresses[{idx}] has invalid keys."
        raw_ttl = item["raw_ttl"]
        if type(raw_ttl) is not int or raw_ttl <= 0:
            return (
                False,
                f"dns_context.resolved_addresses[{idx}].raw_ttl must be a positive integer.",
            )
        was_mapped = item["was_ipv4_mapped"]
        if type(was_mapped) is not bool:
            return (
                False,
                f"dns_context.resolved_addresses[{idx}].was_ipv4_mapped must be boolean.",
            )
        ip_val = item["ip"]
        if not isinstance(ip_val, str) or not ip_val.strip():
            return False, f"dns_context.resolved_addresses[{idx}].ip must be a non-empty string."
        try:
            rec_type = DNSRecordType(item["record_type"])
            if rec_type not in (DNSRecordType.A, DNSRecordType.AAAA):
                return (
                    False,
                    f"dns_context.resolved_addresses[{idx}].record_type must be A or AAAA.",
                )
            family = AddressFamily(item["address_family"])
            AddressPolicyTier(item["tier"])
            AddressCategory(item["category"])
            norm_ip, _ = normalize_ip_address(ip_val)
        except (ValueError, TypeError, ValidationAppError):
            return False, f"dns_context.resolved_addresses[{idx}] failed validation."
        if ip_val != norm_ip.compressed:
            return False, f"dns_context.resolved_addresses[{idx}].ip is not canonical."
        actual_family = (
            AddressFamily.IPV4 if isinstance(norm_ip, ipaddress.IPv4Address) else AddressFamily.IPV6
        )
        if family is not actual_family:
            return (
                False,
                f"dns_context.resolved_addresses[{idx}].address_family disagrees with ip.",
            )
        if rec_type is DNSRecordType.A and (family is not AddressFamily.IPV4 or was_mapped):
            return (
                False,
                f"dns_context.resolved_addresses[{idx}] A record must be non-mapped IPv4.",
            )
        if rec_type is DNSRecordType.AAAA:
            if was_mapped and family is not AddressFamily.IPV4:
                return (
                    False,
                    f"dns_context.resolved_addresses[{idx}] mapped AAAA must normalize to IPv4.",
                )
            if not was_mapped and family is not AddressFamily.IPV6:
                return (
                    False,
                    f"dns_context.resolved_addresses[{idx}] non-mapped AAAA must be IPv6.",
                )
    return True, "ok"


def _validate_v1_0_pinned_destinations(
    items: list[Any],
    *,
    authorized_hostname: str,
    expected_ttl: int,
    expected_resolved_at: datetime,
    expected_expires_at: datetime,
) -> tuple[bool, str]:
    """Validate each persisted entry in `dns_context.pinned_destinations`."""
    required_keys = {
        "hostname",
        "pinned_ip",
        "address_family",
        "effective_ttl_seconds",
        "resolved_at",
        "expires_at",
    }
    seen_pins: set[tuple[str, str, str]] = set()
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            return False, f"dns_context.pinned_destinations[{idx}] must be a JSON object."
        if set(item.keys()) != required_keys:
            return False, f"dns_context.pinned_destinations[{idx}] has invalid keys."
        host = item["hostname"]
        ip_val = item["pinned_ip"]
        ttl = item["effective_ttl_seconds"]
        if not isinstance(host, str) or not isinstance(ip_val, str):
            return False, f"dns_context.pinned_destinations[{idx}] host/ip must be strings."
        if type(ttl) is not int or ttl < 1 or ttl > MAX_PIN_TTL_SECONDS:
            return (
                False,
                f"dns_context.pinned_destinations[{idx}].effective_ttl_seconds is invalid.",
            )
        try:
            if canonicalize_hostname(host) != host or host != authorized_hostname:
                return (
                    False,
                    f"dns_context.pinned_destinations[{idx}].hostname mismatches authorized host.",
                )
            norm_ip, _ = normalize_ip_address(ip_val)
            if ip_val != norm_ip.compressed:
                return False, f"dns_context.pinned_destinations[{idx}].pinned_ip is not canonical."
            family = AddressFamily(item["address_family"])
            actual_family = (
                AddressFamily.IPV4
                if isinstance(norm_ip, ipaddress.IPv4Address)
                else AddressFamily.IPV6
            )
            if family is not actual_family:
                return (
                    False,
                    f"dns_context.pinned_destinations[{idx}].address_family mismatches pinned_ip.",
                )
            pin_resolved = _parse_tz_aware_iso(
                item["resolved_at"],
                field_name=f"pinned_destinations[{idx}].resolved_at",
            )
            pin_expires = _parse_tz_aware_iso(
                item["expires_at"],
                field_name=f"pinned_destinations[{idx}].expires_at",
            )
        except (ValueError, TypeError, ValidationAppError):
            return False, f"dns_context.pinned_destinations[{idx}] failed validation."

        if pin_expires.astimezone(UTC) != pin_resolved.astimezone(UTC) + timedelta(seconds=ttl):
            return (
                False,
                f"dns_context.pinned_destinations[{idx}] expires_at mismatches resolved_at + ttl.",
            )
        if (
            ttl != expected_ttl
            or pin_resolved.astimezone(UTC) != expected_resolved_at.astimezone(UTC)
            or pin_expires.astimezone(UTC) != expected_expires_at.astimezone(UTC)
        ):
            return (
                False,
                f"dns_context.pinned_destinations[{idx}] timestamps/TTL disagree with dns_context.",
            )
        pin_key = (host, ip_val, family.value)
        if pin_key in seen_pins:
            return False, f"dns_context.pinned_destinations[{idx}] is a duplicate pin."
        seen_pins.add(pin_key)
    return True, "ok"


def _validate_v1_0_dns_context(dns_ctx: dict[str, Any]) -> tuple[bool, str]:
    """Validate schema and consistency invariants for v1.0 `dns_context`."""
    required_dns_keys = {
        "applicable",
        "status",
        "dns_policy_version",
        "classifier_version",
        "resolver_version",
        "authorized_hostname",
        "cname_chain",
        "resolved_addresses",
        "pinned_destinations",
        "effective_ttl_seconds",
        "resolved_at",
        "expires_at",
        "monotonic_expires_at_diagnostic",
        "reason_codes",
    }
    missing = required_dns_keys - set(dns_ctx.keys())
    if missing:
        return False, f"dns_context missing required fields: {sorted(missing)}"

    applicable = dns_ctx.get("applicable")
    if type(applicable) is not bool:
        return False, "dns_context.applicable must be boolean."

    if not applicable:
        if dns_ctx.get("status") != "not_applicable":
            return False, "Non-applicable dns_context must have status 'not_applicable'."
        null_fields = (
            "dns_policy_version",
            "classifier_version",
            "resolver_version",
            "authorized_hostname",
            "effective_ttl_seconds",
            "resolved_at",
            "expires_at",
            "monotonic_expires_at_diagnostic",
        )
        for field in null_fields:
            if dns_ctx.get(field) is not None:
                return False, f"Non-applicable dns_context.{field} must be null."
        empty_list_fields = (
            "cname_chain",
            "resolved_addresses",
            "pinned_destinations",
            "reason_codes",
        )
        for field in empty_list_fields:
            if dns_ctx.get(field) != []:
                return False, f"Non-applicable dns_context.{field} must be an empty list."
        return True, "ok"

    # applicable is True
    dns_status_raw = dns_ctx.get("status")
    if not isinstance(dns_status_raw, str):
        return False, "Applicable dns_context.status must be a valid DNSValidationStatus."
    try:
        dns_status = DNSValidationStatus(dns_status_raw)
    except ValueError:
        return False, "Applicable dns_context.status must be a valid DNSValidationStatus."

    for str_field in (
        "dns_policy_version",
        "classifier_version",
        "resolver_version",
        "authorized_hostname",
    ):
        val = dns_ctx.get(str_field)
        if not isinstance(val, str) or not val.strip():
            return False, f"Applicable dns_context.{str_field} must be a non-empty string."

    for list_field in (
        "cname_chain",
        "resolved_addresses",
        "pinned_destinations",
        "reason_codes",
    ):
        if not isinstance(dns_ctx.get(list_field), list):
            return False, f"Applicable dns_context.{list_field} must be a list."

    for code in dns_ctx["reason_codes"]:
        try:
            PolicyReasonCode(code)
        except (ValueError, TypeError):
            return False, "Applicable dns_context.reason_codes contains an invalid reason code."

    try:
        if canonicalize_hostname(dns_ctx["authorized_hostname"]) != dns_ctx["authorized_hostname"]:
            return False, "Applicable dns_context.authorized_hostname must be canonical."
    except ValidationAppError:
        return False, "Applicable dns_context.authorized_hostname is invalid."

    cname_ok, cname_msg = _validate_v1_0_cname_chain(dns_ctx["cname_chain"])
    if not cname_ok:
        return False, cname_msg

    addr_ok, addr_msg = _validate_v1_0_resolved_addresses(dns_ctx["resolved_addresses"])
    if not addr_ok:
        return False, addr_msg

    try:
        resolved_dt = _parse_tz_aware_iso(
            dns_ctx.get("resolved_at"),
            field_name="dns_context.resolved_at",
        )
        expires_dt = _parse_optional_tz_aware_iso(
            dns_ctx.get("expires_at"),
            field_name="dns_context.expires_at",
        )
    except ValidationAppError:
        return False, "Applicable dns_context timestamps must be timezone-aware ISO-8601."

    mono = dns_ctx.get("monotonic_expires_at_diagnostic")
    if mono is not None and (
        isinstance(mono, bool) or not isinstance(mono, (int, float)) or not math.isfinite(mono)
    ):
        return (
            False,
            "Applicable dns_context.monotonic_expires_at_diagnostic must be finite or null.",
        )

    ttl = dns_ctx.get("effective_ttl_seconds")
    pins = dns_ctx["pinned_destinations"]
    if dns_status is DNSValidationStatus.VALID:
        if len(pins) < 1:
            return False, "Valid dns_context must include at least one pinned destination."
        if type(ttl) is not int or ttl < 1 or ttl > MAX_PIN_TTL_SECONDS:
            return False, "Valid dns_context.effective_ttl_seconds must be an int in 1..60."
        if expires_dt is None:
            return False, "Valid dns_context must include a timezone-aware expires_at."
        if expires_dt.astimezone(UTC) != resolved_dt.astimezone(UTC) + timedelta(seconds=ttl):
            return (
                False,
                "Valid dns_context.expires_at must equal resolved_at + effective_ttl_seconds.",
            )
        pins_ok, pins_msg = _validate_v1_0_pinned_destinations(
            pins,
            authorized_hostname=dns_ctx["authorized_hostname"],
            expected_ttl=ttl,
            expected_resolved_at=resolved_dt,
            expected_expires_at=expires_dt,
        )
        if not pins_ok:
            return False, pins_msg
    else:
        if pins != []:
            return False, "Non-valid dns_context must not include pinned destinations."
        if ttl is not None and (type(ttl) is not int or ttl < 1 or ttl > MAX_PIN_TTL_SECONDS):
            return False, "dns_context.effective_ttl_seconds must be null or an int in 1..60."

    return True, "ok"


DEFAULT_SCHEMA_VALIDATORS: dict[str, SchemaValidatorFn] = {
    "1.0": _validate_v1_0_schema,
}


def verify_policy_snapshot(
    canonical_json: str | bytes,
    expected_sha256: str,
    *,
    schema_validators: dict[str, SchemaValidatorFn] | None = None,
    current_policy_engine_version: str = POLICY_ENGINE_VERSION,
    current_scope_matcher_version: str = SCOPE_MATCHER_VERSION,
    current_address_classifier_version: str = ADDRESS_CLASSIFIER_VERSION,
    current_dns_policy_version: str = DNS_POLICY_VERSION,
    known_policy_engine_versions: frozenset[str] = KNOWN_POLICY_ENGINE_VERSIONS,
    known_scope_matcher_versions: frozenset[str] = KNOWN_SCOPE_MATCHER_VERSIONS,
    known_address_classifier_versions: frozenset[str] = KNOWN_ADDRESS_CLASSIFIER_VERSIONS,
    known_dns_policy_versions: frozenset[str] = KNOWN_DNS_POLICY_VERSIONS,
) -> SnapshotVerificationResult:
    """Verify stored snapshot JSON structure, schema version, SHA-256 digest, and policy versions.

    Pure function: never mutates or upgrades stored payloads and fails closed on any
    malformed JSON, invalid digest, unknown schema, hash mismatch, or unsupported version.
    """
    if not isinstance(expected_sha256, str) or not _SHA256_HEX_RE.match(expected_sha256):
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.INVALID_CONTENT,
            snapshot_id=None,
            schema_version=None,
            computed_sha256=None,
            expected_sha256=expected_sha256 if isinstance(expected_sha256, str) else None,
            is_current_policy_version=False,
            allows_execution=False,
            reason="Expected SHA-256 digest is missing or malformed.",
        )

    if isinstance(canonical_json, bytes):
        raw_bytes = canonical_json
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return SnapshotVerificationResult(
                status=SnapshotVerificationStatus.INVALID_CONTENT,
                snapshot_id=None,
                schema_version=None,
                computed_sha256=None,
                expected_sha256=expected_sha256,
                is_current_policy_version=False,
                allows_execution=False,
                reason="Stored snapshot payload is not valid UTF-8.",
            )
    elif isinstance(canonical_json, str):
        raw_text = canonical_json
        try:
            raw_bytes = raw_text.encode("utf-8")
        except UnicodeEncodeError:
            return SnapshotVerificationResult(
                status=SnapshotVerificationStatus.INVALID_CONTENT,
                snapshot_id=None,
                schema_version=None,
                computed_sha256=None,
                expected_sha256=expected_sha256,
                is_current_policy_version=False,
                allows_execution=False,
                reason="Stored snapshot payload cannot be encoded as valid UTF-8.",
            )
    else:
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.INVALID_CONTENT,
            snapshot_id=None,
            schema_version=None,
            computed_sha256=None,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason="Stored snapshot payload must be a UTF-8 string or bytes.",
        )

    def _reject_constant(val: str) -> Any:
        raise ValueError(f"Prohibited JSON constant: {val}")

    try:
        parsed = json.loads(
            raw_text,
            parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (ValueError, TypeError):
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.INVALID_CONTENT,
            snapshot_id=None,
            schema_version=None,
            computed_sha256=None,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason="Stored snapshot payload is malformed JSON or contains duplicate keys.",
        )

    if not isinstance(parsed, dict):
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.INVALID_SCHEMA,
            snapshot_id=None,
            schema_version=None,
            computed_sha256=None,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason="Snapshot payload root must be a JSON object.",
        )

    schema_version = parsed.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.strip():
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.INVALID_SCHEMA,
            snapshot_id=parsed.get("snapshot_id")
            if isinstance(parsed.get("snapshot_id"), str)
            else None,
            schema_version=None,
            computed_sha256=None,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason="Snapshot is missing a valid schema_version.",
        )

    validators = schema_validators if schema_validators is not None else DEFAULT_SCHEMA_VALIDATORS
    validator_fn = validators.get(schema_version)
    if validator_fn is None:
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.UNSUPPORTED_SCHEMA_VERSION,
            snapshot_id=parsed.get("snapshot_id")
            if isinstance(parsed.get("snapshot_id"), str)
            else None,
            schema_version=schema_version,
            computed_sha256=None,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason=f"Unsupported snapshot schema version '{schema_version}'.",
        )

    schema_ok, schema_msg = validator_fn(parsed)
    snapshot_id = parsed.get("snapshot_id") if isinstance(parsed.get("snapshot_id"), str) else None
    if not schema_ok:
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.INVALID_CONTENT,
            snapshot_id=snapshot_id,
            schema_version=schema_version,
            computed_sha256=None,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason=schema_msg,
        )

    # Verify exact stored UTF-8 bytes match authoritative canonical serialization AND SHA-256
    try:
        recanonicalized = canonicalize_snapshot_payload(parsed)
        computed_sha256 = compute_snapshot_sha256(raw_bytes)
    except ValidationAppError as exc:
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.INVALID_CONTENT,
            snapshot_id=snapshot_id,
            schema_version=schema_version,
            computed_sha256=None,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason=str(exc),
        )

    if raw_bytes != recanonicalized:
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.HASH_MISMATCH,
            snapshot_id=snapshot_id,
            schema_version=schema_version,
            computed_sha256=computed_sha256,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason="Stored snapshot bytes are not in authoritative canonical JSON form.",
        )

    if not hmac.compare_digest(computed_sha256, expected_sha256):
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.HASH_MISMATCH,
            snapshot_id=snapshot_id,
            schema_version=schema_version,
            computed_sha256=computed_sha256,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason="Stored snapshot SHA-256 digest does not match expected digest.",
        )

    # Check policy engine, scope matcher, address classifier, and DNS policy versions
    decision_obj = parsed.get("policy_decision", {})
    pol_ver = decision_obj.get("policy_engine_version")
    match_ver = decision_obj.get("scope_matcher_version")
    cls_ver = decision_obj.get("address_classifier_version")
    dns_ver = decision_obj.get("dns_policy_version")

    if (
        not isinstance(pol_ver, str)
        or pol_ver not in known_policy_engine_versions
        or not isinstance(match_ver, str)
        or match_ver not in known_scope_matcher_versions
        or not isinstance(cls_ver, str)
        or cls_ver not in known_address_classifier_versions
        or (
            dns_ver is not None
            and (not isinstance(dns_ver, str) or dns_ver not in known_dns_policy_versions)
        )
    ):
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.UNSUPPORTED_POLICY_VERSION,
            snapshot_id=snapshot_id,
            schema_version=schema_version,
            computed_sha256=computed_sha256,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason="Snapshot references an unknown or unsupported policy component version.",
            parsed_payload=parsed,
        )

    is_current = (
        schema_version == SNAPSHOT_SCHEMA_VERSION_CURRENT
        and pol_ver == current_policy_engine_version
        and match_ver == current_scope_matcher_version
        and cls_ver == current_address_classifier_version
        and (dns_ver is None or dns_ver == current_dns_policy_version)
    )
    if not is_current:
        return SnapshotVerificationResult(
            status=SnapshotVerificationStatus.STALE_POLICY_VERSION,
            snapshot_id=snapshot_id,
            schema_version=schema_version,
            computed_sha256=computed_sha256,
            expected_sha256=expected_sha256,
            is_current_policy_version=False,
            allows_execution=False,
            reason=(
                "Snapshot integrity verified, but it was captured under an older schema or "
                "policy version and is not eligible for current execution."
            ),
            parsed_payload=parsed,
        )

    return SnapshotVerificationResult(
        status=SnapshotVerificationStatus.VALID,
        snapshot_id=snapshot_id,
        schema_version=schema_version,
        computed_sha256=computed_sha256,
        expected_sha256=expected_sha256,
        is_current_policy_version=True,
        allows_execution=False,
        reason="Snapshot integrity and current policy versions verified.",
        parsed_payload=parsed,
    )
