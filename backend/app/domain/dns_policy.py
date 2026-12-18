"""Pure, deterministic DNS validation domain models and policy functions (Phase 3B.3 Stage 2).

Important architectural boundaries:
- 100% pure domain logic: zero DNS network I/O, zero sockets, zero database access,
  zero system-clock reads. All wall-clock and monotonic timestamps are explicitly injected.
- Reuses `address_policy.py` for IANA special-purpose classification and `target_canonicalizer.py`
  for IDNA2008 hostname canonicalization without duplicating classification rules.
- Monotonic expiry deadlines are runtime-only and are intentionally excluded from
  persistent audit/API serialization (`to_audit_dict()`).
- A valid `DNSValidationResult` NEVER authorizes execution on its own (`allows_execution` is
  always `False` in Stage 2).
"""

from __future__ import annotations

import ipaddress
import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from app.core.exceptions import ValidationAppError
from app.domain.address_policy import (
    ADDRESS_CLASSIFIER_VERSION,
    AddressClassification,
    AddressFamily,
    AddressPolicyTier,
    classify_ip_address,
    normalize_ip_address,
)
from app.domain.engagements import TargetType
from app.domain.policy import PolicyReasonCode, ScopeExclusionRecord
from app.domain.scope_matcher import (
    _hostname_matches_exclusion,
    _ip_matches_ip_or_cidr,
    _validate_owned_exclusion,
)
from app.domain.target_canonicalizer import canonicalize_hostname

DNS_POLICY_VERSION = "1.0.0"
MAX_PIN_TTL_SECONDS = 60
MAX_CNAME_DEPTH = 5
MAX_RECORDS_PER_FAMILY = 16
MAX_TOTAL_RESOLVED_ADDRESSES = 32


class DNSValidationStatus(StrEnum):
    """Deterministic outcome status for a DNS validation result."""

    VALID = "valid"
    INVALID = "invalid"
    FAILED_CLOSED = "failed_closed"
    EXPIRED = "expired"


class DNSRecordType(StrEnum):
    """Supported DNS resource record types."""

    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"


class DNSFamilyQueryStatus(StrEnum):
    """Status of an individual A or AAAA query family for consistency validation."""

    OK = "ok"
    NO_ANSWER = "no_answer"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class RawAddressAnswer:
    """Unvalidated raw A/AAAA record input supplied by an external resolver adapter."""

    record_type: DNSRecordType
    ip: str
    ttl: int
    owner_name: str


@dataclass(frozen=True, slots=True)
class RawCNAMEHop:
    """Unvalidated raw CNAME hop input supplied by an external resolver adapter."""

    alias: str
    target: str
    ttl: int


def _validate_positive_ttl(ttl: int, *, label: str = "DNS TTL") -> int:
    if isinstance(ttl, bool) or not isinstance(ttl, int):
        raise ValidationAppError(f"{label} must be an integer.")
    if ttl < 0:
        raise ValidationAppError(f"{label} must not be negative.")
    if ttl == 0:
        raise ValidationAppError(f"{label} of zero is prohibited (DNS rebinding safeguard).")
    return ttl


@dataclass(frozen=True, slots=True)
class ResolvedAddressRecord:
    """Validated, classified A or AAAA DNS answer record."""

    ip: str
    raw_ip: str
    record_type: DNSRecordType
    raw_ttl: int
    classification: AddressClassification

    def __post_init__(self) -> None:
        if self.record_type not in (DNSRecordType.A, DNSRecordType.AAAA):
            raise ValidationAppError("ResolvedAddressRecord record_type must be 'A' or 'AAAA'.")
        _validate_positive_ttl(self.raw_ttl, label="ResolvedAddressRecord TTL")

        try:
            parsed_raw = ipaddress.ip_address(self.raw_ip)
        except ValueError as exc:
            raise ValidationAppError("ResolvedAddressRecord raw_ip is not a valid IP.") from exc

        if self.record_type is DNSRecordType.A and not isinstance(
            parsed_raw, ipaddress.IPv4Address
        ):
            raise ValidationAppError("DNS A record must contain an IPv4 address.")
        if self.record_type is DNSRecordType.AAAA and not isinstance(
            parsed_raw, ipaddress.IPv6Address
        ):
            raise ValidationAppError("DNS AAAA record must contain an IPv6 address.")

        norm_ip, _ = normalize_ip_address(parsed_raw)
        if self.ip != norm_ip.compressed:
            raise ValidationAppError(
                "ResolvedAddressRecord ip must match the normalized compressed IP address."
            )
        expected_family = (
            AddressFamily.IPV4 if isinstance(norm_ip, ipaddress.IPv4Address) else AddressFamily.IPV6
        )
        if (
            self.classification.normalized_address != self.ip
            or self.classification.address_family is not expected_family
        ):
            raise ValidationAppError(
                "ResolvedAddressRecord classification must match the record's normalized IP "
                "and address family."
            )

    def to_audit_dict(self) -> dict[str, object]:
        return {
            "ip": self.ip,
            "record_type": self.record_type.value,
            "raw_ttl": self.raw_ttl,
            "address_family": self.classification.address_family.value,
            "tier": self.classification.tier.value,
            "category": self.classification.category.value,
            "was_ipv4_mapped": self.classification.was_ipv4_mapped,
        }


@dataclass(frozen=True, slots=True)
class CNAMEHop:
    """Validated canonical CNAME alias -> target hop."""

    alias: str
    target: str
    ttl: int

    def __post_init__(self) -> None:
        canonical_alias = canonicalize_hostname(self.alias)
        canonical_target = canonicalize_hostname(self.target)
        if canonical_alias != self.alias or canonical_target != self.target:
            raise ValidationAppError("CNAMEHop alias and target must be canonical hostnames.")
        if canonical_alias == canonical_target:
            raise ValidationAppError("CNAMEHop must not self-reference the same hostname.")
        _validate_positive_ttl(self.ttl, label="CNAMEHop TTL")

    def to_audit_dict(self) -> dict[str, object]:
        return {
            "alias": self.alias,
            "target": self.target,
            "ttl": self.ttl,
        }


@dataclass(frozen=True, slots=True)
class PinnedDestination:
    """Immutable runtime IP pin bound to an authorized hostname.

    `monotonic_expires_at` is strictly runtime-only for clock-jump-proof expiry checks
    and is intentionally omitted from `to_audit_dict()`.
    """

    hostname: str
    pinned_ip: str
    address_family: AddressFamily
    effective_ttl_seconds: int
    resolved_at: datetime
    expires_at: datetime
    monotonic_expires_at: float

    def __post_init__(self) -> None:
        if canonicalize_hostname(self.hostname) != self.hostname:
            raise ValidationAppError("PinnedDestination hostname must be canonical.")
        norm_ip, _ = normalize_ip_address(self.pinned_ip)
        if self.pinned_ip != norm_ip.compressed:
            raise ValidationAppError("PinnedDestination pinned_ip must be normalized.")
        expected_family = (
            AddressFamily.IPV4 if isinstance(norm_ip, ipaddress.IPv4Address) else AddressFamily.IPV6
        )
        if self.address_family is not expected_family:
            raise ValidationAppError(
                "PinnedDestination address_family must match the normalized pinned_ip."
            )
        if (
            isinstance(self.effective_ttl_seconds, bool)
            or not isinstance(self.effective_ttl_seconds, int)
            or not (1 <= self.effective_ttl_seconds <= MAX_PIN_TTL_SECONDS)
        ):
            raise ValidationAppError(
                f"PinnedDestination effective_ttl_seconds must be between 1 and "
                f"{MAX_PIN_TTL_SECONDS}."
            )
        if self.resolved_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValidationAppError("PinnedDestination timestamps must be timezone-aware UTC.")
        resolved_utc = self.resolved_at.astimezone(UTC)
        expires_utc = self.expires_at.astimezone(UTC)
        if expires_utc != resolved_utc + timedelta(seconds=self.effective_ttl_seconds):
            raise ValidationAppError(
                "PinnedDestination expires_at must equal resolved_at + effective_ttl_seconds."
            )
        if (
            isinstance(self.monotonic_expires_at, bool)
            or not isinstance(self.monotonic_expires_at, (int, float))
            or not math.isfinite(self.monotonic_expires_at)
        ):
            raise ValidationAppError(
                "PinnedDestination monotonic_expires_at must be a finite numeric value."
            )

    def is_expired(self, *, monotonic_now: float) -> bool:
        """Return True when the monotonic runtime deadline has elapsed."""
        if not math.isfinite(monotonic_now):
            return True
        return monotonic_now >= self.monotonic_expires_at

    def to_audit_dict(self) -> dict[str, object]:
        """Serialize safe audit/reporting fields (excludes runtime monotonic deadline)."""
        return {
            "hostname": self.hostname,
            "pinned_ip": self.pinned_ip,
            "address_family": self.address_family.value,
            "effective_ttl_seconds": self.effective_ttl_seconds,
            "resolved_at": self.resolved_at.astimezone(UTC).isoformat(),
            "expires_at": self.expires_at.astimezone(UTC).isoformat(),
        }


@dataclass(frozen=True, slots=True)
class DNSValidationResult:
    """Context-bound, immutable DNS validation decision.

    Bound strictly to `(engagement_id, target_id, authorized_hostname)` so a validated
    result can never be reused across engagements, targets, or other hostnames.
    """

    engagement_id: str
    target_id: str
    authorized_hostname: str
    status: DNSValidationStatus
    cname_chain: tuple[CNAMEHop, ...]
    resolved_addresses: tuple[ResolvedAddressRecord, ...]
    pinned_destinations: tuple[PinnedDestination, ...]
    effective_ttl_seconds: int | None
    resolved_at: datetime
    expires_at: datetime | None
    monotonic_expires_at: float | None
    resolver_version: str
    classifier_version: str
    dns_policy_version: str
    reason_codes: tuple[PolicyReasonCode, ...]
    explanation: str

    def __post_init__(self) -> None:
        if not isinstance(self.resolved_at, datetime) or self.resolved_at.tzinfo is None:
            raise ValidationAppError("DNSValidationResult resolved_at must be timezone-aware UTC.")
        if self.expires_at is not None and (
            not isinstance(self.expires_at, datetime) or self.expires_at.tzinfo is None
        ):
            raise ValidationAppError("DNSValidationResult expires_at must be timezone-aware UTC.")
        if self.monotonic_expires_at is not None and (
            isinstance(self.monotonic_expires_at, bool)
            or not isinstance(self.monotonic_expires_at, (int, float))
            or not math.isfinite(self.monotonic_expires_at)
        ):
            raise ValidationAppError(
                "DNSValidationResult monotonic_expires_at must be a finite numeric value."
            )

        if self.status is DNSValidationStatus.VALID:
            if not isinstance(self.engagement_id, str) or not self.engagement_id.strip():
                raise ValidationAppError(
                    "VALID DNSValidationResult must have a non-empty engagement_id."
                )
            if not isinstance(self.target_id, str) or not self.target_id.strip():
                raise ValidationAppError(
                    "VALID DNSValidationResult must have a non-empty target_id."
                )
            if canonicalize_hostname(self.authorized_hostname) != self.authorized_hostname:
                raise ValidationAppError(
                    "VALID DNSValidationResult must have a canonical authorized_hostname."
                )
            if not self.pinned_destinations:
                raise ValidationAppError(
                    "VALID DNSValidationResult must contain at least one PinnedDestination."
                )
            if (
                isinstance(self.effective_ttl_seconds, bool)
                or not isinstance(self.effective_ttl_seconds, int)
                or not (1 <= self.effective_ttl_seconds <= MAX_PIN_TTL_SECONDS)
            ):
                raise ValidationAppError(
                    f"VALID DNSValidationResult effective_ttl_seconds must be between 1 and "
                    f"{MAX_PIN_TTL_SECONDS}."
                )
            if self.expires_at is None or self.monotonic_expires_at is None:
                raise ValidationAppError(
                    "VALID DNSValidationResult must define both expires_at and "
                    "monotonic_expires_at."
                )
            resolved_utc = self.resolved_at.astimezone(UTC)
            expires_utc = self.expires_at.astimezone(UTC)
            if expires_utc != resolved_utc + timedelta(seconds=self.effective_ttl_seconds):
                raise ValidationAppError(
                    "VALID DNSValidationResult expires_at must equal "
                    "resolved_at + effective_ttl_seconds."
                )
            seen_pin_keys: set[tuple[str, str, AddressFamily]] = set()
            for pin in self.pinned_destinations:
                if pin.hostname != self.authorized_hostname:
                    raise ValidationAppError(
                        "Every PinnedDestination must belong to the authorized_hostname."
                    )
                if (
                    pin.effective_ttl_seconds != self.effective_ttl_seconds
                    or pin.resolved_at.astimezone(UTC) != resolved_utc
                    or pin.expires_at.astimezone(UTC) != expires_utc
                    or pin.monotonic_expires_at != self.monotonic_expires_at
                ):
                    raise ValidationAppError(
                        "All PinnedDestinations must share identical TTL and expiry boundaries."
                    )
                pin_key = (pin.hostname, pin.pinned_ip, pin.address_family)
                if pin_key in seen_pin_keys:
                    raise ValidationAppError(
                        "VALID DNSValidationResult must not contain duplicate PinnedDestinations."
                    )
                seen_pin_keys.add(pin_key)
        else:
            if self.pinned_destinations:
                raise ValidationAppError(
                    "Non-VALID DNSValidationResult must not carry usable PinnedDestinations."
                )

    @property
    def allows_execution(self) -> bool:
        """DNS validation alone NEVER authorizes execution."""
        return False

    def is_expired(self, *, monotonic_now: float) -> bool:
        """Return True if the result is not VALID or its monotonic deadline has elapsed."""
        if self.status is not DNSValidationStatus.VALID:
            return True
        if self.monotonic_expires_at is None or not math.isfinite(monotonic_now):
            return True
        return monotonic_now >= self.monotonic_expires_at

    def to_audit_dict(self) -> dict[str, object]:
        """Serialize persistent audit/reporting representation (omits monotonic deadline)."""
        return {
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "authorized_hostname": self.authorized_hostname,
            "status": self.status.value,
            "cname_chain": [hop.to_audit_dict() for hop in self.cname_chain],
            "resolved_addresses": [addr.to_audit_dict() for addr in self.resolved_addresses],
            "pinned_destinations": [pin.to_audit_dict() for pin in self.pinned_destinations],
            "effective_ttl_seconds": self.effective_ttl_seconds,
            "resolved_at": self.resolved_at.astimezone(UTC).isoformat(),
            "expires_at": (
                self.expires_at.astimezone(UTC).isoformat() if self.expires_at is not None else None
            ),
            "resolver_version": self.resolver_version,
            "classifier_version": self.classifier_version,
            "dns_policy_version": self.dns_policy_version,
            "reason_codes": [code.value for code in self.reason_codes],
            "explanation": self.explanation,
        }


# ---------------------------------------------------------------------------
# Pure Deterministic DNS Policy Functions
# ---------------------------------------------------------------------------


def compute_effective_ttl(ttls: Sequence[int]) -> tuple[int | None, PolicyReasonCode | None]:
    """Compute effective pin TTL = min(min(ttls), 60).

    Rejects empty sequences, non-integers, booleans, negative TTLs (`DNS_TTL_INVALID`),
    and zero TTLs (`DNS_ZERO_TTL_PROHIBITED`). Never increases a TTL.
    """
    if not ttls:
        return None, PolicyReasonCode.DNS_TTL_INVALID

    min_ttl: int | None = None
    for ttl in ttls:
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 0:
            return None, PolicyReasonCode.DNS_TTL_INVALID
        if ttl == 0:
            return None, PolicyReasonCode.DNS_ZERO_TTL_PROHIBITED
        if min_ttl is None or ttl < min_ttl:
            min_ttl = ttl

    if min_ttl is None:
        return None, PolicyReasonCode.DNS_TTL_INVALID
    return min(min_ttl, MAX_PIN_TTL_SECONDS), None


def _fail_result(
    *,
    engagement_id: str,
    target_id: str,
    authorized_hostname: str,
    status: DNSValidationStatus,
    resolved_at: datetime,
    resolver_version: str,
    reason_codes: tuple[PolicyReasonCode, ...],
    explanation: str,
    cname_chain: tuple[CNAMEHop, ...] = (),
    resolved_addresses: tuple[ResolvedAddressRecord, ...] = (),
) -> DNSValidationResult:
    safe_now = (
        resolved_at.astimezone(UTC)
        if isinstance(resolved_at, datetime) and resolved_at.tzinfo is not None
        else datetime.now(UTC)
    )
    return DNSValidationResult(
        engagement_id=engagement_id,
        target_id=target_id,
        authorized_hostname=authorized_hostname,
        status=status,
        cname_chain=cname_chain,
        resolved_addresses=resolved_addresses,
        pinned_destinations=(),
        effective_ttl_seconds=None,
        resolved_at=safe_now,
        expires_at=None,
        monotonic_expires_at=None,
        resolver_version=resolver_version,
        classifier_version=ADDRESS_CLASSIFIER_VERSION,
        dns_policy_version=DNS_POLICY_VERSION,
        reason_codes=reason_codes,
        explanation=explanation,
    )


def evaluate_dns_resolution(
    *,
    engagement_id: str,
    target_id: str,
    authorized_hostname: str,
    cname_hops: Sequence[RawCNAMEHop] = (),
    a_status: DNSFamilyQueryStatus = DNSFamilyQueryStatus.NO_ANSWER,
    aaaa_status: DNSFamilyQueryStatus = DNSFamilyQueryStatus.NO_ANSWER,
    answers: Sequence[RawAddressAnswer] = (),
    exclusions: Sequence[ScopeExclusionRecord] = (),
    allow_private_targets: bool = False,
    hostname_is_registered: bool = True,
    resolved_at: datetime,
    monotonic_resolved_at: float,
    resolver_version: str = "offline-domain",
) -> DNSValidationResult:
    """Deterministically evaluate raw DNS answers against CyberSentinelAI DNS policy.

    Pure function with zero I/O. Fails closed on any ambiguity, error, exclusion match,
    prohibited address tier, mixed Tier 2/Tier 3 answer set, CNAME loop/depth violation,
    or invalid/zero TTL.
    """
    # 1. Context & timestamp input validation
    if (
        not isinstance(engagement_id, str)
        or not engagement_id.strip()
        or not isinstance(target_id, str)
        or not target_id.strip()
        or not isinstance(resolved_at, datetime)
        or resolved_at.tzinfo is None
        or not math.isfinite(monotonic_resolved_at)
    ):
        return _fail_result(
            engagement_id=engagement_id if isinstance(engagement_id, str) else "",
            target_id=target_id if isinstance(target_id, str) else "",
            authorized_hostname=authorized_hostname if isinstance(authorized_hostname, str) else "",
            status=DNSValidationStatus.INVALID,
            resolved_at=resolved_at,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
            explanation=(
                "DNS validation requires valid context IDs, UTC timestamp, and monotonic clock."
            ),
        )

    now_utc = resolved_at.astimezone(UTC)

    try:
        canonical_host = canonicalize_hostname(authorized_hostname)
    except ValidationAppError:
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=authorized_hostname,
            status=DNSValidationStatus.INVALID,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
            explanation="Authorized hostname failed canonical IDNA2008 validation.",
        )

    if not hostname_is_registered:
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.INVALID,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.TARGET_NOT_REGISTERED,),
            explanation="Hostname is not explicitly registered under this engagement.",
        )

    # 2. Validate all engagement-owned exclusions fail-closed before matching
    owned_exclusions = [e for e in exclusions if e.engagement_id == engagement_id]
    for excl in owned_exclusions:
        try:
            _validate_owned_exclusion(excl)
        except ValidationAppError:
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.FAILED_CLOSED,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                explanation=(
                    "A persisted engagement exclusion failed validation; "
                    "DNS evaluation failed closed."
                ),
            )

    hostname_exclusions = [e for e in owned_exclusions if e.exclusion_type is TargetType.HOSTNAME]
    ip_cidr_exclusions = [
        e for e in owned_exclusions if e.exclusion_type in (TargetType.IP, TargetType.CIDR)
    ]

    # Check authorized hostname itself against hostname exclusions
    for excl in hostname_exclusions:
        if _hostname_matches_exclusion(
            canonical_host,
            excl.canonical_value,
            excl.include_subdomains,
        ):
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.EXCLUSION_MATCHED,),
                explanation="Authorized hostname matches an explicit engagement scope exclusion.",
            )

    # 3. Validate CNAME chain (continuity, loops, depth, TTL, and hostname exclusions)
    if len(cname_hops) > MAX_CNAME_DEPTH:
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.INVALID,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.DNS_CNAME_DEPTH_EXCEEDED,),
            explanation=f"CNAME chain exceeds maximum allowed depth of {MAX_CNAME_DEPTH}.",
        )

    validated_cnames: list[CNAMEHop] = []
    visited_names: set[str] = {canonical_host}
    expected_alias = canonical_host
    all_ttls: list[int] = []

    for raw_hop in cname_hops:
        ttl_val, ttl_err = compute_effective_ttl([raw_hop.ttl])
        if ttl_err is not None or ttl_val is None:
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(ttl_err or PolicyReasonCode.DNS_TTL_INVALID,),
                explanation="CNAME hop has an invalid or prohibited zero TTL.",
                cname_chain=tuple(validated_cnames),
            )
        try:
            hop_alias = canonicalize_hostname(raw_hop.alias)
            hop_target = canonicalize_hostname(raw_hop.target)
        except ValidationAppError:
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.DNS_CNAME_INVALID,),
                explanation="CNAME hop contains an invalid hostname.",
                cname_chain=tuple(validated_cnames),
            )

        if hop_alias != expected_alias:
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.DNS_CNAME_INVALID,),
                explanation="CNAME chain is discontinuous or conflicting.",
                cname_chain=tuple(validated_cnames),
            )

        if hop_target in visited_names:
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.DNS_CNAME_LOOP_DETECTED,),
                explanation="CNAME chain contains a loop or self-reference.",
                cname_chain=tuple(validated_cnames),
            )

        hop = CNAMEHop(alias=hop_alias, target=hop_target, ttl=raw_hop.ttl)
        validated_cnames.append(hop)
        visited_names.add(hop_target)
        expected_alias = hop_target
        all_ttls.append(raw_hop.ttl)

        for excl in hostname_exclusions:
            if _hostname_matches_exclusion(
                hop_target, excl.canonical_value, excl.include_subdomains
            ):
                return _fail_result(
                    engagement_id=engagement_id,
                    target_id=target_id,
                    authorized_hostname=canonical_host,
                    status=DNSValidationStatus.INVALID,
                    resolved_at=now_utc,
                    resolver_version=resolver_version,
                    reason_codes=(PolicyReasonCode.EXCLUSION_MATCHED,),
                    explanation="CNAME target matches an explicit engagement hostname exclusion.",
                    cname_chain=tuple(validated_cnames),
                )

    cname_tuple = tuple(validated_cnames)

    # 4. A / AAAA query consistency checks (a successful family must NEVER mask an errored family)
    if a_status is DNSFamilyQueryStatus.ERROR or aaaa_status is DNSFamilyQueryStatus.ERROR:
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.FAILED_CLOSED,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.DNS_RESOLUTION_AMBIGUOUS,),
            explanation=(
                "DNS resolution failed closed because one or more address-family queries "
                "returned an error; partial A/AAAA answers cannot mask a failed family."
            ),
            cname_chain=cname_tuple,
        )

    if (
        a_status is DNSFamilyQueryStatus.NO_ANSWER and aaaa_status is DNSFamilyQueryStatus.NO_ANSWER
    ) or not answers:
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.FAILED_CLOSED,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.DNS_EMPTY_RESPONSE,),
            explanation="DNS resolution returned no A or AAAA address records.",
            cname_chain=cname_tuple,
        )

    a_count = sum(1 for ans in answers if ans.record_type is DNSRecordType.A)
    aaaa_count = sum(1 for ans in answers if ans.record_type is DNSRecordType.AAAA)

    # Ensure reported family statuses are consistent with supplied answers
    if (a_status is DNSFamilyQueryStatus.OK and a_count == 0) or (
        a_status is DNSFamilyQueryStatus.NO_ANSWER and a_count > 0
    ):
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.FAILED_CLOSED,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.DNS_RESOLUTION_AMBIGUOUS,),
            explanation="Inconsistent A query status and answer record count.",
            cname_chain=cname_tuple,
        )
    if (aaaa_status is DNSFamilyQueryStatus.OK and aaaa_count == 0) or (
        aaaa_status is DNSFamilyQueryStatus.NO_ANSWER and aaaa_count > 0
    ):
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.FAILED_CLOSED,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.DNS_RESOLUTION_AMBIGUOUS,),
            explanation="Inconsistent AAAA query status and answer record count.",
            cname_chain=cname_tuple,
        )

    if (
        a_count > MAX_RECORDS_PER_FAMILY
        or aaaa_count > MAX_RECORDS_PER_FAMILY
        or len(answers) > MAX_TOTAL_RESOLVED_ADDRESSES
    ):
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.FAILED_CLOSED,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.DNS_RESOLUTION_FAILED,),
            explanation="DNS response exceeds maximum permitted address record count.",
            cname_chain=cname_tuple,
        )

    # 5. Validate each answer record (owner_name, record-type/family, TTL, classification)
    final_owner = expected_alias
    resolved_records: list[ResolvedAddressRecord] = []
    for raw_ans in answers:
        if not isinstance(raw_ans.owner_name, str) or not raw_ans.owner_name.strip():
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                explanation="DNS answer record is missing a valid owner_name.",
                cname_chain=cname_tuple,
            )
        try:
            canonical_owner = canonicalize_hostname(raw_ans.owner_name)
        except ValidationAppError:
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                explanation="DNS answer record owner_name failed canonical hostname validation.",
                cname_chain=cname_tuple,
            )
        if canonical_owner != final_owner:
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.DNS_RESOLUTION_AMBIGUOUS,),
                explanation=(
                    "DNS answer owner_name does not match the final canonical CNAME target "
                    "or authorized hostname."
                ),
                cname_chain=cname_tuple,
            )

        if raw_ans.record_type not in (DNSRecordType.A, DNSRecordType.AAAA):
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.DNS_RECORD_TYPE_MISMATCH,),
                explanation="DNS answer record must have type A or AAAA.",
                cname_chain=cname_tuple,
            )

        _, ttl_err = compute_effective_ttl([raw_ans.ttl])
        if ttl_err is not None:
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(ttl_err,),
                explanation="DNS answer record has an invalid or prohibited zero TTL.",
                cname_chain=cname_tuple,
            )

        try:
            parsed_raw = ipaddress.ip_address(raw_ans.ip.strip())
        except ValueError:
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
                explanation="DNS answer contains an invalid IP address literal.",
                cname_chain=cname_tuple,
            )

        if raw_ans.record_type is DNSRecordType.A and not isinstance(
            parsed_raw, ipaddress.IPv4Address
        ):
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.DNS_RECORD_TYPE_MISMATCH,),
                explanation="DNS A record contained a non-IPv4 address.",
                cname_chain=cname_tuple,
            )
        if raw_ans.record_type is DNSRecordType.AAAA and not isinstance(
            parsed_raw, ipaddress.IPv6Address
        ):
            return _fail_result(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=canonical_host,
                status=DNSValidationStatus.INVALID,
                resolved_at=now_utc,
                resolver_version=resolver_version,
                reason_codes=(PolicyReasonCode.DNS_RECORD_TYPE_MISMATCH,),
                explanation="DNS AAAA record contained a non-IPv6 address.",
                cname_chain=cname_tuple,
            )

        classification = classify_ip_address(parsed_raw)
        rec = ResolvedAddressRecord(
            ip=classification.normalized_address,
            raw_ip=parsed_raw.compressed,
            record_type=raw_ans.record_type,
            raw_ttl=raw_ans.ttl,
            classification=classification,
        )
        resolved_records.append(rec)
        all_ttls.append(raw_ans.ttl)

    # Sort deterministically by (record_type, ip, raw_ip)
    resolved_records.sort(key=lambda r: (r.record_type.value, r.ip, r.raw_ip))
    resolved_tuple = tuple(resolved_records)

    # 6. Check every resolved IP against IP/CIDR exclusions
    for rec in resolved_tuple:
        norm_ip, _ = normalize_ip_address(rec.ip)
        for excl in ip_cidr_exclusions:
            if _ip_matches_ip_or_cidr(norm_ip, excl.exclusion_type, excl.canonical_value):
                return _fail_result(
                    engagement_id=engagement_id,
                    target_id=target_id,
                    authorized_hostname=canonical_host,
                    status=DNSValidationStatus.INVALID,
                    resolved_at=now_utc,
                    resolver_version=resolver_version,
                    reason_codes=(PolicyReasonCode.EXCLUSION_MATCHED,),
                    explanation=(
                        "A resolved IP address matches an explicit engagement IP/CIDR exclusion."
                    ),
                    cname_chain=cname_tuple,
                    resolved_addresses=resolved_tuple,
                )

    # 7. Enforce Tier 1, Tier 2 opt-in, and mixed Tier 2 / Tier 3 prohibition
    tiers = {rec.classification.tier for rec in resolved_tuple}
    if AddressPolicyTier.TIER_1_PROHIBITED in tiers:
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.INVALID,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.DESTINATION_TIER1_PROHIBITED,),
            explanation=(
                "One or more resolved IP addresses fall within a Tier 1 prohibited "
                "special-purpose range and are always denied."
            ),
            cname_chain=cname_tuple,
            resolved_addresses=resolved_tuple,
        )

    if (
        AddressPolicyTier.TIER_2_PRIVATE_OPT_IN in tiers
        and AddressPolicyTier.TIER_3_PUBLIC_GLOBAL in tiers
    ):
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.INVALID,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.DNS_MIXED_ADDRESS_TIERS_PROHIBITED,),
            explanation=(
                "DNS response mixes private (Tier 2) and public (Tier 3) addresses; "
                "mixed-tier answers are prohibited."
            ),
            cname_chain=cname_tuple,
            resolved_addresses=resolved_tuple,
        )

    if AddressPolicyTier.TIER_2_PRIVATE_OPT_IN in tiers and not allow_private_targets:
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.INVALID,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_REQUIRED,),
            explanation=(
                "Resolved IP addresses fall within private/shared space (Tier 2) and "
                "engagement private-target opt-in is disabled."
            ),
            cname_chain=cname_tuple,
            resolved_addresses=resolved_tuple,
        )

    # 8. Compute capped effective TTL and construct context-bound PinnedDestinations
    effective_ttl, ttl_err = compute_effective_ttl(all_ttls)
    if ttl_err is not None or effective_ttl is None:
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_host,
            status=DNSValidationStatus.INVALID,
            resolved_at=now_utc,
            resolver_version=resolver_version,
            reason_codes=(ttl_err or PolicyReasonCode.DNS_TTL_INVALID,),
            explanation="Effective DNS TTL failed policy validation.",
            cname_chain=cname_tuple,
            resolved_addresses=resolved_tuple,
        )

    expires_at = now_utc + timedelta(seconds=effective_ttl)
    monotonic_expires_at = monotonic_resolved_at + float(effective_ttl)

    # Deduplicate pinned destinations by (pinned_ip, address_family) deterministically
    seen_pins: set[tuple[str, AddressFamily]] = set()
    pins: list[PinnedDestination] = []
    for rec in resolved_tuple:
        key = (rec.ip, rec.classification.address_family)
        if key in seen_pins:
            continue
        seen_pins.add(key)
        pins.append(
            PinnedDestination(
                hostname=canonical_host,
                pinned_ip=rec.ip,
                address_family=rec.classification.address_family,
                effective_ttl_seconds=effective_ttl,
                resolved_at=now_utc,
                expires_at=expires_at,
                monotonic_expires_at=monotonic_expires_at,
            )
        )

    return DNSValidationResult(
        engagement_id=engagement_id,
        target_id=target_id,
        authorized_hostname=canonical_host,
        status=DNSValidationStatus.VALID,
        cname_chain=cname_tuple,
        resolved_addresses=resolved_tuple,
        pinned_destinations=tuple(pins),
        effective_ttl_seconds=effective_ttl,
        resolved_at=now_utc,
        expires_at=expires_at,
        monotonic_expires_at=monotonic_expires_at,
        resolver_version=resolver_version,
        classifier_version=ADDRESS_CLASSIFIER_VERSION,
        dns_policy_version=DNS_POLICY_VERSION,
        reason_codes=(PolicyReasonCode.DNS_VALIDATED_PINNED,),
        explanation=(
            "DNS answers validated against CNAME, TTL, exclusion, and address policies; "
            "pinned destinations created (execution still requires policy checkpoints)."
        ),
    )


def verify_dns_result_for_context(
    result: DNSValidationResult,
    *,
    engagement_id: str,
    target_id: str,
    authorized_hostname: str,
    monotonic_now: float,
    expected_dns_policy_version: str = DNS_POLICY_VERSION,
    expected_classifier_version: str = ADDRESS_CLASSIFIER_VERSION,
    expected_resolver_version: str | None = None,
) -> DNSValidationResult:
    """Verify context binding, policy/classifier/resolver versions, and monotonic runtime expiry.

    Wall-clock adjustments cannot extend lifetime because expiry is evaluated strictly
    against `monotonic_now >= result.monotonic_expires_at`.
    """
    try:
        canonical_expected = canonicalize_hostname(authorized_hostname)
    except ValidationAppError:
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=authorized_hostname,
            status=DNSValidationStatus.INVALID,
            resolved_at=result.resolved_at,
            resolver_version=result.resolver_version,
            reason_codes=(PolicyReasonCode.DNS_CONTEXT_MISMATCH,),
            explanation="Expected authorized hostname failed canonical validation.",
        )

    if (
        result.engagement_id != engagement_id
        or result.target_id != target_id
        or result.authorized_hostname != canonical_expected
    ):
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_expected,
            status=DNSValidationStatus.INVALID,
            resolved_at=result.resolved_at,
            resolver_version=result.resolver_version,
            reason_codes=(PolicyReasonCode.DNS_CONTEXT_MISMATCH,),
            explanation=(
                "DNS validation result does not match the requested engagement, target, "
                "or canonical hostname and cannot be reused across contexts."
            ),
        )

    # Enforce policy, address-classifier, and optional resolver version binding (fail closed)
    if (
        not isinstance(expected_dns_policy_version, str)
        or not expected_dns_policy_version.strip()
        or not isinstance(result.dns_policy_version, str)
        or not result.dns_policy_version.strip()
        or result.dns_policy_version != expected_dns_policy_version
        or not isinstance(expected_classifier_version, str)
        or not expected_classifier_version.strip()
        or not isinstance(result.classifier_version, str)
        or not result.classifier_version.strip()
        or result.classifier_version != expected_classifier_version
    ):
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_expected,
            status=DNSValidationStatus.INVALID,
            resolved_at=result.resolved_at,
            resolver_version=result.resolver_version,
            reason_codes=(PolicyReasonCode.DNS_CONTEXT_MISMATCH,),
            explanation=(
                "DNS validation result policy or address-classifier version does not match "
                "the active version contract."
            ),
        )

    if expected_resolver_version is not None and (
        not isinstance(expected_resolver_version, str)
        or not expected_resolver_version.strip()
        or not isinstance(result.resolver_version, str)
        or not result.resolver_version.strip()
        or result.resolver_version != expected_resolver_version
    ):
        return _fail_result(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=canonical_expected,
            status=DNSValidationStatus.INVALID,
            resolved_at=result.resolved_at,
            resolver_version=result.resolver_version,
            reason_codes=(PolicyReasonCode.DNS_CONTEXT_MISMATCH,),
            explanation=(
                "DNS validation result resolver version does not match the expected resolver."
            ),
        )

    if result.status is not DNSValidationStatus.VALID:
        return result

    if result.is_expired(monotonic_now=monotonic_now):
        return DNSValidationResult(
            engagement_id=result.engagement_id,
            target_id=result.target_id,
            authorized_hostname=result.authorized_hostname,
            status=DNSValidationStatus.EXPIRED,
            cname_chain=result.cname_chain,
            resolved_addresses=result.resolved_addresses,
            pinned_destinations=(),
            effective_ttl_seconds=result.effective_ttl_seconds,
            resolved_at=result.resolved_at,
            expires_at=result.expires_at,
            monotonic_expires_at=result.monotonic_expires_at,
            resolver_version=result.resolver_version,
            classifier_version=result.classifier_version,
            dns_policy_version=result.dns_policy_version,
            reason_codes=(PolicyReasonCode.DNS_PIN_EXPIRED,),
            explanation="Validated DNS pin has expired according to the monotonic deadline.",
        )

    return result
