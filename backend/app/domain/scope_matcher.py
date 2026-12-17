"""Versioned, pure, offline domain scope matcher (Phase 3B.2).

Responsibilities:
- Deterministically match a candidate destination (hostname, IP, CIDR, or URL)
  against an engagement's registered targets and persisted scope exclusions.
- Distinguish `INCLUDED`, `EXCLUDED`, `NOT_INCLUDED`, and `INVALID`.
- Guarantee exclusions ALWAYS override inclusions regardless of input ordering.
- Normalize IPv4-mapped IPv6 addresses and subnets without enumerating CIDRs.
- Enforce strict URL scheme, effective-port, host, and path segment-boundary rules,
  rejecting encoded/double-encoded traversal, encoded separators, dot-segments,
  backslashes, and ambiguous paths.
- Never perform database access, DNS resolution, HTTP requests, or network I/O.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from app.core.exceptions import ValidationAppError
from app.domain.address_policy import (
    IPAddress,
    IPNetwork,
    normalize_ip_address,
    normalize_ip_network,
)
from app.domain.engagements import TargetRecord, TargetType
from app.domain.policy import PolicyReasonCode, ScopeExclusionRecord
from app.domain.target_canonicalizer import (
    canonicalize_cidr,
    canonicalize_hostname,
    canonicalize_ip,
    canonicalize_url,
)

SCOPE_MATCHER_VERSION = "1.0.0"


class ScopeMatchStatus(StrEnum):
    """Deterministic offline scope matching outcome."""

    INCLUDED = "included"
    EXCLUDED = "excluded"
    NOT_INCLUDED = "not_included"
    INVALID = "invalid"


@dataclass(frozen=True, slots=True)
class ScopeCandidate:
    """Candidate destination to evaluate against engagement targets and exclusions."""

    candidate_type: TargetType
    value: str


@dataclass(frozen=True, slots=True)
class ParsedURLScope:
    """Decomposed canonical URL with strict path-boundary metadata."""

    canonical_url: str
    scheme: str
    host: str
    host_ip: IPAddress | None
    effective_port: int
    path: str
    query: str
    has_query_delimiter: bool


@dataclass(frozen=True, slots=True)
class ScopeMatchResult:
    """Immutable, deterministic result of offline scope matching."""

    status: ScopeMatchStatus
    candidate_type: TargetType
    canonical_candidate: str | None
    reason_code: PolicyReasonCode
    explanation: str
    matcher_version: str
    matched_target_ids: tuple[str, ...] = ()
    matched_exclusion_ids: tuple[str, ...] = ()
    requires_dns_validation: bool = False
    url_host_ip: IPAddress | None = None


def parse_and_validate_url_for_scope(raw_url: str) -> ParsedURLScope:
    """Canonicalize a URL via the shared domain canonicalizer and decompose for scope matching.

    All path-safety invariants (RFC 3986 unreserved normalization, uppercase hex, rejection of
    `%25`, `%2e`, `%2f`, `%5c`, `%00`, dot-segments, backslashes, and `//`) are enforced by
    `canonicalize_url` -> `normalize_and_validate_url_path`.
    """
    canonical = canonicalize_url(raw_url)
    parsed = urlsplit(canonical)
    normalized_path = parsed.path or "/"

    scheme = parsed.scheme
    default_port = 80 if scheme == "http" else 443
    effective_port = parsed.port if parsed.port is not None else default_port

    raw_host = parsed.hostname or ""
    host_ip: IPAddress | None = None
    try:
        normalized_ip, _ = normalize_ip_address(raw_host)
    except ValidationAppError:
        normalized_host = raw_host
    else:
        host_ip = normalized_ip
        normalized_host = normalized_ip.compressed

    has_query_delimiter = "?" in canonical
    return ParsedURLScope(
        canonical_url=canonical,
        scheme=scheme,
        host=normalized_host,
        host_ip=host_ip,
        effective_port=effective_port,
        path=normalized_path,
        query=parsed.query,
        has_query_delimiter=has_query_delimiter,
    )


def _hostname_matches_exclusion(
    candidate_host: str,
    excl_host: str,
    include_subdomains: bool,
) -> bool:
    if candidate_host == excl_host:
        return True
    if include_subdomains:
        return candidate_host.endswith(f".{excl_host}")
    return False


def _url_path_matches(candidate_path: str, rule_path: str) -> bool:
    """Segment-boundary descendant path matching: `/app` matches `/app` and `/app/users`,
    never `/app-admin`."""
    if rule_path == "/":
        return candidate_path.startswith("/")
    base = rule_path.rstrip("/")
    return candidate_path == base or candidate_path.startswith(f"{base}/")


def _ip_matches_ip_or_cidr(
    cand_ip: IPAddress,
    rule_type: TargetType,
    rule_value: str,
) -> bool:
    if rule_type is TargetType.IP:
        try:
            rule_ip, _ = normalize_ip_address(rule_value)
        except ValidationAppError:
            return False
        return cand_ip == rule_ip
    if rule_type is TargetType.CIDR:
        try:
            rule_net, _ = normalize_ip_network(rule_value)
        except ValidationAppError:
            return False
        return cand_ip.version == rule_net.version and cand_ip in rule_net
    return False


def _cidr_included_by_rule(
    cand_net: IPNetwork,
    rule_type: TargetType,
    rule_value: str,
) -> bool:
    if rule_type is TargetType.CIDR:
        try:
            rule_net, _ = normalize_ip_network(rule_value)
        except ValidationAppError:
            return False
        if isinstance(cand_net, ipaddress.IPv4Network) and isinstance(
            rule_net, ipaddress.IPv4Network
        ):
            return cand_net.subnet_of(rule_net)
        if isinstance(cand_net, ipaddress.IPv6Network) and isinstance(
            rule_net, ipaddress.IPv6Network
        ):
            return cand_net.subnet_of(rule_net)
        return False

    if rule_type is TargetType.IP and cand_net.prefixlen == cand_net.max_prefixlen:
        try:
            rule_ip, _ = normalize_ip_address(rule_value)
        except ValidationAppError:
            return False
        return cand_net.network_address == rule_ip

    return False


def _cidr_excluded_by_rule(
    cand_net: IPNetwork,
    rule_type: TargetType,
    rule_value: str,
) -> bool:
    """Conservative CIDR exclusion: any overlap with an excluded CIDR or containment of an
    excluded IP causes the candidate CIDR to be excluded (without enumerating addresses)."""
    if rule_type is TargetType.CIDR:
        try:
            rule_net, _ = normalize_ip_network(rule_value)
        except ValidationAppError:
            return False
        if isinstance(cand_net, ipaddress.IPv4Network) and isinstance(
            rule_net, ipaddress.IPv4Network
        ):
            return cand_net.overlaps(rule_net)
        if isinstance(cand_net, ipaddress.IPv6Network) and isinstance(
            rule_net, ipaddress.IPv6Network
        ):
            return cand_net.overlaps(rule_net)
        return False

    if rule_type is TargetType.IP:
        try:
            rule_ip, _ = normalize_ip_address(rule_value)
        except ValidationAppError:
            return False
        return rule_ip.version == cand_net.version and rule_ip in cand_net

    return False


def _validate_owned_exclusion(excl: ScopeExclusionRecord) -> None:
    """Strictly validate a persisted engagement exclusion so invalid rules fail closed."""
    if excl.exclusion_type is TargetType.HOSTNAME:
        canonical = canonicalize_hostname(excl.canonical_value)
        if canonical != excl.canonical_value:
            raise ValidationAppError("Persisted hostname exclusion is not canonical.")
    elif excl.exclusion_type is TargetType.IP:
        canonicalize_ip(excl.canonical_value)
        normalize_ip_address(excl.canonical_value)
    elif excl.exclusion_type is TargetType.CIDR:
        canonicalize_cidr(excl.canonical_value)
        normalize_ip_network(excl.canonical_value)
    elif excl.exclusion_type is TargetType.URL:
        parse_and_validate_url_for_scope(excl.canonical_value)
    else:
        raise ValidationAppError("Unsupported persisted exclusion type.")


class ScopeMatcher:
    """Pure, deterministic, versioned offline scope matcher."""

    def match(
        self,
        *,
        engagement_id: str,
        candidate: ScopeCandidate,
        targets: Sequence[TargetRecord],
        exclusions: Sequence[ScopeExclusionRecord],
    ) -> ScopeMatchResult:
        """Evaluate whether `candidate` is included, excluded, not included, or invalid."""
        owned_targets = [t for t in targets if t.engagement_id == engagement_id]
        owned_exclusions = [e for e in exclusions if e.engagement_id == engagement_id]

        # Fail closed if ANY persisted engagement exclusion is malformed or invalid.
        for excl in owned_exclusions:
            try:
                _validate_owned_exclusion(excl)
            except ValidationAppError:
                return ScopeMatchResult(
                    status=ScopeMatchStatus.INVALID,
                    candidate_type=candidate.candidate_type,
                    canonical_candidate=None,
                    reason_code=PolicyReasonCode.POLICY_INPUT_INVALID,
                    explanation=(
                        "A persisted engagement scope exclusion failed validation; "
                        "scope evaluation failed closed."
                    ),
                    matcher_version=SCOPE_MATCHER_VERSION,
                    requires_dns_validation=candidate.candidate_type
                    in (TargetType.HOSTNAME, TargetType.URL),
                )

        if candidate.candidate_type is TargetType.HOSTNAME:
            return self._match_hostname(candidate.value, owned_targets, owned_exclusions)
        if candidate.candidate_type is TargetType.IP:
            return self._match_ip(candidate.value, owned_targets, owned_exclusions)
        if candidate.candidate_type is TargetType.CIDR:
            return self._match_cidr(candidate.value, owned_targets, owned_exclusions)
        if candidate.candidate_type is TargetType.URL:
            return self._match_url(candidate.value, owned_targets, owned_exclusions)

        return ScopeMatchResult(
            status=ScopeMatchStatus.INVALID,
            candidate_type=candidate.candidate_type,
            canonical_candidate=None,
            reason_code=PolicyReasonCode.POLICY_INPUT_INVALID,
            explanation="Unsupported candidate type for scope matching.",
            matcher_version=SCOPE_MATCHER_VERSION,
        )

    def _match_hostname(
        self,
        raw_value: str,
        targets: Sequence[TargetRecord],
        exclusions: Sequence[ScopeExclusionRecord],
    ) -> ScopeMatchResult:
        try:
            canonical = canonicalize_hostname(raw_value)
        except ValidationAppError:
            return ScopeMatchResult(
                status=ScopeMatchStatus.INVALID,
                candidate_type=TargetType.HOSTNAME,
                canonical_candidate=None,
                reason_code=PolicyReasonCode.POLICY_INPUT_INVALID,
                explanation="Candidate hostname failed canonical validation.",
                matcher_version=SCOPE_MATCHER_VERSION,
                requires_dns_validation=True,
            )

        matched_target_ids: list[str] = []
        for target in targets:
            if target.target_type is TargetType.HOSTNAME and target.value == canonical:
                matched_target_ids.append(target.id)

        matched_exclusion_ids: list[str] = []
        for excl in exclusions:
            if excl.exclusion_type is TargetType.HOSTNAME and _hostname_matches_exclusion(
                canonical,
                excl.canonical_value,
                excl.include_subdomains,
            ):
                matched_exclusion_ids.append(excl.id)

        return self._finalize(
            candidate_type=TargetType.HOSTNAME,
            canonical_candidate=canonical,
            matched_target_ids=matched_target_ids,
            matched_exclusion_ids=matched_exclusion_ids,
            requires_dns_validation=True,
        )

    def _match_ip(
        self,
        raw_value: str,
        targets: Sequence[TargetRecord],
        exclusions: Sequence[ScopeExclusionRecord],
    ) -> ScopeMatchResult:
        try:
            canonicalize_ip(raw_value)
            norm_ip, _ = normalize_ip_address(raw_value)
        except ValidationAppError:
            return ScopeMatchResult(
                status=ScopeMatchStatus.INVALID,
                candidate_type=TargetType.IP,
                canonical_candidate=None,
                reason_code=PolicyReasonCode.POLICY_INPUT_INVALID,
                explanation="Candidate IP address failed canonical validation.",
                matcher_version=SCOPE_MATCHER_VERSION,
                requires_dns_validation=False,
            )

        matched_target_ids = [
            target.id
            for target in targets
            if _ip_matches_ip_or_cidr(norm_ip, target.target_type, target.value)
        ]
        matched_exclusion_ids = [
            excl.id
            for excl in exclusions
            if _ip_matches_ip_or_cidr(norm_ip, excl.exclusion_type, excl.canonical_value)
        ]

        return self._finalize(
            candidate_type=TargetType.IP,
            canonical_candidate=norm_ip.compressed,
            matched_target_ids=matched_target_ids,
            matched_exclusion_ids=matched_exclusion_ids,
            requires_dns_validation=False,
        )

    def _match_cidr(
        self,
        raw_value: str,
        targets: Sequence[TargetRecord],
        exclusions: Sequence[ScopeExclusionRecord],
    ) -> ScopeMatchResult:
        try:
            canonicalize_cidr(raw_value)
            norm_net, _ = normalize_ip_network(raw_value)
        except ValidationAppError:
            return ScopeMatchResult(
                status=ScopeMatchStatus.INVALID,
                candidate_type=TargetType.CIDR,
                canonical_candidate=None,
                reason_code=PolicyReasonCode.POLICY_INPUT_INVALID,
                explanation="Candidate CIDR network failed canonical validation.",
                matcher_version=SCOPE_MATCHER_VERSION,
                requires_dns_validation=False,
            )

        matched_target_ids = [
            target.id
            for target in targets
            if _cidr_included_by_rule(norm_net, target.target_type, target.value)
        ]
        matched_exclusion_ids = [
            excl.id
            for excl in exclusions
            if _cidr_excluded_by_rule(norm_net, excl.exclusion_type, excl.canonical_value)
        ]

        return self._finalize(
            candidate_type=TargetType.CIDR,
            canonical_candidate=norm_net.compressed,
            matched_target_ids=matched_target_ids,
            matched_exclusion_ids=matched_exclusion_ids,
            requires_dns_validation=False,
        )

    def _match_url(
        self,
        raw_value: str,
        targets: Sequence[TargetRecord],
        exclusions: Sequence[ScopeExclusionRecord],
    ) -> ScopeMatchResult:
        try:
            cand = parse_and_validate_url_for_scope(raw_value)
        except ValidationAppError:
            return ScopeMatchResult(
                status=ScopeMatchStatus.INVALID,
                candidate_type=TargetType.URL,
                canonical_candidate=None,
                reason_code=PolicyReasonCode.POLICY_INPUT_INVALID,
                explanation="Candidate URL failed canonical or path-safety validation.",
                matcher_version=SCOPE_MATCHER_VERSION,
                requires_dns_validation=True,
            )

        matched_target_ids: list[str] = []
        for target in targets:
            if target.target_type is not TargetType.URL:
                continue
            try:
                rule = parse_and_validate_url_for_scope(target.value)
            except ValidationAppError:
                continue
            if (
                cand.scheme == rule.scheme
                and cand.effective_port == rule.effective_port
                and cand.host == rule.host
                and _url_path_matches(cand.path, rule.path)
                and (not rule.has_query_delimiter or cand.query == rule.query)
            ):
                matched_target_ids.append(target.id)

        matched_exclusion_ids: list[str] = []
        for excl in exclusions:
            if excl.exclusion_type is TargetType.URL:
                excl_url = parse_and_validate_url_for_scope(excl.canonical_value)
                # Empty trailing '?' must not weaken an exclusion; only an explicit non-empty
                # query narrows the exclusion to that exact query string.
                if (
                    cand.scheme == excl_url.scheme
                    and cand.effective_port == excl_url.effective_port
                    and cand.host == excl_url.host
                    and _url_path_matches(cand.path, excl_url.path)
                    and (not excl_url.query or cand.query == excl_url.query)
                ):
                    matched_exclusion_ids.append(excl.id)
            elif excl.exclusion_type is TargetType.HOSTNAME and cand.host_ip is None:
                if _hostname_matches_exclusion(
                    cand.host,
                    excl.canonical_value,
                    excl.include_subdomains,
                ):
                    matched_exclusion_ids.append(excl.id)
            elif cand.host_ip is not None and excl.exclusion_type in (
                TargetType.IP,
                TargetType.CIDR,
            ):
                if _ip_matches_ip_or_cidr(cand.host_ip, excl.exclusion_type, excl.canonical_value):
                    matched_exclusion_ids.append(excl.id)

        return self._finalize(
            candidate_type=TargetType.URL,
            canonical_candidate=cand.canonical_url,
            matched_target_ids=matched_target_ids,
            matched_exclusion_ids=matched_exclusion_ids,
            requires_dns_validation=cand.host_ip is None,
            url_host_ip=cand.host_ip,
        )

    @staticmethod
    def _finalize(
        *,
        candidate_type: TargetType,
        canonical_candidate: str,
        matched_target_ids: list[str],
        matched_exclusion_ids: list[str],
        requires_dns_validation: bool,
        url_host_ip: IPAddress | None = None,
    ) -> ScopeMatchResult:
        sorted_targets = tuple(sorted(matched_target_ids))
        sorted_exclusions = tuple(sorted(matched_exclusion_ids))

        # Exclusions ALWAYS override inclusions, regardless of input ordering.
        if sorted_exclusions:
            return ScopeMatchResult(
                status=ScopeMatchStatus.EXCLUDED,
                candidate_type=candidate_type,
                canonical_candidate=canonical_candidate,
                reason_code=PolicyReasonCode.EXCLUSION_MATCHED,
                explanation="Destination matches an explicit engagement scope exclusion.",
                matcher_version=SCOPE_MATCHER_VERSION,
                matched_target_ids=sorted_targets,
                matched_exclusion_ids=sorted_exclusions,
                requires_dns_validation=requires_dns_validation,
                url_host_ip=url_host_ip,
            )

        if sorted_targets:
            return ScopeMatchResult(
                status=ScopeMatchStatus.INCLUDED,
                candidate_type=candidate_type,
                canonical_candidate=canonical_candidate,
                reason_code=PolicyReasonCode.SCOPE_MATCHED_OFFLINE,
                explanation="Destination matches an explicitly registered engagement target.",
                matcher_version=SCOPE_MATCHER_VERSION,
                matched_target_ids=sorted_targets,
                matched_exclusion_ids=(),
                requires_dns_validation=requires_dns_validation,
                url_host_ip=url_host_ip,
            )

        return ScopeMatchResult(
            status=ScopeMatchStatus.NOT_INCLUDED,
            candidate_type=candidate_type,
            canonical_candidate=canonical_candidate,
            reason_code=PolicyReasonCode.SCOPE_NOT_INCLUDED,
            explanation="Destination is not explicitly included in engagement scope.",
            matcher_version=SCOPE_MATCHER_VERSION,
            matched_target_ids=(),
            matched_exclusion_ids=(),
            requires_dns_validation=requires_dns_validation,
            url_host_ip=url_host_ip,
        )
