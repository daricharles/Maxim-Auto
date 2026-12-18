"""Bounded asynchronous DNS resolver built on dnspython (Phase 3B.3 Stage 3).

Responsibilities:
- Retrieve A, AAAA, and CNAME records asynchronously under a single shared deadline.
- Inspect raw DNS response ANSWER-section RRsets explicitly to preserve actual RRset
  owner names, CNAME chains, and original un-clamped TTLs (including TTL 0).
- Enforce bounded timeouts, retries, EDNS payload size, CNAME depth, and record limits.
- Fail closed on NXDOMAIN, SERVFAIL, REFUSED, timeouts, malformed responses, CNAME
  loops/discontinuities, A/AAAA chain disagreements, and owner mismatches.
- Never make authorization decisions, never substitute public DNS servers, and never
  connect to resolved target IP addresses.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset

from app.core.config import Settings
from app.core.exceptions import ValidationAppError
from app.domain.dns_policy import (
    MAX_CNAME_DEPTH,
    MAX_RECORDS_PER_FAMILY,
    MAX_TOTAL_RESOLVED_ADDRESSES,
    DNSFamilyQueryStatus,
    DNSRecordType,
    RawAddressAnswer,
    RawCNAMEHop,
)
from app.domain.target_canonicalizer import canonicalize_hostname

logger = logging.getLogger(__name__)

DNS_RESOLVER_VERSION = "dnspython-1.0.0"
MAX_QUERY_TIMEOUT_SECONDS = 2.0
MAX_TOTAL_LIFETIME_SECONDS = 5.0
MAX_RETRIES = 1
DEFAULT_EDNS_PAYLOAD_BYTES = 1232

# Type for an injectable low-level async query function returning a dnspython Answer or Message.
RawQueryCallable = Callable[
    [str, dns.rdatatype.RdataType, float],
    Awaitable[dns.message.Message],
]


@dataclass(frozen=True, slots=True)
class DNSResolverConfig:
    """Validated, strictly bounded DNS resolver configuration."""

    nameservers: tuple[str, ...] | None = None
    query_timeout_seconds: float = MAX_QUERY_TIMEOUT_SECONDS
    total_lifetime_seconds: float = MAX_TOTAL_LIFETIME_SECONDS
    max_retries: int = MAX_RETRIES
    edns_payload_bytes: int = DEFAULT_EDNS_PAYLOAD_BYTES

    def __post_init__(self) -> None:
        if self.nameservers is not None:
            if not self.nameservers:
                raise ValidationAppError("DNS nameservers override must not be empty.")
            for raw_ns in self.nameservers:
                cleaned = raw_ns.strip() if isinstance(raw_ns, str) else ""
                if not cleaned or "%" in cleaned or "/" in cleaned:
                    raise ValidationAppError("Invalid DNS nameserver IP override.")
                try:
                    addr = ipaddress.ip_address(cleaned)
                except ValueError as exc:
                    raise ValidationAppError(
                        "Each DNS nameserver override must be a valid IPv4 or IPv6 address."
                    ) from exc
                if cleaned != addr.compressed:
                    raise ValidationAppError(
                        "DNS nameserver override entries must be normalized IP addresses."
                    )

        if isinstance(self.query_timeout_seconds, bool) or not (
            0.0 < self.query_timeout_seconds <= MAX_QUERY_TIMEOUT_SECONDS
        ):
            raise ValidationAppError(
                f"query_timeout_seconds must be > 0 and <= {MAX_QUERY_TIMEOUT_SECONDS}."
            )
        if isinstance(self.total_lifetime_seconds, bool) or not (
            0.0 < self.total_lifetime_seconds <= MAX_TOTAL_LIFETIME_SECONDS
        ):
            raise ValidationAppError(
                f"total_lifetime_seconds must be > 0 and <= {MAX_TOTAL_LIFETIME_SECONDS}."
            )
        if isinstance(self.max_retries, bool) or not (0 <= self.max_retries <= MAX_RETRIES):
            raise ValidationAppError(f"max_retries must be between 0 and {MAX_RETRIES}.")
        if isinstance(self.edns_payload_bytes, bool) or not (
            512 <= self.edns_payload_bytes <= DEFAULT_EDNS_PAYLOAD_BYTES
        ):
            raise ValidationAppError(
                f"edns_payload_bytes must be between 512 and {DEFAULT_EDNS_PAYLOAD_BYTES}."
            )

    @property
    def uses_explicit_override(self) -> bool:
        """Return True when explicit CYBERSENTINEL_DNS_NAMESERVERS override is active."""
        return self.nameservers is not None

    @classmethod
    def from_settings(cls, settings: Settings) -> DNSResolverConfig:
        """Construct bounded resolver config from validated application Settings."""
        ns_tuple = tuple(settings.dns_nameservers) if settings.dns_nameservers is not None else None
        return cls(
            nameservers=ns_tuple,
            query_timeout_seconds=settings.dns_query_timeout_seconds,
            total_lifetime_seconds=settings.dns_total_lifetime_seconds,
            max_retries=settings.dns_max_retries,
            edns_payload_bytes=settings.dns_edns_payload_bytes,
        )


@dataclass(frozen=True, slots=True)
class RawDNSResolution:
    """Typed, immutable output from AsyncDNSClient ready for `evaluate_dns_resolution()`."""

    requested_hostname: str
    cname_hops: tuple[RawCNAMEHop, ...]
    a_status: DNSFamilyQueryStatus
    aaaa_status: DNSFamilyQueryStatus
    answers: tuple[RawAddressAnswer, ...]
    resolver_version: str
    uses_explicit_nameservers: bool
    resolved_at: datetime
    monotonic_resolved_at: float
    error_code: str | None = None

    def to_domain_inputs(self) -> dict[str, object]:
        """Return keyword arguments matching `evaluate_dns_resolution()` without data loss."""
        return {
            "authorized_hostname": self.requested_hostname,
            "cname_hops": self.cname_hops,
            "a_status": self.a_status,
            "aaaa_status": self.aaaa_status,
            "answers": self.answers,
            "resolved_at": self.resolved_at,
            "monotonic_resolved_at": self.monotonic_resolved_at,
            "resolver_version": self.resolver_version,
        }


class AsyncDNSClient(Protocol):
    """Protocol for bounded asynchronous DNS resolution adapters."""

    @property
    def resolver_version(self) -> str: ...

    async def resolve(self, hostname: str) -> RawDNSResolution: ...


@dataclass(frozen=True, slots=True)
class _FamilyExtractionResult:
    status: DNSFamilyQueryStatus
    cname_hops: tuple[RawCNAMEHop, ...]
    final_owner: str | None
    answers: tuple[RawAddressAnswer, ...]
    error_code: str | None = None


def _extract_family_from_message(
    *,
    requested_hostname: str,
    target_rdtype: DNSRecordType,
    message: dns.message.Message,
) -> _FamilyExtractionResult:
    """Explicitly inspect DNS ANSWER-section RRsets without losing owner or TTL data."""
    if message.flags & dns.flags.TC:
        return _FamilyExtractionResult(
            status=DNSFamilyQueryStatus.ERROR,
            cname_hops=(),
            final_owner=None,
            answers=(),
            error_code="truncated_response",
        )

    rcode = message.rcode()
    if rcode == dns.rcode.NXDOMAIN:
        return _FamilyExtractionResult(
            status=DNSFamilyQueryStatus.ERROR,
            cname_hops=(),
            final_owner=None,
            answers=(),
            error_code="nxdomain",
        )
    if rcode == dns.rcode.SERVFAIL:
        return _FamilyExtractionResult(
            status=DNSFamilyQueryStatus.ERROR,
            cname_hops=(),
            final_owner=None,
            answers=(),
            error_code="servfail",
        )
    if rcode == dns.rcode.REFUSED:
        return _FamilyExtractionResult(
            status=DNSFamilyQueryStatus.ERROR,
            cname_hops=(),
            final_owner=None,
            answers=(),
            error_code="refused",
        )
    if rcode != dns.rcode.NOERROR:
        return _FamilyExtractionResult(
            status=DNSFamilyQueryStatus.ERROR,
            cname_hops=(),
            final_owner=None,
            answers=(),
            error_code="dns_error_rcode",
        )

    expected_dns_rdtype = (
        dns.rdatatype.A if target_rdtype is DNSRecordType.A else dns.rdatatype.AAAA
    )

    cname_map: dict[str, RawCNAMEHop] = {}
    address_rrsets: list[dns.rrset.RRset] = []

    for rrset in message.answer:
        if rrset.rdtype == dns.rdatatype.CNAME:
            try:
                alias = canonicalize_hostname(rrset.name.to_text())
            except ValidationAppError:
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=(),
                    final_owner=None,
                    answers=(),
                    error_code="malformed_cname_owner",
                )
            if len(rrset) != 1:
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=(),
                    final_owner=None,
                    answers=(),
                    error_code="conflicting_cname_records",
                )
            if alias in cname_map:
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=(),
                    final_owner=None,
                    answers=(),
                    error_code="conflicting_cname_records",
                )
            rdata = next(iter(rrset))
            try:
                target = canonicalize_hostname(rdata.target.to_text())
            except (AttributeError, ValidationAppError):
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=(),
                    final_owner=None,
                    answers=(),
                    error_code="malformed_cname_target",
                )
            cname_map[alias] = RawCNAMEHop(alias=alias, target=target, ttl=int(rrset.ttl))
        elif rrset.rdtype == expected_dns_rdtype:
            address_rrsets.append(rrset)
        elif rrset.rdtype == dns.rdatatype.RRSIG:
            # Legitimate DNSSEC RRSIG records may accompany answers; ignore without claiming
            # cryptographic DNSSEC validation.
            continue
        else:
            return _FamilyExtractionResult(
                status=DNSFamilyQueryStatus.ERROR,
                cname_hops=(),
                final_owner=None,
                answers=(),
                error_code="unexpected_record_type",
            )

    # Walk the CNAME chain deterministically from requested_hostname
    ordered_cnames: list[RawCNAMEHop] = []
    visited: set[str] = {requested_hostname}
    current = requested_hostname

    while current in cname_map:
        if len(ordered_cnames) >= MAX_CNAME_DEPTH:
            return _FamilyExtractionResult(
                status=DNSFamilyQueryStatus.ERROR,
                cname_hops=(),
                final_owner=None,
                answers=(),
                error_code="cname_depth_exceeded",
            )
        hop = cname_map[current]
        if hop.target in visited:
            return _FamilyExtractionResult(
                status=DNSFamilyQueryStatus.ERROR,
                cname_hops=(),
                final_owner=None,
                answers=(),
                error_code="cname_loop_detected",
            )
        ordered_cnames.append(hop)
        visited.add(hop.target)
        current = hop.target

    # Reject any disconnected/orphaned CNAME records in the answer section
    if len(ordered_cnames) != len(cname_map):
        return _FamilyExtractionResult(
            status=DNSFamilyQueryStatus.ERROR,
            cname_hops=(),
            final_owner=None,
            answers=(),
            error_code="cname_chain_discontinuous",
        )

    final_owner = current
    cname_tuple = tuple(ordered_cnames)

    # Extract address records while preserving actual RRset owner and exact TTL (including 0)
    extracted_answers: list[RawAddressAnswer] = []
    for rrset in address_rrsets:
        try:
            rrset_owner = canonicalize_hostname(rrset.name.to_text())
        except ValidationAppError:
            return _FamilyExtractionResult(
                status=DNSFamilyQueryStatus.ERROR,
                cname_hops=cname_tuple,
                final_owner=final_owner,
                answers=(),
                error_code="malformed_address_owner",
            )
        if rrset_owner != final_owner:
            return _FamilyExtractionResult(
                status=DNSFamilyQueryStatus.ERROR,
                cname_hops=cname_tuple,
                final_owner=final_owner,
                answers=(),
                error_code="owner_mismatch",
            )
        rrset_ttl = int(rrset.ttl)
        for rdata in rrset:
            # Enforce per-family record limit BEFORE deduplication
            if len(extracted_answers) >= MAX_RECORDS_PER_FAMILY:
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=cname_tuple,
                    final_owner=final_owner,
                    answers=(),
                    error_code="record_limit_exceeded",
                )
            raw_ip_text = getattr(rdata, "address", None)
            if not isinstance(raw_ip_text, str) or not raw_ip_text.strip():
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=cname_tuple,
                    final_owner=final_owner,
                    answers=(),
                    error_code="malformed_address_rdata",
                )
            extracted_answers.append(
                RawAddressAnswer(
                    record_type=target_rdtype,
                    ip=raw_ip_text.strip(),
                    ttl=rrset_ttl,
                    owner_name=rrset_owner,
                )
            )

    if not extracted_answers:
        return _FamilyExtractionResult(
            status=DNSFamilyQueryStatus.NO_ANSWER,
            cname_hops=cname_tuple,
            final_owner=final_owner,
            answers=(),
        )

    return _FamilyExtractionResult(
        status=DNSFamilyQueryStatus.OK,
        cname_hops=cname_tuple,
        final_owner=final_owner,
        answers=tuple(extracted_answers),
    )


class DnspythonResolver:
    """Bounded asynchronous DNS resolver backed by dnspython.asyncresolver.

    Uses system-configured nameservers by default, or an explicit validated IP override
    from `CYBERSENTINEL_DNS_NAMESERVERS`. Never substitutes public DNS servers.
    """

    def __init__(
        self,
        config: DNSResolverConfig | None = None,
        *,
        query_fn: RawQueryCallable | None = None,
        now_fn: Callable[[], datetime] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
        configure_system: bool = True,
    ) -> None:
        self._config = config or DNSResolverConfig()
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._monotonic_fn = monotonic_fn or time.monotonic
        self._query_fn = query_fn
        self._resolver: dns.asyncresolver.Resolver | None = None
        self._configured_nameservers: tuple[str, ...] = ()

        if query_fn is None:
            resolver: dns.asyncresolver.Resolver | None = None
            if self._config.nameservers is not None:
                resolver = dns.asyncresolver.Resolver(configure=False)
                resolver.nameservers = list(self._config.nameservers)
            else:
                try:
                    resolver = dns.asyncresolver.Resolver(configure=configure_system)
                except dns.resolver.NoResolverConfiguration:
                    logger.warning(
                        "System DNS resolver configuration unavailable; resolver will fail closed"
                    )
                    resolver = None

            if resolver is not None:
                resolver.timeout = self._config.query_timeout_seconds
                resolver.lifetime = self._config.total_lifetime_seconds
                resolver.retry_servfail = False
                resolver.use_edns(edns=0, ednsflags=0, payload=self._config.edns_payload_bytes)
                self._resolver = resolver
                self._configured_nameservers = tuple(str(ns) for ns in resolver.nameservers)

    @property
    def resolver_version(self) -> str:
        return DNS_RESOLVER_VERSION

    @property
    def config(self) -> DNSResolverConfig:
        return self._config

    @property
    def configured_nameservers(self) -> tuple[str, ...]:
        """Return active configured nameservers (system-derived or explicit override)."""
        if self._config.nameservers is not None:
            return self._config.nameservers
        return self._configured_nameservers

    async def resolve(self, hostname: str) -> RawDNSResolution:
        """Resolve A and AAAA records concurrently under one bounded overall deadline."""
        canonical_host = canonicalize_hostname(hostname)
        start_mono = self._monotonic_fn()
        deadline_mono = start_mono + self._config.total_lifetime_seconds

        # Fail closed if using dnspython directly with zero configured nameservers
        if self._query_fn is None and not self.configured_nameservers:
            logger.warning("DNS resolution failed closed: no nameservers configured")
            return RawDNSResolution(
                requested_hostname=canonical_host,
                cname_hops=(),
                a_status=DNSFamilyQueryStatus.ERROR,
                aaaa_status=DNSFamilyQueryStatus.ERROR,
                answers=(),
                resolver_version=self.resolver_version,
                uses_explicit_nameservers=self._config.uses_explicit_override,
                resolved_at=self._now_fn(),
                monotonic_resolved_at=self._monotonic_fn(),
                error_code="no_nameservers_configured",
            )

        a_task = asyncio.create_task(
            self._resolve_family(canonical_host, DNSRecordType.A, deadline_mono)
        )
        aaaa_task = asyncio.create_task(
            self._resolve_family(canonical_host, DNSRecordType.AAAA, deadline_mono)
        )

        try:
            remaining = max(0.0, deadline_mono - self._monotonic_fn())
            a_res, aaaa_res = await asyncio.wait_for(
                asyncio.gather(a_task, aaaa_task),
                timeout=remaining,
            )
        except TimeoutError:
            for task in (a_task, aaaa_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(a_task, aaaa_task, return_exceptions=True)
            logger.warning("DNS resolution exceeded overall bounded deadline")
            return RawDNSResolution(
                requested_hostname=canonical_host,
                cname_hops=(),
                a_status=DNSFamilyQueryStatus.ERROR,
                aaaa_status=DNSFamilyQueryStatus.ERROR,
                answers=(),
                resolver_version=self.resolver_version,
                uses_explicit_nameservers=self._config.uses_explicit_override,
                resolved_at=self._now_fn(),
                monotonic_resolved_at=self._monotonic_fn(),
                error_code="timeout",
            )
        except asyncio.CancelledError:
            for task in (a_task, aaaa_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(a_task, aaaa_task, return_exceptions=True)
            raise

        resolved_at = self._now_fn()
        mono_now = self._monotonic_fn()

        return self._combine_family_results(
            canonical_host=canonical_host,
            a_res=a_res,
            aaaa_res=aaaa_res,
            resolved_at=resolved_at,
            monotonic_resolved_at=mono_now,
        )

    async def _resolve_family(
        self,
        canonical_host: str,
        family: DNSRecordType,
        deadline_mono: float,
    ) -> _FamilyExtractionResult:
        rdtype = dns.rdatatype.A if family is DNSRecordType.A else dns.rdatatype.AAAA
        attempts_allowed = 1 + self._config.max_retries

        for attempt in range(attempts_allowed):
            remaining = deadline_mono - self._monotonic_fn()
            if remaining <= 0.0:
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=(),
                    final_owner=None,
                    answers=(),
                    error_code="timeout",
                )
            per_attempt_timeout = min(self._config.query_timeout_seconds, remaining)
            try:
                message = await self._execute_single_query(
                    canonical_host, rdtype, per_attempt_timeout
                )
            except asyncio.CancelledError:
                raise
            except (dns.exception.Timeout, TimeoutError):
                if attempt + 1 < attempts_allowed:
                    continue
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=(),
                    final_owner=None,
                    answers=(),
                    error_code="timeout",
                )
            except dns.resolver.NXDOMAIN:
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=(),
                    final_owner=None,
                    answers=(),
                    error_code="nxdomain",
                )
            except dns.resolver.NoNameservers:
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=(),
                    final_owner=None,
                    answers=(),
                    error_code="servfail",
                )
            except (dns.exception.DNSException, ValueError, OSError):
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=(),
                    final_owner=None,
                    answers=(),
                    error_code="malformed_response",
                )

            if not isinstance(message, dns.message.Message):
                return _FamilyExtractionResult(
                    status=DNSFamilyQueryStatus.ERROR,
                    cname_hops=(),
                    final_owner=None,
                    answers=(),
                    error_code="malformed_response",
                )
            return _extract_family_from_message(
                requested_hostname=canonical_host,
                target_rdtype=family,
                message=message,
            )

        return _FamilyExtractionResult(
            status=DNSFamilyQueryStatus.ERROR,
            cname_hops=(),
            final_owner=None,
            answers=(),
            error_code="timeout",
        )

    async def _execute_single_query(
        self,
        canonical_host: str,
        rdtype: dns.rdatatype.RdataType,
        attempt_lifetime: float,
    ) -> dns.message.Message:
        if self._query_fn is not None:
            return await asyncio.wait_for(
                self._query_fn(canonical_host, rdtype, attempt_lifetime),
                timeout=attempt_lifetime,
            )
        assert self._resolver is not None  # noqa: S101
        # Query using FQDN (trailing dot) so system search domains cannot silently rewrite names.
        fqdn = f"{canonical_host}."
        answer = await asyncio.wait_for(
            self._resolver.resolve(
                fqdn,
                rdtype,
                raise_on_no_answer=False,
                lifetime=attempt_lifetime,
                search=False,
            ),
            timeout=attempt_lifetime,
        )
        return answer.response

    def _combine_family_results(
        self,
        *,
        canonical_host: str,
        a_res: _FamilyExtractionResult,
        aaaa_res: _FamilyExtractionResult,
        resolved_at: datetime,
        monotonic_resolved_at: float,
    ) -> RawDNSResolution:
        # Preserve ERROR states immediately — an empty or OK family must never hide an error
        if (
            a_res.status is DNSFamilyQueryStatus.ERROR
            or aaaa_res.status is DNSFamilyQueryStatus.ERROR
        ):
            error_code = a_res.error_code or aaaa_res.error_code or "dns_query_error"
            logger.warning(
                "DNS family resolution failed closed",
                extra={
                    "a_status": a_res.status.value,
                    "aaaa_status": aaaa_res.status.value,
                    "error_code": error_code,
                },
            )
            return RawDNSResolution(
                requested_hostname=canonical_host,
                cname_hops=(),
                a_status=a_res.status,
                aaaa_status=aaaa_res.status,
                answers=(),
                resolver_version=self.resolver_version,
                uses_explicit_nameservers=self._config.uses_explicit_override,
                resolved_at=resolved_at,
                monotonic_resolved_at=monotonic_resolved_at,
                error_code=error_code,
            )

        # Verify A and AAAA agree on canonical CNAME chain and final owner
        if not _cname_chains_agree(a_res, aaaa_res):
            logger.warning("DNS resolution failed closed: A and AAAA CNAME chains disagree")
            return RawDNSResolution(
                requested_hostname=canonical_host,
                cname_hops=(),
                a_status=DNSFamilyQueryStatus.ERROR,
                aaaa_status=DNSFamilyQueryStatus.ERROR,
                answers=(),
                resolver_version=self.resolver_version,
                uses_explicit_nameservers=self._config.uses_explicit_override,
                resolved_at=resolved_at,
                monotonic_resolved_at=monotonic_resolved_at,
                error_code="cname_chain_mismatch",
            )

        merged_cnames = _merge_agreed_cnames(a_res.cname_hops, aaaa_res.cname_hops)
        combined_answers = (*a_res.answers, *aaaa_res.answers)

        if len(combined_answers) > MAX_TOTAL_RESOLVED_ADDRESSES:
            logger.warning("DNS resolution failed closed: total record count exceeds limit")
            return RawDNSResolution(
                requested_hostname=canonical_host,
                cname_hops=merged_cnames,
                a_status=DNSFamilyQueryStatus.ERROR,
                aaaa_status=DNSFamilyQueryStatus.ERROR,
                answers=(),
                resolver_version=self.resolver_version,
                uses_explicit_nameservers=self._config.uses_explicit_override,
                resolved_at=resolved_at,
                monotonic_resolved_at=monotonic_resolved_at,
                error_code="record_limit_exceeded",
            )

        return RawDNSResolution(
            requested_hostname=canonical_host,
            cname_hops=merged_cnames,
            a_status=a_res.status,
            aaaa_status=aaaa_res.status,
            answers=combined_answers,
            resolver_version=self.resolver_version,
            uses_explicit_nameservers=self._config.uses_explicit_override,
            resolved_at=resolved_at,
            monotonic_resolved_at=monotonic_resolved_at,
            error_code=None,
        )


def _cname_chains_agree(
    a_res: _FamilyExtractionResult,
    aaaa_res: _FamilyExtractionResult,
) -> bool:
    """Return True iff A and AAAA agree on canonical CNAME chain and final owner.

    When one family returns `OK` and the other returns `NO_ANSWER` with an empty CNAME
    chain (standard DNS servers may omit CNAMEs on NODATA responses), accept the `OK`
    family's chain; if a `NO_ANSWER` family returns a non-empty CNAME chain while the
    `OK` family has none, or if both families return CNAMEs/OK, their canonical
    `(alias, target)` sequences and `final_owner` MUST match identically.
    """
    a_pairs = [(h.alias, h.target) for h in a_res.cname_hops]
    aaaa_pairs = [(h.alias, h.target) for h in aaaa_res.cname_hops]

    if a_res.status is DNSFamilyQueryStatus.OK and aaaa_res.status is DNSFamilyQueryStatus.OK:
        return a_pairs == aaaa_pairs and a_res.final_owner == aaaa_res.final_owner

    if (
        a_res.status is DNSFamilyQueryStatus.OK
        and aaaa_res.status is DNSFamilyQueryStatus.NO_ANSWER
    ):
        if aaaa_pairs:
            return a_pairs == aaaa_pairs and a_res.final_owner == aaaa_res.final_owner
        return True

    if (
        aaaa_res.status is DNSFamilyQueryStatus.OK
        and a_res.status is DNSFamilyQueryStatus.NO_ANSWER
    ):
        if a_pairs:
            return a_pairs == aaaa_pairs and a_res.final_owner == aaaa_res.final_owner
        return True

    if a_pairs or aaaa_pairs:
        return a_pairs == aaaa_pairs and a_res.final_owner == aaaa_res.final_owner

    return True


def _merge_agreed_cnames(
    a_hops: Sequence[RawCNAMEHop],
    aaaa_hops: Sequence[RawCNAMEHop],
) -> tuple[RawCNAMEHop, ...]:
    """Merge agreed CNAME chains preserving the minimum TTL per hop (never clamping)."""
    if not a_hops:
        return tuple(aaaa_hops)
    if not aaaa_hops:
        return tuple(a_hops)
    return tuple(
        RawCNAMEHop(alias=ah.alias, target=ah.target, ttl=min(ah.ttl, vh.ttl))
        for ah, vh in zip(a_hops, aaaa_hops, strict=True)
    )
