"""Versioned, offline special-purpose IP address and CIDR policy classifier (Phase 3B.2).

Authoritative basis:
- IANA IPv4 Special-Purpose Address Registry (RFC 6890 / RFC 8190)
- IANA IPv6 Special-Purpose Address Registry (RFC 6890 / RFC 8190 / RFC 9637)
- Cloud instance metadata endpoints (169.254.169.254/32, 169.254.169.253/32,
  169.254.170.2/32, fd00:ec2::254/128)

Important boundaries:
- Pure, deterministic, offline classification with zero DNS or network I/O.
- Does NOT rely solely on Python's `ipaddress.is_private` or `is_global`.
- Normalizes IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) into their equivalent IPv4
  representation before classification so mapped forms cannot bypass IPv4 restrictions.
- Never enumerates CIDR host addresses; CIDR classification uses O(rules) overlap checks.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import StrEnum

from app.core.exceptions import ValidationAppError
from app.domain.policy import PolicyReasonCode

ADDRESS_CLASSIFIER_VERSION = "1.0.0"
IANA_REGISTRY_SOURCE = "IANA IPv4 & IPv6 Special-Purpose Address Registries (RFC 6890 / RFC 8190)"
IANA_REGISTRY_RETRIEVED_DATE = "2026-12-17"

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_IPV4_MAPPED_V6_PREFIX = ipaddress.IPv6Network("::ffff:0:0/96")
_IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")


class AddressFamily(StrEnum):
    """Normalized IP address family."""

    IPV4 = "ipv4"
    IPV6 = "ipv6"


class AddressPolicyTier(StrEnum):
    """Three-tier special-purpose destination policy classification."""

    TIER_1_PROHIBITED = "tier_1_prohibited"
    TIER_2_PRIVATE_OPT_IN = "tier_2_private_opt_in"
    TIER_3_PUBLIC_GLOBAL = "tier_3_public_global"


class AddressCategory(StrEnum):
    """Explicit special-purpose or routable address category."""

    # Tier 1 — Always prohibited (even when allow_private_targets=True)
    UNSPECIFIED = "unspecified"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link_local"
    METADATA_SERVICE = "metadata_service"
    MULTICAST = "multicast"
    LIMITED_BROADCAST = "limited_broadcast"
    DOCUMENTATION = "documentation"
    BENCHMARKING = "benchmarking"
    IETF_PROTOCOL = "ietf_protocol"
    TRANSITION_UNSAFE = "transition_unsafe"
    RESERVED = "reserved"

    # Tier 2 — Private or shared space (opt-in required + explicit inclusion)
    PRIVATE_RFC1918 = "private_rfc1918"
    PRIVATE_ULA = "private_ula"
    SHARED_CGNAT = "shared_cgnat"

    # Tier 3 — Globally routable public address space (explicit inclusion still required)
    PUBLIC_GLOBAL = "public_global"


@dataclass(frozen=True, slots=True)
class AddressClassification:
    """Immutable, versioned classification result for an IP address or CIDR network."""

    normalized_address: str
    address_family: AddressFamily
    category: AddressCategory
    tier: AddressPolicyTier
    reason_code: PolicyReasonCode
    classifier_version: str
    registry_source: str
    registry_retrieved_date: str
    requires_private_target_opt_in: bool
    was_ipv4_mapped: bool = False


# ---------------------------------------------------------------------------
# Authoritative static IANA special-purpose range tables (most-specific first)
# ---------------------------------------------------------------------------

_IPV4_TIER1_RULES: tuple[tuple[ipaddress.IPv4Network, AddressCategory], ...] = (
    # Cloud instance metadata endpoints (always prohibited, before link-local & CGNAT)
    (ipaddress.IPv4Network("169.254.169.254/32"), AddressCategory.METADATA_SERVICE),
    (ipaddress.IPv4Network("169.254.169.253/32"), AddressCategory.METADATA_SERVICE),
    (ipaddress.IPv4Network("169.254.170.2/32"), AddressCategory.METADATA_SERVICE),
    # Alibaba Cloud ECS instance metadata service (inside 100.64.0.0/10 CGNAT; must be Tier 1)
    (ipaddress.IPv4Network("100.100.100.200/32"), AddressCategory.METADATA_SERVICE),
    # Unspecified / "This host on this network" (RFC 1122 / RFC 791)
    (ipaddress.IPv4Network("0.0.0.0/8"), AddressCategory.UNSPECIFIED),
    # Loopback (RFC 1122)
    (ipaddress.IPv4Network("127.0.0.0/8"), AddressCategory.LOOPBACK),
    # Link-local (RFC 3927)
    (ipaddress.IPv4Network("169.254.0.0/16"), AddressCategory.LINK_LOCAL),
    # IETF Protocol Assignments (RFC 6890)
    (ipaddress.IPv4Network("192.0.0.0/24"), AddressCategory.IETF_PROTOCOL),
    # Documentation TEST-NET-1 / 2 / 3 (RFC 5737)
    (ipaddress.IPv4Network("192.0.2.0/24"), AddressCategory.DOCUMENTATION),
    (ipaddress.IPv4Network("198.51.100.0/24"), AddressCategory.DOCUMENTATION),
    (ipaddress.IPv4Network("203.0.113.0/24"), AddressCategory.DOCUMENTATION),
    # Deprecated 6to4 Relay Anycast (RFC 7526)
    (ipaddress.IPv4Network("192.88.99.0/24"), AddressCategory.TRANSITION_UNSAFE),
    # Benchmarking (RFC 2544)
    (ipaddress.IPv4Network("198.18.0.0/15"), AddressCategory.BENCHMARKING),
    # Multicast (RFC 5771)
    (ipaddress.IPv4Network("224.0.0.0/4"), AddressCategory.MULTICAST),
    # Limited Broadcast (RFC 919) — before 240.0.0.0/4 reserved
    (ipaddress.IPv4Network("255.255.255.255/32"), AddressCategory.LIMITED_BROADCAST),
    # Reserved for Future Use (RFC 1112)
    (ipaddress.IPv4Network("240.0.0.0/4"), AddressCategory.RESERVED),
)

_IPV4_TIER2_RULES: tuple[tuple[ipaddress.IPv4Network, AddressCategory], ...] = (
    # RFC 1918 Private-Use networks
    (ipaddress.IPv4Network("10.0.0.0/8"), AddressCategory.PRIVATE_RFC1918),
    (ipaddress.IPv4Network("172.16.0.0/12"), AddressCategory.PRIVATE_RFC1918),
    (ipaddress.IPv4Network("192.168.0.0/16"), AddressCategory.PRIVATE_RFC1918),
    # RFC 6598 Shared Address Space (Carrier-Grade NAT)
    (ipaddress.IPv4Network("100.64.0.0/10"), AddressCategory.SHARED_CGNAT),
)

_IPV6_TIER1_RULES: tuple[tuple[ipaddress.IPv6Network, AddressCategory], ...] = (
    # Cloud instance IPv6 metadata endpoint (AWS IMDSv2 IPv6) — MUST precede fc00::/7 ULA
    (ipaddress.IPv6Network("fd00:ec2::254/128"), AddressCategory.METADATA_SERVICE),
    # Unspecified (RFC 4291)
    (ipaddress.IPv6Network("::/128"), AddressCategory.UNSPECIFIED),
    # Loopback (RFC 4291)
    (ipaddress.IPv6Network("::1/128"), AddressCategory.LOOPBACK),
    # Link-Local Unicast (RFC 4291)
    (ipaddress.IPv6Network("fe80::/10"), AddressCategory.LINK_LOCAL),
    # Multicast (RFC 4291)
    (ipaddress.IPv6Network("ff00::/8"), AddressCategory.MULTICAST),
    # Documentation (RFC 3849 & RFC 9637)
    (ipaddress.IPv6Network("2001:db8::/32"), AddressCategory.DOCUMENTATION),
    (ipaddress.IPv6Network("3fff::/20"), AddressCategory.DOCUMENTATION),
    # Discard-Only (RFC 6666)
    (ipaddress.IPv6Network("100::/64"), AddressCategory.RESERVED),
    # Special-purpose transition / tunneling ranges unsafe for direct assessment targeting
    (ipaddress.IPv6Network("64:ff9b::/96"), AddressCategory.TRANSITION_UNSAFE),
    (ipaddress.IPv6Network("64:ff9b:1::/48"), AddressCategory.TRANSITION_UNSAFE),
    (ipaddress.IPv6Network("::ffff:0:0:0/96"), AddressCategory.TRANSITION_UNSAFE),
    (ipaddress.IPv6Network("2001::/32"), AddressCategory.TRANSITION_UNSAFE),  # Teredo (RFC 4380)
    (ipaddress.IPv6Network("2002::/16"), AddressCategory.TRANSITION_UNSAFE),  # 6to4 (RFC 3056)
    # Benchmarking (RFC 5180) — more specific than 2001::/23
    (ipaddress.IPv6Network("2001:2::/48"), AddressCategory.BENCHMARKING),
    # IANA IETF Protocol Assignments parent block (RFC 2928 / RFC 6890 / RFC 8190):
    # Globally Reachable = False by default. Specific globally-reachable sub-allocations
    # inside 2001::/23 (2001:1::1/128 PCP Anycast, 2001:1::2/128 TURN Anycast,
    # 2001:3::/32 AMT, 2001:4:112::/48 AS112-v6, 2001:20::/28 ORCHIDv2,
    # 2001:30::/28 Drone Remote ID) are intentionally kept Tier 1 prohibited as
    # special-purpose protocol infrastructure rather than general assessment targets.
    # Placing 2001::/23 after Teredo (2001::/32) and Benchmarking (2001:2::/48)
    # preserves those specific categories while preventing unallocated 2001::/23
    # addresses (e.g. 2001:5::1, 2001:1ff::1) from falling through to Tier 3.
    (ipaddress.IPv6Network("2001::/23"), AddressCategory.IETF_PROTOCOL),
    # Deprecated Site-Local (RFC 3879)
    (ipaddress.IPv6Network("fec0::/10"), AddressCategory.RESERVED),
)

_IPV6_TIER2_RULES: tuple[tuple[ipaddress.IPv6Network, AddressCategory], ...] = (
    # Unique Local Addresses (RFC 4193)
    (ipaddress.IPv6Network("fc00::/7"), AddressCategory.PRIVATE_ULA),
)


def normalize_ip_address(raw: str | IPAddress) -> tuple[IPAddress, bool]:
    """Parse an IP literal and unwrap IPv4-mapped IPv6 (`::ffff:0:0/96`) to IPv4.

    Returns `(normalized_ip, was_ipv4_mapped)`.
    """
    if isinstance(raw, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        addr: IPAddress = raw
    else:
        cleaned = raw.strip(" ")
        if not cleaned or "%" in cleaned or "/" in cleaned:
            raise ValidationAppError("Value is not a valid IPv4 or IPv6 address.")
        try:
            addr = ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValidationAppError("Value is not a valid IPv4 or IPv6 address.") from exc

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped, True
    return addr, False


def normalize_ip_network(raw: str | IPNetwork) -> tuple[IPNetwork, bool]:
    """Parse a strict CIDR network and unwrap IPv4-mapped IPv6 subnets (`::ffff:0:0/96`).

    Returns `(normalized_network, was_ipv4_mapped)`.
    """
    if isinstance(raw, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        net: IPNetwork = raw
    else:
        cleaned = raw.strip(" ")
        if not cleaned or "%" in cleaned or "/" not in cleaned:
            raise ValidationAppError("Value is not a valid IPv4 or IPv6 CIDR network.")
        try:
            net = ipaddress.ip_network(cleaned, strict=True)
        except ValueError as exc:
            raise ValidationAppError("Value is not a valid IPv4 or IPv6 CIDR network.") from exc

    if (
        isinstance(net, ipaddress.IPv6Network)
        and net.prefixlen >= 96
        and net.subnet_of(_IPV4_MAPPED_V6_PREFIX)
    ):
        v4_prefix = net.prefixlen - 96
        v4_addr = ipaddress.IPv4Address(int(net.network_address) & 0xFFFFFFFF)
        return ipaddress.IPv4Network((v4_addr, v4_prefix), strict=True), True

    return net, False


def classify_ip_address(raw: str | IPAddress) -> AddressClassification:
    """Classify a single IPv4 or IPv6 address into Tier 1, Tier 2, or Tier 3."""
    addr, was_mapped = normalize_ip_address(raw)
    if isinstance(addr, ipaddress.IPv4Address):
        return _classify_ipv4_address(addr, was_mapped=was_mapped)
    return _classify_ipv6_address(addr, was_mapped=was_mapped)


def classify_ip_network(raw: str | IPNetwork) -> AddressClassification:
    """Classify a CIDR network without enumerating host addresses.

    Conservative overlap semantics:
    - Any overlap with a Tier 1 prohibited range classifies the entire CIDR as Tier 1.
    - Otherwise, any overlap with a Tier 2 private/shared range classifies it as Tier 2.
    - Otherwise, if fully within globally routable space, classifies it as Tier 3.
    """
    net, was_mapped = normalize_ip_network(raw)
    if isinstance(net, ipaddress.IPv4Network):
        return _classify_ipv4_network(net, was_mapped=was_mapped)
    return _classify_ipv6_network(net, was_mapped=was_mapped)


def _build_result(
    *,
    normalized_address: str,
    family: AddressFamily,
    category: AddressCategory,
    tier: AddressPolicyTier,
    was_mapped: bool,
) -> AddressClassification:
    if tier is AddressPolicyTier.TIER_1_PROHIBITED:
        reason_code = PolicyReasonCode.DESTINATION_TIER1_PROHIBITED
        requires_opt_in = False
    elif tier is AddressPolicyTier.TIER_2_PRIVATE_OPT_IN:
        reason_code = PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_REQUIRED
        requires_opt_in = True
    else:
        reason_code = PolicyReasonCode.DESTINATION_PUBLIC_GLOBAL
        requires_opt_in = False

    return AddressClassification(
        normalized_address=normalized_address,
        address_family=family,
        category=category,
        tier=tier,
        reason_code=reason_code,
        classifier_version=ADDRESS_CLASSIFIER_VERSION,
        registry_source=IANA_REGISTRY_SOURCE,
        registry_retrieved_date=IANA_REGISTRY_RETRIEVED_DATE,
        requires_private_target_opt_in=requires_opt_in,
        was_ipv4_mapped=was_mapped,
    )


def _classify_ipv4_address(
    addr: ipaddress.IPv4Address,
    *,
    was_mapped: bool,
) -> AddressClassification:
    for net, category in _IPV4_TIER1_RULES:
        if addr in net:
            return _build_result(
                normalized_address=addr.compressed,
                family=AddressFamily.IPV4,
                category=category,
                tier=AddressPolicyTier.TIER_1_PROHIBITED,
                was_mapped=was_mapped,
            )
    for net, category in _IPV4_TIER2_RULES:
        if addr in net:
            return _build_result(
                normalized_address=addr.compressed,
                family=AddressFamily.IPV4,
                category=category,
                tier=AddressPolicyTier.TIER_2_PRIVATE_OPT_IN,
                was_mapped=was_mapped,
            )
    return _build_result(
        normalized_address=addr.compressed,
        family=AddressFamily.IPV4,
        category=AddressCategory.PUBLIC_GLOBAL,
        tier=AddressPolicyTier.TIER_3_PUBLIC_GLOBAL,
        was_mapped=was_mapped,
    )


def _classify_ipv6_address(
    addr: ipaddress.IPv6Address,
    *,
    was_mapped: bool,
) -> AddressClassification:
    for net, category in _IPV6_TIER1_RULES:
        if addr in net:
            return _build_result(
                normalized_address=addr.compressed,
                family=AddressFamily.IPV6,
                category=category,
                tier=AddressPolicyTier.TIER_1_PROHIBITED,
                was_mapped=was_mapped,
            )
    for net, category in _IPV6_TIER2_RULES:
        if addr in net:
            return _build_result(
                normalized_address=addr.compressed,
                family=AddressFamily.IPV6,
                category=category,
                tier=AddressPolicyTier.TIER_2_PRIVATE_OPT_IN,
                was_mapped=was_mapped,
            )
    if addr in _IPV6_GLOBAL_UNICAST:
        return _build_result(
            normalized_address=addr.compressed,
            family=AddressFamily.IPV6,
            category=AddressCategory.PUBLIC_GLOBAL,
            tier=AddressPolicyTier.TIER_3_PUBLIC_GLOBAL,
            was_mapped=was_mapped,
        )
    # Fail closed for unallocated / non-global-unicast IPv6 ranges outside 2000::/3
    return _build_result(
        normalized_address=addr.compressed,
        family=AddressFamily.IPV6,
        category=AddressCategory.RESERVED,
        tier=AddressPolicyTier.TIER_1_PROHIBITED,
        was_mapped=was_mapped,
    )


def _classify_ipv4_network(
    net: ipaddress.IPv4Network,
    *,
    was_mapped: bool,
) -> AddressClassification:
    for rule_net, category in _IPV4_TIER1_RULES:
        if net.overlaps(rule_net):
            return _build_result(
                normalized_address=net.compressed,
                family=AddressFamily.IPV4,
                category=category,
                tier=AddressPolicyTier.TIER_1_PROHIBITED,
                was_mapped=was_mapped,
            )
    for rule_net, category in _IPV4_TIER2_RULES:
        if net.overlaps(rule_net):
            return _build_result(
                normalized_address=net.compressed,
                family=AddressFamily.IPV4,
                category=category,
                tier=AddressPolicyTier.TIER_2_PRIVATE_OPT_IN,
                was_mapped=was_mapped,
            )
    return _build_result(
        normalized_address=net.compressed,
        family=AddressFamily.IPV4,
        category=AddressCategory.PUBLIC_GLOBAL,
        tier=AddressPolicyTier.TIER_3_PUBLIC_GLOBAL,
        was_mapped=was_mapped,
    )


def _classify_ipv6_network(
    net: ipaddress.IPv6Network,
    *,
    was_mapped: bool,
) -> AddressClassification:
    # A broader IPv6 CIDR overlapping ::ffff:0:0/96 cannot be safely unwrapped; deny as transition
    if net.overlaps(_IPV4_MAPPED_V6_PREFIX):
        return _build_result(
            normalized_address=net.compressed,
            family=AddressFamily.IPV6,
            category=AddressCategory.TRANSITION_UNSAFE,
            tier=AddressPolicyTier.TIER_1_PROHIBITED,
            was_mapped=was_mapped,
        )
    for rule_net, category in _IPV6_TIER1_RULES:
        if net.overlaps(rule_net):
            return _build_result(
                normalized_address=net.compressed,
                family=AddressFamily.IPV6,
                category=category,
                tier=AddressPolicyTier.TIER_1_PROHIBITED,
                was_mapped=was_mapped,
            )
    for rule_net, category in _IPV6_TIER2_RULES:
        if net.overlaps(rule_net):
            return _build_result(
                normalized_address=net.compressed,
                family=AddressFamily.IPV6,
                category=category,
                tier=AddressPolicyTier.TIER_2_PRIVATE_OPT_IN,
                was_mapped=was_mapped,
            )
    if net.subnet_of(_IPV6_GLOBAL_UNICAST):
        return _build_result(
            normalized_address=net.compressed,
            family=AddressFamily.IPV6,
            category=AddressCategory.PUBLIC_GLOBAL,
            tier=AddressPolicyTier.TIER_3_PUBLIC_GLOBAL,
            was_mapped=was_mapped,
        )
    return _build_result(
        normalized_address=net.compressed,
        family=AddressFamily.IPV6,
        category=AddressCategory.RESERVED,
        tier=AddressPolicyTier.TIER_1_PROHIBITED,
        was_mapped=was_mapped,
    )
