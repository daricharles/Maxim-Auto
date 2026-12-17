"""Offline unit tests for special-purpose IP address & CIDR classification (Phase 3B.2)."""

from __future__ import annotations

import pytest

from app.core.exceptions import ValidationAppError
from app.domain.address_policy import (
    ADDRESS_CLASSIFIER_VERSION,
    IANA_REGISTRY_RETRIEVED_DATE,
    IANA_REGISTRY_SOURCE,
    AddressCategory,
    AddressFamily,
    AddressPolicyTier,
    classify_ip_address,
    classify_ip_network,
)
from app.domain.policy import PolicyReasonCode


@pytest.mark.parametrize(
    ("ip_str", "expected_family", "expected_category"),
    [
        # IPv4 Tier 1 — Always prohibited
        ("0.0.0.0", AddressFamily.IPV4, AddressCategory.UNSPECIFIED),  # noqa: S104
        ("0.1.2.3", AddressFamily.IPV4, AddressCategory.UNSPECIFIED),
        ("127.0.0.1", AddressFamily.IPV4, AddressCategory.LOOPBACK),
        ("127.255.255.254", AddressFamily.IPV4, AddressCategory.LOOPBACK),
        ("169.254.169.254", AddressFamily.IPV4, AddressCategory.METADATA_SERVICE),
        ("169.254.169.253", AddressFamily.IPV4, AddressCategory.METADATA_SERVICE),
        ("169.254.170.2", AddressFamily.IPV4, AddressCategory.METADATA_SERVICE),
        ("169.254.1.1", AddressFamily.IPV4, AddressCategory.LINK_LOCAL),
        ("192.0.0.1", AddressFamily.IPV4, AddressCategory.IETF_PROTOCOL),
        ("192.0.2.1", AddressFamily.IPV4, AddressCategory.DOCUMENTATION),
        ("198.51.100.42", AddressFamily.IPV4, AddressCategory.DOCUMENTATION),
        ("203.0.113.99", AddressFamily.IPV4, AddressCategory.DOCUMENTATION),
        ("192.88.99.1", AddressFamily.IPV4, AddressCategory.TRANSITION_UNSAFE),
        ("198.18.0.1", AddressFamily.IPV4, AddressCategory.BENCHMARKING),
        ("224.0.0.1", AddressFamily.IPV4, AddressCategory.MULTICAST),
        ("255.255.255.255", AddressFamily.IPV4, AddressCategory.LIMITED_BROADCAST),
        ("240.0.0.1", AddressFamily.IPV4, AddressCategory.RESERVED),
        # IPv6 Tier 1 — Always prohibited
        ("::", AddressFamily.IPV6, AddressCategory.UNSPECIFIED),
        ("::1", AddressFamily.IPV6, AddressCategory.LOOPBACK),
        ("fd00:ec2::254", AddressFamily.IPV6, AddressCategory.METADATA_SERVICE),
        ("fe80::1", AddressFamily.IPV6, AddressCategory.LINK_LOCAL),
        ("ff02::1", AddressFamily.IPV6, AddressCategory.MULTICAST),
        ("2001:db8::1", AddressFamily.IPV6, AddressCategory.DOCUMENTATION),
        ("3fff::1", AddressFamily.IPV6, AddressCategory.DOCUMENTATION),
        ("100::1", AddressFamily.IPV6, AddressCategory.RESERVED),
        ("64:ff9b::1.2.3.4", AddressFamily.IPV6, AddressCategory.TRANSITION_UNSAFE),
        ("2001::1", AddressFamily.IPV6, AddressCategory.TRANSITION_UNSAFE),
        ("2002:c000:0201::1", AddressFamily.IPV6, AddressCategory.TRANSITION_UNSAFE),
        ("2001:2::1", AddressFamily.IPV6, AddressCategory.BENCHMARKING),
        ("fec0::1", AddressFamily.IPV6, AddressCategory.RESERVED),
    ],
)
def test_tier1_always_prohibited_addresses(
    ip_str: str,
    expected_family: AddressFamily,
    expected_category: AddressCategory,
) -> None:
    result = classify_ip_address(ip_str)
    assert result.tier is AddressPolicyTier.TIER_1_PROHIBITED
    assert result.address_family is expected_family
    assert result.category is expected_category
    assert result.reason_code is PolicyReasonCode.DESTINATION_TIER1_PROHIBITED
    assert result.requires_private_target_opt_in is False
    assert result.classifier_version == ADDRESS_CLASSIFIER_VERSION
    assert result.registry_source == IANA_REGISTRY_SOURCE
    assert result.registry_retrieved_date == IANA_REGISTRY_RETRIEVED_DATE


@pytest.mark.parametrize(
    ("ip_str", "expected_family", "expected_category"),
    [
        ("10.0.0.1", AddressFamily.IPV4, AddressCategory.PRIVATE_RFC1918),
        ("172.16.0.1", AddressFamily.IPV4, AddressCategory.PRIVATE_RFC1918),
        ("172.31.255.254", AddressFamily.IPV4, AddressCategory.PRIVATE_RFC1918),
        ("192.168.1.1", AddressFamily.IPV4, AddressCategory.PRIVATE_RFC1918),
        ("100.64.0.1", AddressFamily.IPV4, AddressCategory.SHARED_CGNAT),
        ("100.127.255.254", AddressFamily.IPV4, AddressCategory.SHARED_CGNAT),
        ("fc00::1", AddressFamily.IPV6, AddressCategory.PRIVATE_ULA),
        ("fd12:3456:789a::1", AddressFamily.IPV6, AddressCategory.PRIVATE_ULA),
    ],
)
def test_tier2_private_and_shared_addresses(
    ip_str: str,
    expected_family: AddressFamily,
    expected_category: AddressCategory,
) -> None:
    result = classify_ip_address(ip_str)
    assert result.tier is AddressPolicyTier.TIER_2_PRIVATE_OPT_IN
    assert result.address_family is expected_family
    assert result.category is expected_category
    assert result.reason_code is PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_REQUIRED
    assert result.requires_private_target_opt_in is True


@pytest.mark.parametrize(
    ("ip_str", "expected_family"),
    [
        ("1.1.1.1", AddressFamily.IPV4),
        ("8.8.8.8", AddressFamily.IPV4),
        ("93.184.216.34", AddressFamily.IPV4),
        ("2606:2800:220:1:248:1893:25c8:1946", AddressFamily.IPV6),
        ("2606:4700:4700::1111", AddressFamily.IPV6),
    ],
)
def test_tier3_globally_routable_public_addresses(
    ip_str: str,
    expected_family: AddressFamily,
) -> None:
    result = classify_ip_address(ip_str)
    assert result.tier is AddressPolicyTier.TIER_3_PUBLIC_GLOBAL
    assert result.address_family is expected_family
    assert result.category is AddressCategory.PUBLIC_GLOBAL
    assert result.reason_code is PolicyReasonCode.DESTINATION_PUBLIC_GLOBAL
    assert result.requires_private_target_opt_in is False


def test_ipv4_mapped_ipv6_addresses_inherit_ipv4_classification() -> None:
    mapped_loopback = classify_ip_address("::ffff:127.0.0.1")
    assert mapped_loopback.was_ipv4_mapped is True
    assert mapped_loopback.normalized_address == "127.0.0.1"
    assert mapped_loopback.address_family is AddressFamily.IPV4
    assert mapped_loopback.tier is AddressPolicyTier.TIER_1_PROHIBITED
    assert mapped_loopback.category is AddressCategory.LOOPBACK

    mapped_metadata = classify_ip_address("::ffff:169.254.169.254")
    assert mapped_metadata.was_ipv4_mapped is True
    assert mapped_metadata.tier is AddressPolicyTier.TIER_1_PROHIBITED
    assert mapped_metadata.category is AddressCategory.METADATA_SERVICE

    mapped_private = classify_ip_address("::ffff:10.0.0.1")
    assert mapped_private.was_ipv4_mapped is True
    assert mapped_private.normalized_address == "10.0.0.1"
    assert mapped_private.tier is AddressPolicyTier.TIER_2_PRIVATE_OPT_IN
    assert mapped_private.category is AddressCategory.PRIVATE_RFC1918

    mapped_public = classify_ip_address("::ffff:93.184.216.34")
    assert mapped_public.was_ipv4_mapped is True
    assert mapped_public.normalized_address == "93.184.216.34"
    assert mapped_public.tier is AddressPolicyTier.TIER_3_PUBLIC_GLOBAL


def test_cidr_classification_without_enumeration() -> None:
    assert classify_ip_network("169.254.0.0/16").tier is AddressPolicyTier.TIER_1_PROHIBITED
    assert classify_ip_network("169.254.0.0/16").category is AddressCategory.METADATA_SERVICE
    assert classify_ip_network("10.0.0.0/16").tier is AddressPolicyTier.TIER_2_PRIVATE_OPT_IN
    assert classify_ip_network("fc00::/64").tier is AddressPolicyTier.TIER_2_PRIVATE_OPT_IN
    # IPv6 ULA containing AWS IMDSv2 IPv6 metadata endpoint is Tier 1 prohibited
    assert classify_ip_network("fd00:ec2::/64").tier is AddressPolicyTier.TIER_1_PROHIBITED
    assert classify_ip_network("fd00:ec2::/64").category is AddressCategory.METADATA_SERVICE
    assert classify_ip_network("93.184.216.0/24").tier is AddressPolicyTier.TIER_3_PUBLIC_GLOBAL
    assert classify_ip_network("2606:2800:220::/48").tier is AddressPolicyTier.TIER_3_PUBLIC_GLOBAL

    # IPv4-mapped IPv6 CIDR unwraps to IPv4 CIDR
    mapped_cidr = classify_ip_network("::ffff:10.0.0.0/112")
    assert mapped_cidr.was_ipv4_mapped is True
    assert mapped_cidr.normalized_address == "10.0.0.0/16"
    assert mapped_cidr.tier is AddressPolicyTier.TIER_2_PRIVATE_OPT_IN


@pytest.mark.parametrize("bad_ip", ["", "not-an-ip", "fe80::1%eth0", "10.0.0.1/24", "999.1.1.1"])
def test_invalid_ip_inputs_raise_validation_error(bad_ip: str) -> None:
    with pytest.raises(ValidationAppError):
        classify_ip_address(bad_ip)


def test_ipv6_2001_slash_23_ietf_protocol_assignments_and_boundaries() -> None:
    # Unallocated portions inside 2001::/23 must be Tier 1 IETF_PROTOCOL, never Tier 3 public
    for addr in ("2001:5::1", "2001:1ff::1", "2001:100::1"):
        res = classify_ip_address(addr)
        assert res.tier is AddressPolicyTier.TIER_1_PROHIBITED
        assert res.category is AddressCategory.IETF_PROTOCOL

    # More-specific Tier 1 categories retain precedence over 2001::/23
    assert classify_ip_address("2001::1").category is AddressCategory.TRANSITION_UNSAFE
    assert classify_ip_address("2001:2::1").category is AddressCategory.BENCHMARKING

    # Conservatively Tier 1 IANA protocol sub-allocations inside 2001::/23
    for addr in (
        "2001:1::1",
        "2001:1::2",
        "2001:3::1",
        "2001:4:112::1",
        "2001:10::1",
        "2001:20::1",
        "2001:30::1",
    ):
        res = classify_ip_address(addr)
        assert res.tier is AddressPolicyTier.TIER_1_PROHIBITED
        assert res.category is AddressCategory.IETF_PROTOCOL

    # Adjacent address immediately outside 2001::/23 (2001:200::/23) remains Tier 3 PUBLIC_GLOBAL
    adjacent = classify_ip_address("2001:200::1")
    assert adjacent.tier is AddressPolicyTier.TIER_3_PUBLIC_GLOBAL
    assert adjacent.category is AddressCategory.PUBLIC_GLOBAL


def test_alibaba_cloud_metadata_endpoint_overrides_cgnat_tier2() -> None:
    meta = classify_ip_address("100.100.100.200")
    assert meta.tier is AddressPolicyTier.TIER_1_PROHIBITED
    assert meta.category is AddressCategory.METADATA_SERVICE
    assert meta.requires_private_target_opt_in is False

    # CIDR containing 100.100.100.200 is Tier 1 METADATA_SERVICE
    meta_cidr = classify_ip_network("100.100.100.0/24")
    assert meta_cidr.tier is AddressPolicyTier.TIER_1_PROHIBITED
    assert meta_cidr.category is AddressCategory.METADATA_SERVICE

    # Adjacent CGNAT addresses remain Tier 2 SHARED_CGNAT
    for cgnat in ("100.64.0.1", "100.100.100.199", "100.100.100.201"):
        res = classify_ip_address(cgnat)
        assert res.tier is AddressPolicyTier.TIER_2_PRIVATE_OPT_IN
        assert res.category is AddressCategory.SHARED_CGNAT
