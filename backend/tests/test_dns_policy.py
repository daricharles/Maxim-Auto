"""Deterministic offline unit tests for pure DNS policy models & functions (Phase 3B.3 Stage 2)."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from app.core.exceptions import ValidationAppError
from app.domain.address_policy import (
    ADDRESS_CLASSIFIER_VERSION,
    AddressFamily,
    classify_ip_address,
)
from app.domain.dns_policy import (
    DNS_POLICY_VERSION,
    MAX_CNAME_DEPTH,
    MAX_PIN_TTL_SECONDS,
    CNAMEHop,
    DNSFamilyQueryStatus,
    DNSRecordType,
    DNSValidationResult,
    DNSValidationStatus,
    PinnedDestination,
    RawAddressAnswer,
    RawCNAMEHop,
    ResolvedAddressRecord,
    compute_effective_ttl,
    evaluate_dns_resolution,
    verify_dns_result_for_context,
)
from app.domain.engagements import TargetType
from app.domain.policy import PolicyReasonCode, ScopeExclusionRecord

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
MONO_NOW = 10_000.0
ENG_ID = str(uuid4())
OTHER_ENG_ID = str(uuid4())
TARGET_ID = str(uuid4())
OTHER_TARGET_ID = str(uuid4())


def _excl(
    exclusion_type: TargetType,
    canonical_value: str,
    *,
    include_subdomains: bool = False,
    engagement_id: str = ENG_ID,
) -> ScopeExclusionRecord:
    return ScopeExclusionRecord(
        id=str(uuid4()),
        engagement_id=engagement_id,
        exclusion_type=exclusion_type,
        submitted_value=canonical_value,
        canonical_value=canonical_value,
        include_subdomains=include_subdomains,
        description=None,
        created_at=NOW,
        updated_at=NOW,
    )


def test_valid_a_aaaa_dual_stack_and_audit_serialization_excludes_monotonic() -> None:
    res = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="App.Example.COM.",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.OK,
        answers=[
            RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 300, "app.example.com"),
            RawAddressAnswer(
                DNSRecordType.AAAA,
                "2606:2800:220:1:248:1893:25c8:1946",
                45,
                "APP.EXAMPLE.COM.",
            ),
        ],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert res.status is DNSValidationStatus.VALID
    assert res.allows_execution is False
    assert res.authorized_hostname == "app.example.com"
    assert res.effective_ttl_seconds == 45
    assert res.expires_at == NOW + timedelta(seconds=45)
    assert res.monotonic_expires_at == MONO_NOW + 45.0
    assert res.dns_policy_version == DNS_POLICY_VERSION
    assert res.reason_codes == (PolicyReasonCode.DNS_VALIDATED_PINNED,)
    assert len(res.pinned_destinations) == 2

    # Monotonic runtime deadline MUST NOT be serialized into audit dict
    audit = res.to_audit_dict()
    assert "monotonic_expires_at" not in audit
    pinned_dicts = audit["pinned_destinations"]
    assert isinstance(pinned_dicts, list)
    for pin_dict in pinned_dicts:
        assert "monotonic_expires_at" not in pin_dict


def test_record_type_and_address_family_mismatch_rejected() -> None:
    # Model-level validation rejects A with IPv6 and AAAA with IPv4
    with pytest.raises(ValidationAppError):
        ResolvedAddressRecord(
            ip="2606:2800:220:1:248:1893:25c8:1946",
            raw_ip="2606:2800:220:1:248:1893:25c8:1946",
            record_type=DNSRecordType.A,
            raw_ttl=30,
            classification=classify_ip_address("2606:2800:220:1:248:1893:25c8:1946"),
        )
    with pytest.raises(ValidationAppError):
        ResolvedAddressRecord(
            ip="93.184.216.34",
            raw_ip="93.184.216.34",
            record_type=DNSRecordType.AAAA,
            raw_ttl=30,
            classification=classify_ip_address("93.184.216.34"),
        )

    # Evaluator-level validation rejects A with IPv6 and AAAA with IPv4
    bad_a = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[
            RawAddressAnswer(
                DNSRecordType.A,
                "2606:2800:220:1:248:1893:25c8:1946",
                30,
                "app.example.com",
            )
        ],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert bad_a.status is DNSValidationStatus.INVALID
    assert bad_a.allows_execution is False
    assert bad_a.reason_codes == (PolicyReasonCode.DNS_RECORD_TYPE_MISMATCH,)

    bad_aaaa = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.NO_ANSWER,
        aaaa_status=DNSFamilyQueryStatus.OK,
        answers=[RawAddressAnswer(DNSRecordType.AAAA, "93.184.216.34", 30, "app.example.com")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert bad_aaaa.status is DNSValidationStatus.INVALID
    assert bad_aaaa.reason_codes == (PolicyReasonCode.DNS_RECORD_TYPE_MISMATCH,)


def test_cname_validation_loops_excessive_depth_discontinuity_and_exclusions() -> None:
    # Model rejects self-reference and non-canonical / invalid TTL
    with pytest.raises(ValidationAppError):
        CNAMEHop(alias="a.example.com", target="a.example.com", ttl=30)
    with pytest.raises(ValidationAppError):
        CNAMEHop(alias="A.EXAMPLE.COM", target="b.example.com", ttl=30)
    with pytest.raises(ValidationAppError):
        CNAMEHop(alias="a.example.com", target="b.example.com", ttl=0)

    # Valid 2-hop CNAME chain with owner_name matching final CNAME destination
    valid = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        cname_hops=[
            RawCNAMEHop("app.example.com", "cdn.example.net", 25),
            RawCNAMEHop("cdn.example.net", "edge.example.net", 120),
        ],
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 300, "edge.example.net")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert valid.status is DNSValidationStatus.VALID
    assert valid.effective_ttl_seconds == 25  # min across CNAME + A
    assert valid.pinned_destinations[0].hostname == "app.example.com"  # original host preserved
    assert len(valid.cname_chain) == 2

    # CNAME loop rejected
    loop = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        cname_hops=[
            RawCNAMEHop("app.example.com", "b.example.com", 30),
            RawCNAMEHop("b.example.com", "app.example.com", 30),
        ],
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "app.example.com")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert loop.status is DNSValidationStatus.INVALID
    assert loop.reason_codes == (PolicyReasonCode.DNS_CNAME_LOOP_DETECTED,)

    # CNAME depth > MAX_CNAME_DEPTH (5) rejected
    deep_hops = [
        RawCNAMEHop(
            "app.example.com" if i == 0 else f"h{i}.example.com",
            f"h{i + 1}.example.com",
            30,
        )
        for i in range(MAX_CNAME_DEPTH + 1)
    ]
    too_deep = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        cname_hops=deep_hops,
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[
            RawAddressAnswer(
                DNSRecordType.A,
                "93.184.216.34",
                30,
                f"h{MAX_CNAME_DEPTH + 1}.example.com",
            )
        ],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert too_deep.status is DNSValidationStatus.INVALID
    assert too_deep.reason_codes == (PolicyReasonCode.DNS_CNAME_DEPTH_EXCEEDED,)

    # CNAME target matching a hostname exclusion (with include_subdomains) denied
    excl_cname = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        cname_hops=[RawCNAMEHop("app.example.com", "secret.internal.corp", 30)],
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "secret.internal.corp")],
        exclusions=[_excl(TargetType.HOSTNAME, "internal.corp", include_subdomains=True)],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert excl_cname.status is DNSValidationStatus.INVALID
    assert excl_cname.reason_codes == (PolicyReasonCode.EXCLUSION_MATCHED,)


def test_ttl_minimum_cap_zero_negative_and_invalid_values() -> None:
    assert compute_effective_ttl([3600, 120, 90]) == (MAX_PIN_TTL_SECONDS, None)
    assert compute_effective_ttl([300, 12, 60]) == (12, None)
    assert compute_effective_ttl([1]) == (1, None)
    assert compute_effective_ttl([0, 30]) == (None, PolicyReasonCode.DNS_ZERO_TTL_PROHIBITED)
    assert compute_effective_ttl([-5, 30]) == (None, PolicyReasonCode.DNS_TTL_INVALID)
    assert compute_effective_ttl([]) == (None, PolicyReasonCode.DNS_TTL_INVALID)
    assert compute_effective_ttl([True]) == (None, PolicyReasonCode.DNS_TTL_INVALID)

    # Zero TTL in A record rejected by evaluate_dns_resolution
    zero_ttl = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 0, "app.example.com")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert zero_ttl.status is DNSValidationStatus.INVALID
    assert zero_ttl.reason_codes == (PolicyReasonCode.DNS_ZERO_TTL_PROHIBITED,)


def test_tier1_tier2_mixed_tiers_and_ip_cidr_exclusions() -> None:
    # Tier 1 always denied even with allow_private_targets=True (including IPv4-mapped IPv6)
    for rec_type, ip_val in (
        (DNSRecordType.A, "169.254.169.254"),
        (DNSRecordType.A, "127.0.0.1"),
        (DNSRecordType.A, "100.100.100.200"),
        (DNSRecordType.AAAA, "::ffff:169.254.169.254"),
        (DNSRecordType.AAAA, "fd00:ec2::254"),
    ):
        res = evaluate_dns_resolution(
            engagement_id=ENG_ID,
            target_id=TARGET_ID,
            authorized_hostname="app.example.com",
            a_status=(
                DNSFamilyQueryStatus.OK
                if rec_type is DNSRecordType.A
                else DNSFamilyQueryStatus.NO_ANSWER
            ),
            aaaa_status=(
                DNSFamilyQueryStatus.OK
                if rec_type is DNSRecordType.AAAA
                else DNSFamilyQueryStatus.NO_ANSWER
            ),
            answers=[RawAddressAnswer(rec_type, ip_val, 30, "app.example.com")],
            allow_private_targets=True,
            resolved_at=NOW,
            monotonic_resolved_at=MONO_NOW,
        )
        assert res.status is DNSValidationStatus.INVALID
        assert res.allows_execution is False
        assert res.reason_codes == (PolicyReasonCode.DESTINATION_TIER1_PROHIBITED,)

    # Tier 2 without opt-in denied
    t2_denied = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="internal.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "10.0.0.5", 30, "internal.example.com")],
        allow_private_targets=False,
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert t2_denied.status is DNSValidationStatus.INVALID
    assert t2_denied.reason_codes == (PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_REQUIRED,)

    # Tier 2 WITH opt-in and registered hostname succeeds (still allows_execution=False)
    t2_ok = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="internal.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "10.0.0.5", 30, "internal.example.com")],
        allow_private_targets=True,
        hostname_is_registered=True,
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert t2_ok.status is DNSValidationStatus.VALID
    assert t2_ok.allows_execution is False

    # Mixed Tier 2 + Tier 3 denied EVEN when allow_private_targets=True
    mixed = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[
            RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "app.example.com"),
            RawAddressAnswer(DNSRecordType.A, "10.0.0.5", 30, "app.example.com"),
        ],
        allow_private_targets=True,
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert mixed.status is DNSValidationStatus.INVALID
    assert mixed.reason_codes == (PolicyReasonCode.DNS_MIXED_ADDRESS_TIERS_PROHIBITED,)

    # Resolved IP matching CIDR exclusion denied
    excl_cidr = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "app.example.com")],
        exclusions=[_excl(TargetType.CIDR, "93.184.216.0/24")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert excl_cidr.status is DNSValidationStatus.INVALID
    assert excl_cidr.reason_codes == (PolicyReasonCode.EXCLUSION_MATCHED,)


def test_family_consistency_successful_a_cannot_mask_errored_aaaa() -> None:
    ambiguous = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.ERROR,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "app.example.com")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert ambiguous.status is DNSValidationStatus.FAILED_CLOSED
    assert ambiguous.allows_execution is False
    assert ambiguous.reason_codes == (PolicyReasonCode.DNS_RESOLUTION_AMBIGUOUS,)

    empty = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.NO_ANSWER,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert empty.status is DNSValidationStatus.FAILED_CLOSED
    assert empty.reason_codes == (PolicyReasonCode.DNS_EMPTY_RESPONSE,)


def test_context_binding_and_monotonic_expiry_immune_to_wall_clock_jumps() -> None:
    valid = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "app.example.com")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert valid.status is DNSValidationStatus.VALID

    # Exact context before monotonic deadline -> remains VALID (still allows_execution=False)
    checked_ok = verify_dns_result_for_context(
        valid,
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="APP.EXAMPLE.COM.",
        monotonic_now=MONO_NOW + 29.9,
    )
    assert checked_ok.status is DNSValidationStatus.VALID
    assert checked_ok.allows_execution is False

    # Context mismatches across engagement_id, target_id, and hostname -> INVALID
    for eng, tgt, host in (
        (OTHER_ENG_ID, TARGET_ID, "app.example.com"),
        (ENG_ID, OTHER_TARGET_ID, "app.example.com"),
        (ENG_ID, TARGET_ID, "other.example.com"),
    ):
        mismatch = verify_dns_result_for_context(
            valid,
            engagement_id=eng,
            target_id=tgt,
            authorized_hostname=host,
            monotonic_now=MONO_NOW + 1.0,
        )
        assert mismatch.status is DNSValidationStatus.INVALID
        assert mismatch.pinned_destinations == ()
        assert mismatch.reason_codes == (PolicyReasonCode.DNS_CONTEXT_MISMATCH,)

    # At/past monotonic deadline -> EXPIRED (even if wall-clock were stepped backward)
    expired = verify_dns_result_for_context(
        valid,
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        monotonic_now=MONO_NOW + 30.0,
    )
    assert expired.status is DNSValidationStatus.EXPIRED
    assert expired.pinned_destinations == ()
    assert expired.allows_execution is False
    assert expired.reason_codes == (PolicyReasonCode.DNS_PIN_EXPIRED,)

    # Verify PinnedDestination expiry depends solely on monotonic_now (wall-clock ignored)
    pin = PinnedDestination(
        hostname="app.example.com",
        pinned_ip="93.184.216.34",
        address_family=AddressFamily.IPV4,
        effective_ttl_seconds=30,
        resolved_at=NOW,
        expires_at=NOW + timedelta(seconds=30),
        monotonic_expires_at=MONO_NOW + 30.0,
    )
    assert pin.is_expired(monotonic_now=MONO_NOW + 29.999) is False
    assert pin.is_expired(monotonic_now=MONO_NOW + 30.0) is True


# ---------------------------------------------------------------------------
# Stage 2 Remediation Regression Tests (L-1, L-2, L-3, I-1)
# ---------------------------------------------------------------------------


def test_hardened_pinned_destination_and_resolved_address_record_invariants() -> None:
    # L-1: Invalid pinned_ip rejected
    with pytest.raises(ValidationAppError):
        PinnedDestination(
            hostname="app.example.com",
            pinned_ip="not-an-ip",
            address_family=AddressFamily.IPV4,
            effective_ttl_seconds=30,
            resolved_at=NOW,
            expires_at=NOW + timedelta(seconds=30),
            monotonic_expires_at=MONO_NOW + 30.0,
        )

    # L-1: IP / address_family mismatch rejected
    with pytest.raises(ValidationAppError):
        PinnedDestination(
            hostname="app.example.com",
            pinned_ip="93.184.216.34",
            address_family=AddressFamily.IPV6,
            effective_ttl_seconds=30,
            resolved_at=NOW,
            expires_at=NOW + timedelta(seconds=30),
            monotonic_expires_at=MONO_NOW + 30.0,
        )

    # L-1: Contradictory wall-clock TTL expiry rejected
    with pytest.raises(ValidationAppError):
        PinnedDestination(
            hostname="app.example.com",
            pinned_ip="93.184.216.34",
            address_family=AddressFamily.IPV4,
            effective_ttl_seconds=30,
            resolved_at=NOW,
            expires_at=NOW + timedelta(seconds=60),
            monotonic_expires_at=MONO_NOW + 30.0,
        )

    # L-1: NaN, +inf, -inf, and boolean monotonic deadlines rejected
    for bad_mono in (math.nan, math.inf, -math.inf, True):
        with pytest.raises(ValidationAppError):
            PinnedDestination(
                hostname="app.example.com",
                pinned_ip="93.184.216.34",
                address_family=AddressFamily.IPV4,
                effective_ttl_seconds=30,
                resolved_at=NOW,
                expires_at=NOW + timedelta(seconds=30),
                monotonic_expires_at=bad_mono,
            )

    # L-2: Mismatched AddressClassification rejected on ResolvedAddressRecord
    with pytest.raises(ValidationAppError):
        ResolvedAddressRecord(
            ip="127.0.0.1",
            raw_ip="127.0.0.1",
            record_type=DNSRecordType.A,
            raw_ttl=30,
            classification=classify_ip_address("93.184.216.34"),
        )


def test_hardened_dns_validation_result_state_invariants() -> None:
    valid_pin = PinnedDestination(
        hostname="app.example.com",
        pinned_ip="93.184.216.34",
        address_family=AddressFamily.IPV4,
        effective_ttl_seconds=30,
        resolved_at=NOW,
        expires_at=NOW + timedelta(seconds=30),
        monotonic_expires_at=MONO_NOW + 30.0,
    )
    inconsistent_pin = PinnedDestination(
        hostname="app.example.com",
        pinned_ip="2606:2800:220:1:248:1893:25c8:1946",
        address_family=AddressFamily.IPV6,
        effective_ttl_seconds=30,
        resolved_at=NOW,
        expires_at=NOW + timedelta(seconds=30),
        monotonic_expires_at=MONO_NOW + 45.0,
    )

    # L-3: VALID result with no pins rejected
    with pytest.raises(ValidationAppError):
        DNSValidationResult(
            engagement_id=ENG_ID,
            target_id=TARGET_ID,
            authorized_hostname="app.example.com",
            status=DNSValidationStatus.VALID,
            cname_chain=(),
            resolved_addresses=(),
            pinned_destinations=(),
            effective_ttl_seconds=30,
            resolved_at=NOW,
            expires_at=NOW + timedelta(seconds=30),
            monotonic_expires_at=MONO_NOW + 30.0,
            resolver_version="test",
            classifier_version=ADDRESS_CLASSIFIER_VERSION,
            dns_policy_version=DNS_POLICY_VERSION,
            reason_codes=(PolicyReasonCode.DNS_VALIDATED_PINNED,),
            explanation="Invalid empty pins",
        )

    # L-3: VALID result missing expiry metadata rejected
    with pytest.raises(ValidationAppError):
        DNSValidationResult(
            engagement_id=ENG_ID,
            target_id=TARGET_ID,
            authorized_hostname="app.example.com",
            status=DNSValidationStatus.VALID,
            cname_chain=(),
            resolved_addresses=(),
            pinned_destinations=(valid_pin,),
            effective_ttl_seconds=30,
            resolved_at=NOW,
            expires_at=None,
            monotonic_expires_at=None,
            resolver_version="test",
            classifier_version=ADDRESS_CLASSIFIER_VERSION,
            dns_policy_version=DNS_POLICY_VERSION,
            reason_codes=(PolicyReasonCode.DNS_VALIDATED_PINNED,),
            explanation="Missing expiry",
        )

    # L-3: VALID result with multiple pins having inconsistent expiry rejected
    with pytest.raises(ValidationAppError):
        DNSValidationResult(
            engagement_id=ENG_ID,
            target_id=TARGET_ID,
            authorized_hostname="app.example.com",
            status=DNSValidationStatus.VALID,
            cname_chain=(),
            resolved_addresses=(),
            pinned_destinations=(valid_pin, inconsistent_pin),
            effective_ttl_seconds=30,
            resolved_at=NOW,
            expires_at=NOW + timedelta(seconds=30),
            monotonic_expires_at=MONO_NOW + 30.0,
            resolver_version="test",
            classifier_version=ADDRESS_CLASSIFIER_VERSION,
            dns_policy_version=DNS_POLICY_VERSION,
            reason_codes=(PolicyReasonCode.DNS_VALIDATED_PINNED,),
            explanation="Inconsistent pins",
        )

    # L-3: Non-VALID states carrying usable pins rejected
    for non_valid in (
        DNSValidationStatus.INVALID,
        DNSValidationStatus.FAILED_CLOSED,
        DNSValidationStatus.EXPIRED,
    ):
        with pytest.raises(ValidationAppError):
            DNSValidationResult(
                engagement_id=ENG_ID,
                target_id=TARGET_ID,
                authorized_hostname="app.example.com",
                status=non_valid,
                cname_chain=(),
                resolved_addresses=(),
                pinned_destinations=(valid_pin,),
                effective_ttl_seconds=None,
                resolved_at=NOW,
                expires_at=None,
                monotonic_expires_at=None,
                resolver_version="test",
                classifier_version=ADDRESS_CLASSIFIER_VERSION,
                dns_policy_version=DNS_POLICY_VERSION,
                reason_codes=(PolicyReasonCode.DNS_RESOLUTION_FAILED,),
                explanation="Non-valid with pins",
            )


def test_answer_owner_name_binding_for_direct_and_cname_chains() -> None:
    # Missing / blank or invalid owner_name rejected
    for bad_owner in ("", "   ", "*.example.com"):
        res = evaluate_dns_resolution(
            engagement_id=ENG_ID,
            target_id=TARGET_ID,
            authorized_hostname="app.example.com",
            a_status=DNSFamilyQueryStatus.OK,
            aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
            answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, bad_owner)],
            resolved_at=NOW,
            monotonic_resolved_at=MONO_NOW,
        )
        assert res.status is DNSValidationStatus.INVALID
        assert res.reason_codes == (PolicyReasonCode.POLICY_INPUT_INVALID,)

    # Unrelated owner_name rejected
    unrelated = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "other.example.com")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert unrelated.status is DNSValidationStatus.INVALID
    assert unrelated.reason_codes == (PolicyReasonCode.DNS_RESOLUTION_AMBIGUOUS,)

    # Earlier CNAME alias as owner_name (instead of final destination) rejected
    earlier_alias = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        cname_hops=[
            RawCNAMEHop("app.example.com", "cdn.example.net", 30),
            RawCNAMEHop("cdn.example.net", "edge.example.net", 30),
        ],
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "cdn.example.net")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert earlier_alias.status is DNSValidationStatus.INVALID
    assert earlier_alias.reason_codes == (PolicyReasonCode.DNS_RESOLUTION_AMBIGUOUS,)

    # Inconsistent owner across A and AAAA responses rejected
    inconsistent_dual = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        cname_hops=[RawCNAMEHop("app.example.com", "edge.example.net", 30)],
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.OK,
        answers=[
            RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "edge.example.net"),
            RawAddressAnswer(
                DNSRecordType.AAAA,
                "2606:2800:220:1:248:1893:25c8:1946",
                30,
                "app.example.com",
            ),
        ],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
    )
    assert inconsistent_dual.status is DNSValidationStatus.INVALID
    assert inconsistent_dual.reason_codes == (PolicyReasonCode.DNS_RESOLUTION_AMBIGUOUS,)


def test_valid_dns_result_direct_construction_pin_context_and_duplicate_closure() -> None:
    def _make_valid(
        *,
        engagement_id: str = ENG_ID,
        target_id: str = TARGET_ID,
        pins: tuple[PinnedDestination, ...],
        ttl: int = 30,
        resolved_at: datetime = NOW,
        expires_at: datetime = NOW + timedelta(seconds=30),
        monotonic_expires_at: float = MONO_NOW + 30.0,
    ) -> DNSValidationResult:
        return DNSValidationResult(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname="app.example.com",
            status=DNSValidationStatus.VALID,
            cname_chain=(),
            resolved_addresses=(),
            pinned_destinations=pins,
            effective_ttl_seconds=ttl,
            resolved_at=resolved_at,
            expires_at=expires_at,
            monotonic_expires_at=monotonic_expires_at,
            resolver_version="test",
            classifier_version=ADDRESS_CLASSIFIER_VERSION,
            dns_policy_version=DNS_POLICY_VERSION,
            reason_codes=(PolicyReasonCode.DNS_VALIDATED_PINNED,),
            explanation="Direct test construction",
        )

    pin_v4 = PinnedDestination(
        hostname="app.example.com",
        pinned_ip="93.184.216.34",
        address_family=AddressFamily.IPV4,
        effective_ttl_seconds=30,
        resolved_at=NOW,
        expires_at=NOW + timedelta(seconds=30),
        monotonic_expires_at=MONO_NOW + 30.0,
    )
    pin_v6 = PinnedDestination(
        hostname="app.example.com",
        pinned_ip="2606:2800:220:1:248:1893:25c8:1946",
        address_family=AddressFamily.IPV6,
        effective_ttl_seconds=30,
        resolved_at=NOW,
        expires_at=NOW + timedelta(seconds=30),
        monotonic_expires_at=MONO_NOW + 30.0,
    )

    # Distinct IP pins for the same authorized hostname remain valid (allows_execution=False)
    ok = _make_valid(pins=(pin_v4, pin_v6))
    assert ok.status is DNSValidationStatus.VALID
    assert ok.allows_execution is False
    assert len(ok.pinned_destinations) == 2

    # Pin belonging to a different hostname rejected
    pin_other_host = PinnedDestination(
        hostname="other.example.com",
        pinned_ip="93.184.216.34",
        address_family=AddressFamily.IPV4,
        effective_ttl_seconds=30,
        resolved_at=NOW,
        expires_at=NOW + timedelta(seconds=30),
        monotonic_expires_at=MONO_NOW + 30.0,
    )
    with pytest.raises(ValidationAppError):
        _make_valid(pins=(pin_other_host,))

    # Pin with different TTL from result rejected
    pin_diff_ttl = PinnedDestination(
        hostname="app.example.com",
        pinned_ip="93.184.216.34",
        address_family=AddressFamily.IPV4,
        effective_ttl_seconds=20,
        resolved_at=NOW,
        expires_at=NOW + timedelta(seconds=20),
        monotonic_expires_at=MONO_NOW + 30.0,
    )
    with pytest.raises(ValidationAppError):
        _make_valid(pins=(pin_diff_ttl,), ttl=30)

    # Pin with different resolved_at / wall-clock expiry rejected
    later = NOW + timedelta(seconds=5)
    pin_diff_time = PinnedDestination(
        hostname="app.example.com",
        pinned_ip="93.184.216.34",
        address_family=AddressFamily.IPV4,
        effective_ttl_seconds=30,
        resolved_at=later,
        expires_at=later + timedelta(seconds=30),
        monotonic_expires_at=MONO_NOW + 30.0,
    )
    with pytest.raises(ValidationAppError):
        _make_valid(pins=(pin_diff_time,))

    # Pin with different monotonic expiry rejected
    pin_diff_mono = PinnedDestination(
        hostname="app.example.com",
        pinned_ip="93.184.216.34",
        address_family=AddressFamily.IPV4,
        effective_ttl_seconds=30,
        resolved_at=NOW,
        expires_at=NOW + timedelta(seconds=30),
        monotonic_expires_at=MONO_NOW + 31.0,
    )
    with pytest.raises(ValidationAppError):
        _make_valid(pins=(pin_diff_mono,))

    # Blank and whitespace-only engagement_id and target_id rejected
    for blank in ("", "   ", "\t\n"):
        with pytest.raises(ValidationAppError):
            _make_valid(engagement_id=blank, pins=(pin_v4,))
        with pytest.raises(ValidationAppError):
            _make_valid(target_id=blank, pins=(pin_v4,))

    # Duplicate identical pins rejected
    with pytest.raises(ValidationAppError):
        _make_valid(pins=(pin_v4, pin_v4))


def test_verify_dns_result_for_context_enforces_policy_classifier_and_resolver_versions() -> None:
    valid = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        a_status=DNSFamilyQueryStatus.OK,
        aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
        answers=[RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, "app.example.com")],
        resolved_at=NOW,
        monotonic_resolved_at=MONO_NOW,
        resolver_version="dnspython-1.0.0",
    )
    assert valid.status is DNSValidationStatus.VALID

    # Matching versions accepted (still allows_execution=False)
    ok = verify_dns_result_for_context(
        valid,
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname="app.example.com",
        monotonic_now=MONO_NOW + 1.0,
        expected_dns_policy_version=DNS_POLICY_VERSION,
        expected_classifier_version=ADDRESS_CLASSIFIER_VERSION,
        expected_resolver_version="dnspython-1.0.0",
    )
    assert ok.status is DNSValidationStatus.VALID
    assert ok.allows_execution is False

    # Mismatched or blank dns_policy_version rejected
    for bad_pol in ("0.9.0", "", "   "):
        r = verify_dns_result_for_context(
            valid,
            engagement_id=ENG_ID,
            target_id=TARGET_ID,
            authorized_hostname="app.example.com",
            monotonic_now=MONO_NOW + 1.0,
            expected_dns_policy_version=bad_pol,
        )
        assert r.status is DNSValidationStatus.INVALID
        assert r.pinned_destinations == ()
        assert r.reason_codes == (PolicyReasonCode.DNS_CONTEXT_MISMATCH,)

    # Mismatched or blank classifier_version rejected
    for bad_cls in ("0.9.0", "", "   "):
        r = verify_dns_result_for_context(
            valid,
            engagement_id=ENG_ID,
            target_id=TARGET_ID,
            authorized_hostname="app.example.com",
            monotonic_now=MONO_NOW + 1.0,
            expected_classifier_version=bad_cls,
        )
        assert r.status is DNSValidationStatus.INVALID
        assert r.reason_codes == (PolicyReasonCode.DNS_CONTEXT_MISMATCH,)

    # Mismatched or blank resolver_version rejected when expected
    for bad_res in ("dnspython-0.9.0", "", "   "):
        r = verify_dns_result_for_context(
            valid,
            engagement_id=ENG_ID,
            target_id=TARGET_ID,
            authorized_hostname="app.example.com",
            monotonic_now=MONO_NOW + 1.0,
            expected_resolver_version=bad_res,
        )
        assert r.status is DNSValidationStatus.INVALID
        assert r.reason_codes == (PolicyReasonCode.DNS_CONTEXT_MISMATCH,)
