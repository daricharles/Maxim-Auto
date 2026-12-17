"""Offline unit tests for the versioned pure domain ScopeMatcher (Phase 3B.2)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from app.domain.engagements import TargetRecord, TargetType
from app.domain.policy import PolicyReasonCode, ScopeExclusionRecord
from app.domain.scope_matcher import (
    SCOPE_MATCHER_VERSION,
    ScopeCandidate,
    ScopeMatcher,
    ScopeMatchStatus,
)

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
ENG_ID = str(uuid4())
OTHER_ENG_ID = str(uuid4())


def _target(
    target_type: TargetType,
    value: str,
    *,
    engagement_id: str = ENG_ID,
) -> TargetRecord:
    return TargetRecord(
        id=str(uuid4()),
        engagement_id=engagement_id,
        name="Registered Target",
        target_type=target_type,
        value=value,
        description=None,
        created_at=NOW,
        updated_at=NOW,
    )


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


# ---------------------------------------------------------------------------
# Hostname matching tests
# ---------------------------------------------------------------------------


def test_hostname_exact_case_idna_and_no_unsafe_suffix_inclusion() -> None:
    matcher = ScopeMatcher()
    t_ascii = _target(TargetType.HOSTNAME, "example.com")
    t_idna = _target(TargetType.HOSTNAME, "xn--strae-oqa.de")

    exact = matcher.match(
        engagement_id=ENG_ID,
        candidate=ScopeCandidate(TargetType.HOSTNAME, "EXAMPLE.COM."),
        targets=[t_ascii, t_idna],
        exclusions=[],
    )
    assert exact.status is ScopeMatchStatus.INCLUDED
    assert exact.canonical_candidate == "example.com"
    assert exact.matched_target_ids == (t_ascii.id,)
    assert exact.requires_dns_validation is True
    assert exact.matcher_version == SCOPE_MATCHER_VERSION

    idna_match = matcher.match(
        engagement_id=ENG_ID,
        candidate=ScopeCandidate(TargetType.HOSTNAME, "Straße.de"),
        targets=[t_ascii, t_idna],
        exclusions=[],
    )
    assert idna_match.status is ScopeMatchStatus.INCLUDED
    assert idna_match.canonical_candidate == "xn--strae-oqa.de"
    assert idna_match.matched_target_ids == (t_idna.id,)

    # Unsafe suffix and unregistered subdomain must NOT match exact hostname target
    for out_of_scope in ("notexample.com", "api.example.com", "example.com.attacker.test"):
        res = matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.HOSTNAME, out_of_scope),
            targets=[t_ascii],
            exclusions=[],
        )
        assert res.status is ScopeMatchStatus.NOT_INCLUDED
        assert res.reason_code is PolicyReasonCode.SCOPE_NOT_INCLUDED


def test_hostname_exclusion_label_boundary_and_override() -> None:
    matcher = ScopeMatcher()
    targets = [
        _target(TargetType.HOSTNAME, "example.com"),
        _target(TargetType.HOSTNAME, "api.example.com"),
        _target(TargetType.HOSTNAME, "notexample.com"),
        _target(TargetType.HOSTNAME, "example.com.attacker.test"),
    ]
    exclusions = [_excl(TargetType.HOSTNAME, "example.com", include_subdomains=True)]

    # Exact host excluded (overrides inclusion)
    r_exact = matcher.match(
        engagement_id=ENG_ID,
        candidate=ScopeCandidate(TargetType.HOSTNAME, "example.com"),
        targets=targets,
        exclusions=exclusions,
    )
    assert r_exact.status is ScopeMatchStatus.EXCLUDED
    assert r_exact.reason_code is PolicyReasonCode.EXCLUSION_MATCHED

    # Subdomain excluded on DNS label boundary (overrides inclusion)
    r_sub = matcher.match(
        engagement_id=ENG_ID,
        candidate=ScopeCandidate(TargetType.HOSTNAME, "api.example.com"),
        targets=targets,
        exclusions=exclusions,
    )
    assert r_sub.status is ScopeMatchStatus.EXCLUDED

    # Suffix lookalike and prefix-injection attack do NOT match exclusion
    r_suffix = matcher.match(
        engagement_id=ENG_ID,
        candidate=ScopeCandidate(TargetType.HOSTNAME, "notexample.com"),
        targets=targets,
        exclusions=exclusions,
    )
    assert r_suffix.status is ScopeMatchStatus.INCLUDED

    r_attacker = matcher.match(
        engagement_id=ENG_ID,
        candidate=ScopeCandidate(TargetType.HOSTNAME, "example.com.attacker.test"),
        targets=targets,
        exclusions=exclusions,
    )
    assert r_attacker.status is ScopeMatchStatus.INCLUDED


# ---------------------------------------------------------------------------
# IP and CIDR matching tests
# ---------------------------------------------------------------------------


def test_ip_and_cidr_inclusion_exclusion_overlap_and_ipv4_mapped_v6() -> None:
    matcher = ScopeMatcher()
    t_ip4 = _target(TargetType.IP, "93.184.216.34")
    t_ip6 = _target(TargetType.IP, "2606:2800:220:1:248:1893:25c8:1946")
    t_cidr4 = _target(TargetType.CIDR, "198.51.100.0/24")
    t_cidr6 = _target(TargetType.CIDR, "2606:2800:220::/64")

    # Exact IPv4 and IPv6
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.IP, "93.184.216.34"),
            targets=[t_ip4],
            exclusions=[],
        ).status
        is ScopeMatchStatus.INCLUDED
    )
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.IP, "2606:2800:0220:0001:0248:1893:25c8:1946"),
            targets=[t_ip6],
            exclusions=[],
        ).status
        is ScopeMatchStatus.INCLUDED
    )

    # IPv4/IPv6 CIDR membership
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.IP, "198.51.100.42"),
            targets=[t_cidr4],
            exclusions=[],
        ).status
        is ScopeMatchStatus.INCLUDED
    )
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.IP, "2606:2800:220::99"),
            targets=[t_cidr6],
            exclusions=[],
        ).status
        is ScopeMatchStatus.INCLUDED
    )

    # Unregistered IP not included
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.IP, "8.8.8.8"),
            targets=[t_ip4, t_cidr4],
            exclusions=[],
        ).status
        is ScopeMatchStatus.NOT_INCLUDED
    )

    # Registered IP excluded by CIDR exclusion
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.IP, "93.184.216.34"),
            targets=[t_ip4],
            exclusions=[_excl(TargetType.CIDR, "93.184.216.0/24")],
        ).status
        is ScopeMatchStatus.EXCLUDED
    )

    # Registered CIDR excluded by contained IP exclusion (without enumeration)
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.CIDR, "198.51.100.0/24"),
            targets=[t_cidr4],
            exclusions=[_excl(TargetType.IP, "198.51.100.1")],
        ).status
        is ScopeMatchStatus.EXCLUDED
    )

    # Overlapping registered and excluded CIDRs -> excluded wins
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.CIDR, "198.51.100.0/24"),
            targets=[t_cidr4],
            exclusions=[_excl(TargetType.CIDR, "198.51.100.128/25")],
        ).status
        is ScopeMatchStatus.EXCLUDED
    )

    # IPv4-mapped IPv6 matches IPv4 inclusion AND IPv4 exclusion
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.IP, "::ffff:93.184.216.34"),
            targets=[t_ip4],
            exclusions=[],
        ).status
        is ScopeMatchStatus.INCLUDED
    )
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.IP, "::ffff:93.184.216.34"),
            targets=[t_ip4],
            exclusions=[_excl(TargetType.IP, "93.184.216.34")],
        ).status
        is ScopeMatchStatus.EXCLUDED
    )

    # Invalid IP / CIDR inputs -> INVALID
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.IP, "not-an-ip"),
            targets=[t_ip4],
            exclusions=[],
        ).status
        is ScopeMatchStatus.INVALID
    )
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.CIDR, "10.0.0.1/24"),
            targets=[t_cidr4],
            exclusions=[],
        ).status
        is ScopeMatchStatus.INVALID
    )


# ---------------------------------------------------------------------------
# URL matching tests
# ---------------------------------------------------------------------------


def test_url_scheme_port_path_boundaries_query_and_exclusions() -> None:
    matcher = ScopeMatcher()
    t_url = _target(TargetType.URL, "https://app.example.com/app")

    # Exact path, default port normalization (:443 == implicit 443), and descendant path
    for valid in (
        "https://app.example.com/app",
        "https://APP.EXAMPLE.COM:443/app",
        "https://app.example.com/app/",
        "https://app.example.com/app/users",
        "https://app.example.com/app/users?page=2",
    ):
        res = matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.URL, valid),
            targets=[t_url],
            exclusions=[],
        )
        assert res.status is ScopeMatchStatus.INCLUDED, f"Expected INCLUDED for {valid}"
        assert res.requires_dns_validation is True

    # Scheme mismatch, non-default port mismatch, and segment-boundary attack (/app-admin)
    for out_of_scope in (
        "http://app.example.com/app",
        "https://app.example.com:8443/app",
        "https://app.example.com/app-admin",
        "https://app.example.com/other",
    ):
        res = matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.URL, out_of_scope),
            targets=[t_url],
            exclusions=[],
        )
        assert res.status is ScopeMatchStatus.NOT_INCLUDED, (
            f"Expected NOT_INCLUDED for {out_of_scope}"
        )

    # Exclusion overrides inclusion (URL path exclusion + query cannot bypass)
    excl_admin = _excl(TargetType.URL, "https://app.example.com/app/admin")
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.URL, "https://app.example.com/app/admin/panel?x=1"),
            targets=[t_url],
            exclusions=[excl_admin],
        ).status
        is ScopeMatchStatus.EXCLUDED
    )
    # Segment boundary respected for exclusions too (/app/admin-public != /app/admin)
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.URL, "https://app.example.com/app/admin-public"),
            targets=[t_url],
            exclusions=[excl_admin],
        ).status
        is ScopeMatchStatus.INCLUDED
    )

    # Hostname exclusion with include_subdomains also excludes URLs on that host
    excl_host = _excl(TargetType.HOSTNAME, "example.com", include_subdomains=True)
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.URL, "https://app.example.com/app"),
            targets=[t_url],
            exclusions=[excl_host],
        ).status
        is ScopeMatchStatus.EXCLUDED
    )


@pytest.mark.parametrize(
    "malformed_url",
    [
        "https://app.example.com/app/../admin",
        "https://app.example.com/app/./users",
        "https://app.example.com/app/%2e%2e/admin",
        "https://app.example.com/app/%252e%252e/admin",
        "https://app.example.com/app/%2fadmin",
        "https://app.example.com/app/%252fadmin",
        "https://app.example.com/app/%5cadmin",
        "https://app.example.com/app\\admin",
        "https://app.example.com/app//users",
        "https://app.example.com/app#fragment",
    ],
)
def test_url_rejects_traversal_encoded_separators_backslashes_and_fragments(
    malformed_url: str,
) -> None:
    matcher = ScopeMatcher()
    t_url = _target(TargetType.URL, "https://app.example.com/app")
    res = matcher.match(
        engagement_id=ENG_ID,
        candidate=ScopeCandidate(TargetType.URL, malformed_url),
        targets=[t_url],
        exclusions=[],
    )
    assert res.status is ScopeMatchStatus.INVALID
    assert res.reason_code is PolicyReasonCode.POLICY_INPUT_INVALID


def test_url_percent_encoding_normalization_prevents_exclusion_bypass() -> None:
    matcher = ScopeMatcher()
    t_url = _target(TargetType.URL, "https://app.example.com/app")
    excl_admin = _excl(TargetType.URL, "https://app.example.com/app/admin")
    excl_pct = _excl(TargetType.URL, "https://app.example.com/app/caf%c3%a9")

    # RFC 3986 unreserved percent-encoding (%61 == 'a') must NOT bypass /app/admin exclusion
    for bypass_attempt in (
        "https://app.example.com/app/%61dmin",
        "https://app.example.com/app/%61dmin/",
        "https://app.example.com/app/%61dmin/users",
        "https://app.example.com/app/a%64m%69n",
    ):
        res = matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.URL, bypass_attempt),
            targets=[t_url],
            exclusions=[excl_admin],
        )
        assert res.status is ScopeMatchStatus.EXCLUDED, f"Expected EXCLUDED for {bypass_attempt}"

    # Segment boundary still preserved after normalization (/app/%61dmin-public != /app/admin)
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.URL, "https://app.example.com/app/%61dmin-public"),
            targets=[t_url],
            exclusions=[excl_admin],
        ).status
        is ScopeMatchStatus.INCLUDED
    )

    # Lowercase vs uppercase hex in remaining percent-encodings normalize identically
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.URL, "https://app.example.com/app/caf%C3%A9"),
            targets=[t_url],
            exclusions=[excl_pct],
        ).status
        is ScopeMatchStatus.EXCLUDED
    )

    # Encoded percent (%25), triple-encoded traversal, and malformed %ZZ rejected as INVALID
    for bad in (
        "https://app.example.com/app/%25",
        "https://app.example.com/app/%2561dmin",
        "https://app.example.com/app/%25252e%25252e/admin",
        "https://app.example.com/app/%ZZadmin",
    ):
        res = matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(TargetType.URL, bad),
            targets=[t_url],
            exclusions=[excl_admin],
        )
        assert res.status is ScopeMatchStatus.INVALID, f"Expected INVALID for {bad}"


def test_url_exclusion_query_semantics_with_empty_trailing_delimiter() -> None:
    matcher = ScopeMatcher()
    t_url = _target(TargetType.URL, "https://app.example.com/app")
    excl_empty_q = _excl(TargetType.URL, "https://app.example.com/app/admin?")
    excl_specific_q = _excl(TargetType.URL, "https://app.example.com/app/search?mode=danger")

    # Trailing '?' on exclusion must NOT be bypassed by adding query parameters
    for cand in (
        "https://app.example.com/app/admin",
        "https://app.example.com/app/admin?",
        "https://app.example.com/app/admin?debug=1",
    ):
        assert (
            matcher.match(
                engagement_id=ENG_ID,
                candidate=ScopeCandidate(TargetType.URL, cand),
                targets=[t_url],
                exclusions=[excl_empty_q],
            ).status
            is ScopeMatchStatus.EXCLUDED
        )

    # Non-empty query on exclusion matches exact query and does not exclude unrelated query
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(
                TargetType.URL, "https://app.example.com/app/search?mode=danger"
            ),
            targets=[t_url],
            exclusions=[excl_specific_q],
        ).status
        is ScopeMatchStatus.EXCLUDED
    )
    assert (
        matcher.match(
            engagement_id=ENG_ID,
            candidate=ScopeCandidate(
                TargetType.URL, "https://app.example.com/app/search?mode=safe"
            ),
            targets=[t_url],
            exclusions=[excl_specific_q],
        ).status
        is ScopeMatchStatus.INCLUDED
    )


def test_invalid_persisted_exclusions_always_fail_closed_regardless_of_order() -> None:
    matcher = ScopeMatcher()
    t_url = _target(TargetType.URL, "https://app.example.com/app")
    t_ip = _target(TargetType.IP, "93.184.216.34")
    t_host = _target(TargetType.HOSTNAME, "app.example.com")

    valid_excl = _excl(TargetType.HOSTNAME, "other.example.com")
    invalid_exclusions = [
        _excl(TargetType.URL, "https://app.example.com/app//legacy-double-slash"),
        _excl(TargetType.URL, "https://app.example.com/app/%2e%2e/legacy-traversal"),
        _excl(TargetType.IP, "not-a-valid-ip"),
        _excl(TargetType.CIDR, "10.0.0.1/24"),
        _excl(TargetType.HOSTNAME, "UPPERCASE.EXAMPLE.COM"),
    ]

    for bad_excl in invalid_exclusions:
        for excl_list in ([bad_excl, valid_excl], [valid_excl, bad_excl]):
            for cand, targets in (
                (ScopeCandidate(TargetType.URL, "https://app.example.com/app"), [t_url]),
                (ScopeCandidate(TargetType.IP, "93.184.216.34"), [t_ip]),
                (ScopeCandidate(TargetType.HOSTNAME, "app.example.com"), [t_host]),
            ):
                res = matcher.match(
                    engagement_id=ENG_ID,
                    candidate=cand,
                    targets=targets,
                    exclusions=excl_list,
                )
                assert res.status is ScopeMatchStatus.INVALID
                assert res.reason_code is PolicyReasonCode.POLICY_INPUT_INVALID
