"""Deterministic offline tests for DnspythonResolver (Phase 3B.3 Stage 3).

Zero real DNS queries or network traffic are sent; every test uses mocked dnspython
`dns.message.Message` responses and injected async query functions.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from uuid import uuid4

import dns.asyncresolver
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.exceptions import ValidationAppError
from app.domain.dns_policy import (
    DNSFamilyQueryStatus,
    DNSValidationStatus,
    evaluate_dns_resolution,
)
from app.domain.policy import PolicyReasonCode
from app.services.engagement_policy.dns_resolver import (
    DNS_RESOLVER_VERSION,
    DnspythonResolver,
    DNSResolverConfig,
)

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
MONO = 50_000.0
ENG_ID = str(uuid4())
TARGET_ID = str(uuid4())


def _build_dns_message(
    qname: str,
    rdtype: dns.rdatatype.RdataType,
    *,
    rcode: dns.rcode.Rcode = dns.rcode.NOERROR,
    records: list[tuple[str, dns.rdatatype.RdataType, int, list[str]]] | None = None,
) -> dns.message.QueryMessage:
    query = dns.message.make_query(qname, rdtype)
    resp = dns.message.make_response(query)
    assert isinstance(resp, dns.message.QueryMessage)
    resp.set_rcode(rcode)
    for owner, rtype, ttl, values in records or []:
        rrset = dns.rrset.from_text_list(owner, ttl, dns.rdataclass.IN, rtype, values)
        resp.answer.append(rrset)
    return resp


def test_resolver_config_and_settings_nameserver_override_validation() -> None:
    # Default: uses system nameservers (nameservers=None)
    default_settings = Settings(_env_file=None)
    cfg = DNSResolverConfig.from_settings(default_settings)
    assert cfg.nameservers is None
    assert cfg.uses_explicit_override is False
    assert cfg.query_timeout_seconds == 2.0
    assert cfg.total_lifetime_seconds == 5.0
    assert cfg.max_retries == 1
    assert cfg.edns_payload_bytes == 1232

    # Explicit IPv4 + IPv6 override via CYBERSENTINEL_DNS_NAMESERVERS
    override_settings = Settings(_env_file=None, dns_nameservers="127.0.0.53, 2001:0db8::53")
    cfg_ov = DNSResolverConfig.from_settings(override_settings)
    assert cfg_ov.nameservers == ("127.0.0.53", "2001:db8::53")
    assert cfg_ov.uses_explicit_override is True

    resolver_ov = DnspythonResolver(config=cfg_ov)
    assert resolver_ov.configured_nameservers == ("127.0.0.53", "2001:db8::53")

    # Invalid overrides rejected (blank item, hostname, CIDR, zone ID, empty list)
    for bad in ("dns.google", "127.0.0.1,", "10.0.0.0/24", "fe80::1%eth0", "[]"):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, dns_nameservers=bad)

    with pytest.raises(ValidationAppError):
        DNSResolverConfig(nameservers=())
    with pytest.raises(ValidationAppError):
        DNSResolverConfig(query_timeout_seconds=3.0)
    with pytest.raises(ValidationAppError):
        DNSResolverConfig(total_lifetime_seconds=10.0)
    with pytest.raises(ValidationAppError):
        DNSResolverConfig(max_retries=2)


@pytest.mark.asyncio
async def test_no_fallback_to_public_dns_when_no_nameservers_configured() -> None:
    resolver = DnspythonResolver(
        config=DNSResolverConfig(),
        configure_system=False,
        now_fn=lambda: NOW,
        monotonic_fn=lambda: MONO,
    )
    assert resolver.configured_nameservers == ()
    res = await resolver.resolve("app.example.com")
    assert res.a_status is DNSFamilyQueryStatus.ERROR
    assert res.aaaa_status is DNSFamilyQueryStatus.ERROR
    assert res.error_code == "no_nameservers_configured"
    assert res.answers == ()


@pytest.mark.asyncio
async def test_a_only_aaaa_only_dual_stack_and_both_empty() -> None:
    # 1. A-only + AAAA NO_ANSWER
    async def q_a_only(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            return _build_dns_message(
                host,
                rdtype,
                records=[("app.example.com.", dns.rdatatype.A, 120, ["93.184.216.34"])],
            )
        return _build_dns_message(host, rdtype)

    res_a = await DnspythonResolver(
        query_fn=q_a_only, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("App.Example.COM.")
    assert res_a.a_status is DNSFamilyQueryStatus.OK
    assert res_a.aaaa_status is DNSFamilyQueryStatus.NO_ANSWER
    assert len(res_a.answers) == 1
    assert res_a.answers[0].owner_name == "app.example.com"
    assert res_a.answers[0].ttl == 120  # un-clamped original TTL preserved
    assert res_a.resolver_version == DNS_RESOLVER_VERSION

    # Convert to pure domain evaluation without data loss (still allows_execution=False)
    dom = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname=res_a.requested_hostname,
        cname_hops=res_a.cname_hops,
        a_status=res_a.a_status,
        aaaa_status=res_a.aaaa_status,
        answers=res_a.answers,
        resolved_at=res_a.resolved_at,
        monotonic_resolved_at=res_a.monotonic_resolved_at,
        resolver_version=res_a.resolver_version,
    )
    assert dom.status is DNSValidationStatus.VALID
    assert dom.effective_ttl_seconds == 60  # domain caps 120 -> 60
    assert dom.allows_execution is False

    # 2. AAAA-only + A NO_ANSWER
    async def q_aaaa_only(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.AAAA:
            return _build_dns_message(
                host,
                rdtype,
                records=[
                    (
                        "app.example.com.",
                        dns.rdatatype.AAAA,
                        45,
                        ["2606:2800:220:1:248:1893:25c8:1946"],
                    )
                ],
            )
        return _build_dns_message(host, rdtype)

    res_aaaa = await DnspythonResolver(
        query_fn=q_aaaa_only, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_aaaa.a_status is DNSFamilyQueryStatus.NO_ANSWER
    assert res_aaaa.aaaa_status is DNSFamilyQueryStatus.OK
    assert len(res_aaaa.answers) == 1

    # 3. Dual-stack OK + OK
    async def q_dual(host: str, rdtype: dns.rdatatype.RdataType, _t: float) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            return _build_dns_message(
                host,
                rdtype,
                records=[("app.example.com.", dns.rdatatype.A, 90, ["93.184.216.34"])],
            )
        return _build_dns_message(
            host,
            rdtype,
            records=[
                (
                    "app.example.com.",
                    dns.rdatatype.AAAA,
                    30,
                    ["2606:2800:220:1:248:1893:25c8:1946"],
                )
            ],
        )

    res_dual = await DnspythonResolver(
        query_fn=q_dual, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_dual.a_status is DNSFamilyQueryStatus.OK
    assert res_dual.aaaa_status is DNSFamilyQueryStatus.OK
    assert len(res_dual.answers) == 2

    # 4. Both families empty (NO_ANSWER + NO_ANSWER)
    async def q_empty(host: str, rdtype: dns.rdatatype.RdataType, _t: float) -> dns.message.Message:
        return _build_dns_message(host, rdtype)

    res_empty = await DnspythonResolver(
        query_fn=q_empty, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_empty.a_status is DNSFamilyQueryStatus.NO_ANSWER
    assert res_empty.aaaa_status is DNSFamilyQueryStatus.NO_ANSWER
    assert res_empty.answers == ()


@pytest.mark.asyncio
async def test_nxdomain_servfail_refused_timeout_retry_and_partial_family_error() -> None:
    # NXDOMAIN -> ERROR (never NO_ANSWER)
    for rcode, expected_err in (
        (dns.rcode.NXDOMAIN, "nxdomain"),
        (dns.rcode.SERVFAIL, "servfail"),
        (dns.rcode.REFUSED, "refused"),
    ):

        async def q_err(
            host: str,
            rdtype: dns.rdatatype.RdataType,
            _t: float,
            *,
            rc: dns.rcode.Rcode = rcode,
        ) -> dns.message.Message:
            return _build_dns_message(host, rdtype, rcode=rc)

        res = await DnspythonResolver(
            query_fn=q_err, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
        ).resolve("app.example.com")
        assert res.a_status is DNSFamilyQueryStatus.ERROR
        assert res.aaaa_status is DNSFamilyQueryStatus.ERROR
        assert res.error_code == expected_err

    # Timeout retries at most once (max_retries=1 -> 2 attempts per family)
    attempts = {"A": 0, "AAAA": 0}

    async def q_timeout(
        _host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        attempts["A" if rdtype == dns.rdatatype.A else "AAAA"] += 1
        raise dns.exception.Timeout

    res_to = await DnspythonResolver(
        query_fn=q_timeout, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_to.a_status is DNSFamilyQueryStatus.ERROR
    assert res_to.aaaa_status is DNSFamilyQueryStatus.ERROR
    assert res_to.error_code == "timeout"
    assert attempts == {"A": 2, "AAAA": 2}

    # One family OK while the other returns SERVFAIL -> ERROR preserved, answers cleared
    async def q_partial(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            return _build_dns_message(
                host,
                rdtype,
                records=[("app.example.com.", dns.rdatatype.A, 30, ["93.184.216.34"])],
            )
        return _build_dns_message(host, rdtype, rcode=dns.rcode.SERVFAIL)

    res_partial = await DnspythonResolver(
        query_fn=q_partial, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_partial.a_status is DNSFamilyQueryStatus.OK
    assert res_partial.aaaa_status is DNSFamilyQueryStatus.ERROR
    assert res_partial.answers == ()


@pytest.mark.asyncio
async def test_overall_deadline_enforcement_and_cancellation_propagation() -> None:
    # Overall bounded deadline terminates a stalled family cleanly
    async def q_stall(
        _host: str, _rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        await asyncio.sleep(10.0)
        raise AssertionError("Should have been cancelled by deadline")

    fast_cfg = DNSResolverConfig(
        query_timeout_seconds=0.05,
        total_lifetime_seconds=0.05,
        max_retries=0,
    )
    res = await DnspythonResolver(config=fast_cfg, query_fn=q_stall).resolve("app.example.com")
    assert res.a_status is DNSFamilyQueryStatus.ERROR
    assert res.aaaa_status is DNSFamilyQueryStatus.ERROR
    assert res.error_code == "timeout"

    # External asyncio.CancelledError must propagate (never swallowed as empty/error result)
    started = asyncio.Event()

    async def q_wait(
        _host: str, _rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        started.set()
        await asyncio.sleep(10.0)
        raise AssertionError("unreachable")

    task = asyncio.create_task(DnspythonResolver(query_fn=q_wait).resolve("app.example.com"))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.asyncio
async def test_cname_extraction_loops_depth_disagreement_and_owner_mismatch() -> None:
    # Valid multi-hop CNAME chain with exact owner_name and TTL preservation
    async def q_cname(host: str, rdtype: dns.rdatatype.RdataType, _t: float) -> dns.message.Message:
        cnames = [
            ("app.example.com.", dns.rdatatype.CNAME, 25, ["cdn.example.net."]),
            ("cdn.example.net.", dns.rdatatype.CNAME, 120, ["edge.example.net."]),
        ]
        if rdtype == dns.rdatatype.A:
            return _build_dns_message(
                host,
                rdtype,
                records=[*cnames, ("edge.example.net.", dns.rdatatype.A, 300, ["93.184.216.34"])],
            )
        return _build_dns_message(host, rdtype, records=cnames)

    res_ok = await DnspythonResolver(
        query_fn=q_cname, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_ok.a_status is DNSFamilyQueryStatus.OK
    assert res_ok.aaaa_status is DNSFamilyQueryStatus.NO_ANSWER
    assert [(h.alias, h.target, h.ttl) for h in res_ok.cname_hops] == [
        ("app.example.com", "cdn.example.net", 25),
        ("cdn.example.net", "edge.example.net", 120),
    ]
    assert res_ok.answers[0].owner_name == "edge.example.net"
    assert res_ok.answers[0].ttl == 300

    # CNAME loop -> ERROR
    async def q_loop(host: str, rdtype: dns.rdatatype.RdataType, _t: float) -> dns.message.Message:
        return _build_dns_message(
            host,
            rdtype,
            records=[
                ("app.example.com.", dns.rdatatype.CNAME, 30, ["b.example.com."]),
                ("b.example.com.", dns.rdatatype.CNAME, 30, ["app.example.com."]),
            ],
        )

    res_loop = await DnspythonResolver(
        query_fn=q_loop, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_loop.error_code == "cname_loop_detected"

    # CNAME discontinuity (extra unlinked CNAME) -> ERROR
    async def q_discont(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        return _build_dns_message(
            host,
            rdtype,
            records=[
                ("app.example.com.", dns.rdatatype.CNAME, 30, ["b.example.com."]),
                ("unrelated.example.com.", dns.rdatatype.CNAME, 30, ["c.example.com."]),
            ],
        )

    res_dis = await DnspythonResolver(
        query_fn=q_discont, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_dis.error_code == "cname_chain_discontinuous"

    # CNAME depth overflow (> 5 hops) -> ERROR
    async def q_deep(host: str, rdtype: dns.rdatatype.RdataType, _t: float) -> dns.message.Message:
        hops = [
            (
                "app.example.com." if i == 0 else f"h{i}.example.com.",
                dns.rdatatype.CNAME,
                30,
                [f"h{i + 1}.example.com."],
            )
            for i in range(6)
        ]
        return _build_dns_message(host, rdtype, records=hops)

    res_deep = await DnspythonResolver(
        query_fn=q_deep, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_deep.error_code == "cname_depth_exceeded"

    # A / AAAA CNAME chain disagreement -> ERROR cname_chain_mismatch
    async def q_disagree(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            return _build_dns_message(
                host,
                rdtype,
                records=[
                    ("app.example.com.", dns.rdatatype.CNAME, 30, ["a-edge.example.net."]),
                    ("a-edge.example.net.", dns.rdatatype.A, 30, ["93.184.216.34"]),
                ],
            )
        return _build_dns_message(
            host,
            rdtype,
            records=[
                ("app.example.com.", dns.rdatatype.CNAME, 30, ["v6-edge.example.net."]),
                (
                    "v6-edge.example.net.",
                    dns.rdatatype.AAAA,
                    30,
                    ["2606:2800:220:1:248:1893:25c8:1946"],
                ),
            ],
        )

    res_disagree = await DnspythonResolver(
        query_fn=q_disagree, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_disagree.a_status is DNSFamilyQueryStatus.ERROR
    assert res_disagree.aaaa_status is DNSFamilyQueryStatus.ERROR
    assert res_disagree.error_code == "cname_chain_mismatch"

    # Address RRset owner mismatch (owned by unrelated host) -> ERROR owner_mismatch
    async def q_owner_mismatch(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            return _build_dns_message(
                host,
                rdtype,
                records=[("other.example.com.", dns.rdatatype.A, 30, ["93.184.216.34"])],
            )
        return _build_dns_message(host, rdtype)

    res_om = await DnspythonResolver(
        query_fn=q_owner_mismatch, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_om.error_code == "owner_mismatch"

    # Malformed owner (wildcard) -> ERROR malformed_address_owner
    async def q_bad_owner(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            return _build_dns_message(
                host,
                rdtype,
                records=[("*.example.com.", dns.rdatatype.A, 30, ["93.184.216.34"])],
            )
        return _build_dns_message(host, rdtype)

    res_bo = await DnspythonResolver(
        query_fn=q_bad_owner, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_bo.error_code == "malformed_address_owner"


@pytest.mark.asyncio
async def test_ttl_zero_preservation_record_limits_and_malformed_response() -> None:
    # TTL zero preserved verbatim and rejected by pure domain policy
    async def q_ttl0(host: str, rdtype: dns.rdatatype.RdataType, _t: float) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            return _build_dns_message(
                host,
                rdtype,
                records=[("app.example.com.", dns.rdatatype.A, 0, ["93.184.216.34"])],
            )
        return _build_dns_message(host, rdtype)

    res_0 = await DnspythonResolver(
        query_fn=q_ttl0, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_0.answers[0].ttl == 0
    dom_0 = evaluate_dns_resolution(
        engagement_id=ENG_ID,
        target_id=TARGET_ID,
        authorized_hostname=res_0.requested_hostname,
        cname_hops=res_0.cname_hops,
        a_status=res_0.a_status,
        aaaa_status=res_0.aaaa_status,
        answers=res_0.answers,
        resolved_at=res_0.resolved_at,
        monotonic_resolved_at=res_0.monotonic_resolved_at,
        resolver_version=res_0.resolver_version,
    )
    assert dom_0.status is DNSValidationStatus.INVALID
    assert dom_0.reason_codes == (PolicyReasonCode.DNS_ZERO_TTL_PROHIBITED,)

    # Per-family record limit (>16 records) rejected before deduplication
    async def q_too_many(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            ips = [f"93.184.216.{i}" for i in range(1, 18)]
            return _build_dns_message(
                host,
                rdtype,
                records=[("app.example.com.", dns.rdatatype.A, 30, ips)],
            )
        return _build_dns_message(host, rdtype)

    res_many = await DnspythonResolver(
        query_fn=q_too_many, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_many.a_status is DNSFamilyQueryStatus.ERROR
    assert res_many.error_code == "record_limit_exceeded"

    # Malformed DNS packet error fails closed cleanly
    async def q_malformed(
        _host: str, _rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        raise dns.exception.FormError

    res_mal = await DnspythonResolver(
        query_fn=q_malformed, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_mal.a_status is DNSFamilyQueryStatus.ERROR
    assert res_mal.aaaa_status is DNSFamilyQueryStatus.ERROR
    assert res_mal.error_code == "malformed_response"


@pytest.mark.asyncio
async def test_truncated_dns_responses_always_fail_closed() -> None:
    # 1. Truncated NOERROR with empty answer section (must NOT become NO_ANSWER)
    async def q_tc_empty(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        msg = _build_dns_message(host, rdtype)
        msg.flags |= dns.flags.TC
        return msg

    res_empty = await DnspythonResolver(
        query_fn=q_tc_empty, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_empty.a_status is DNSFamilyQueryStatus.ERROR
    assert res_empty.aaaa_status is DNSFamilyQueryStatus.ERROR
    assert res_empty.error_code == "truncated_response"
    assert res_empty.answers == ()

    # 2. Truncated response with partial address records -> ERROR
    async def q_tc_addr(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            msg = _build_dns_message(
                host,
                rdtype,
                records=[("app.example.com.", dns.rdatatype.A, 30, ["93.184.216.34"])],
            )
            msg.flags |= dns.flags.TC
            return msg
        return _build_dns_message(host, rdtype)

    res_addr = await DnspythonResolver(
        query_fn=q_tc_addr, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_addr.a_status is DNSFamilyQueryStatus.ERROR
    assert res_addr.error_code == "truncated_response"
    assert res_addr.answers == ()

    # 3. Truncated response with partial CNAME records -> ERROR
    async def q_tc_cname(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        msg = _build_dns_message(
            host,
            rdtype,
            records=[("app.example.com.", dns.rdatatype.CNAME, 30, ["edge.example.net."])],
        )
        msg.flags |= dns.flags.TC
        return msg

    res_cname = await DnspythonResolver(
        query_fn=q_tc_cname, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_cname.a_status is DNSFamilyQueryStatus.ERROR
    assert res_cname.error_code == "truncated_response"


@pytest.mark.asyncio
async def test_unexpected_answer_rr_types_rejected_and_rrsig_permitted() -> None:
    # DNAME in A response, DNAME in AAAA response, A in AAAA, AAAA in A, mixed valid + DNAME
    cases: list[
        tuple[dns.rdatatype.RdataType, list[tuple[str, dns.rdatatype.RdataType, int, list[str]]]]
    ] = [
        (dns.rdatatype.A, [("app.example.com.", dns.rdatatype.DNAME, 30, ["other.example.net."])]),
        (
            dns.rdatatype.AAAA,
            [("app.example.com.", dns.rdatatype.DNAME, 30, ["other.example.net."])],
        ),
        (dns.rdatatype.AAAA, [("app.example.com.", dns.rdatatype.A, 30, ["93.184.216.34"])]),
        (
            dns.rdatatype.A,
            [
                (
                    "app.example.com.",
                    dns.rdatatype.AAAA,
                    30,
                    ["2606:2800:220:1:248:1893:25c8:1946"],
                )
            ],
        ),
        (
            dns.rdatatype.A,
            [
                ("app.example.com.", dns.rdatatype.A, 30, ["93.184.216.34"]),
                ("app.example.com.", dns.rdatatype.DNAME, 30, ["other.example.net."]),
            ],
        ),
    ]

    for bad_family, bad_records in cases:

        async def q_bad(
            host: str,
            rdtype: dns.rdatatype.RdataType,
            _t: float,
            *,
            bf: dns.rdatatype.RdataType = bad_family,
            br: list[tuple[str, dns.rdatatype.RdataType, int, list[str]]] = bad_records,
        ) -> dns.message.Message:
            if rdtype == bf:
                return _build_dns_message(host, rdtype, records=br)
            return _build_dns_message(host, rdtype)

        res = await DnspythonResolver(
            query_fn=q_bad, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
        ).resolve("app.example.com")
        assert res.error_code == "unexpected_record_type"
        assert res.answers == ()

    # Legitimate RRSIG accompanying A record is tolerated (without claiming DNSSEC validation)
    async def q_rrsig(host: str, rdtype: dns.rdatatype.RdataType, _t: float) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            return _build_dns_message(
                host,
                rdtype,
                records=[
                    ("app.example.com.", dns.rdatatype.A, 30, ["93.184.216.34"]),
                    (
                        "app.example.com.",
                        dns.rdatatype.RRSIG,
                        30,
                        ["A 13 3 30 20261231000000 20261201000000 12345 example.com. AAAA"],
                    ),
                ],
            )
        return _build_dns_message(host, rdtype)

    res_sig = await DnspythonResolver(
        query_fn=q_rrsig, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_sig.a_status is DNSFamilyQueryStatus.OK
    assert res_sig.aaaa_status is DNSFamilyQueryStatus.NO_ANSWER
    assert len(res_sig.answers) == 1


@pytest.mark.asyncio
async def test_asymmetric_cname_chains_rejected_in_both_family_orderings() -> None:
    # A OK (no CNAME) + AAAA NO_ANSWER (with CNAME) -> cname_chain_mismatch
    async def q_a_direct_aaaa_cname(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            return _build_dns_message(
                host,
                rdtype,
                records=[("app.example.com.", dns.rdatatype.A, 30, ["93.184.216.34"])],
            )
        return _build_dns_message(
            host,
            rdtype,
            records=[("app.example.com.", dns.rdatatype.CNAME, 30, ["other.example.net."])],
        )

    res1 = await DnspythonResolver(
        query_fn=q_a_direct_aaaa_cname, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res1.a_status is DNSFamilyQueryStatus.ERROR
    assert res1.aaaa_status is DNSFamilyQueryStatus.ERROR
    assert res1.error_code == "cname_chain_mismatch"

    # Reverse: AAAA OK (no CNAME) + A NO_ANSWER (with CNAME) -> cname_chain_mismatch
    async def q_aaaa_direct_a_cname(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.AAAA:
            return _build_dns_message(
                host,
                rdtype,
                records=[
                    (
                        "app.example.com.",
                        dns.rdatatype.AAAA,
                        30,
                        ["2606:2800:220:1:248:1893:25c8:1946"],
                    )
                ],
            )
        return _build_dns_message(
            host,
            rdtype,
            records=[("app.example.com.", dns.rdatatype.CNAME, 30, ["other.example.net."])],
        )

    res2 = await DnspythonResolver(
        query_fn=q_aaaa_direct_a_cname, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res2.a_status is DNSFamilyQueryStatus.ERROR
    assert res2.aaaa_status is DNSFamilyQueryStatus.ERROR
    assert res2.error_code == "cname_chain_mismatch"


@pytest.mark.asyncio
async def test_dnspython_resolve_call_boundary_and_no_resolver_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Mock actual dnspython Resolver.resolve() to verify FQDN, search=False, raise_on_no_answer
    calls: list[dict[str, object]] = []

    async def fake_resolve(
        self: dns.asyncresolver.Resolver,
        qname: str,
        rdtype: dns.rdatatype.RdataType,
        *,
        raise_on_no_answer: bool = True,
        lifetime: float | None = None,
        search: bool | None = None,
    ) -> dns.resolver.Answer:
        calls.append(
            {
                "qname": qname,
                "rdtype": rdtype,
                "raise_on_no_answer": raise_on_no_answer,
                "lifetime": lifetime,
                "search": search,
            }
        )
        if rdtype == dns.rdatatype.A:
            msg = _build_dns_message(
                qname,
                rdtype,
                records=[(qname, dns.rdatatype.A, 40, ["93.184.216.34"])],
            )
        else:
            msg = _build_dns_message(qname, rdtype)
        return dns.resolver.Answer(dns.name.from_text(qname), rdtype, dns.rdataclass.IN, msg)

    monkeypatch.setattr(dns.asyncresolver.Resolver, "resolve", fake_resolve)
    resolver = DnspythonResolver(
        config=DNSResolverConfig(nameservers=("127.0.0.53",)),
        now_fn=lambda: NOW,
        monotonic_fn=lambda: MONO,
    )
    res = await resolver.resolve("App.Example.COM")
    assert res.a_status is DNSFamilyQueryStatus.OK
    assert res.aaaa_status is DNSFamilyQueryStatus.NO_ANSWER
    assert len(calls) == 2
    for call in calls:
        assert call["qname"] == "app.example.com."
        assert call["search"] is False
        assert call["raise_on_no_answer"] is False
        assert isinstance(call["lifetime"], float)
        assert 0.0 < call["lifetime"] <= 2.0

    # 2. NoResolverConfiguration during system init fails closed without crashing
    def _raise_no_cfg(*_args: object, **_kwargs: object) -> object:
        raise dns.resolver.NoResolverConfiguration

    monkeypatch.setattr(dns.asyncresolver, "Resolver", _raise_no_cfg)
    unconfigured = DnspythonResolver(now_fn=lambda: NOW, monotonic_fn=lambda: MONO)
    assert unconfigured.configured_nameservers == ()
    res_fail = await unconfigured.resolve("app.example.com")
    assert res_fail.a_status is DNSFamilyQueryStatus.ERROR
    assert res_fail.aaaa_status is DNSFamilyQueryStatus.ERROR
    assert res_fail.error_code == "no_nameservers_configured"


@pytest.mark.asyncio
async def test_record_count_boundaries_16_per_family_32_total_and_duplicates() -> None:
    # Exactly 16 A + 16 AAAA = 32 combined records succeeds
    async def q_exact_32(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            ips = [f"93.184.216.{i}" for i in range(1, 17)]
            return _build_dns_message(host, rdtype, records=[("app.example.com.", rdtype, 30, ips)])
        ips6 = [f"2606:2800:220::{(i):x}" for i in range(1, 17)]
        return _build_dns_message(host, rdtype, records=[("app.example.com.", rdtype, 30, ips6)])

    res_32 = await DnspythonResolver(
        query_fn=q_exact_32, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_32.a_status is DNSFamilyQueryStatus.OK
    assert res_32.aaaa_status is DNSFamilyQueryStatus.OK
    assert len(res_32.answers) == 32

    # Duplicate RRsets pushing A count past 16 MUST fail closed before deduplication
    async def q_dup_overflow(
        host: str, rdtype: dns.rdatatype.RdataType, _t: float
    ) -> dns.message.Message:
        if rdtype == dns.rdatatype.A:
            msg = _build_dns_message(host, rdtype)
            for _ in range(17):
                msg.answer.append(
                    dns.rrset.from_text_list(
                        "app.example.com.",
                        30,
                        dns.rdataclass.IN,
                        dns.rdatatype.A,
                        ["93.184.216.34"],
                    )
                )
            return msg
        return _build_dns_message(host, rdtype)

    res_dup = await DnspythonResolver(
        query_fn=q_dup_overflow, now_fn=lambda: NOW, monotonic_fn=lambda: MONO
    ).resolve("app.example.com")
    assert res_dup.a_status is DNSFamilyQueryStatus.ERROR
    assert res_dup.error_code == "record_limit_exceeded"
