"""Unit tests for deterministic offline target validation and canonicalization (Phase 3A.1)."""

from __future__ import annotations

import pytest

from app.core.exceptions import ValidationAppError
from app.domain.engagements import TargetType
from app.domain.target_canonicalizer import (
    canonicalize_cidr,
    canonicalize_hostname,
    canonicalize_ip,
    canonicalize_target_value,
    canonicalize_url,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM", "example.com"),
        ("  sub.domain-1.example.org.  ", "sub.domain-1.example.org"),
        ("bücher.example", "xn--bcher-kva.example"),
        ("XN--BCHER-KVA.EXAMPLE", "xn--bcher-kva.example"),
        ("MÜNCHEN.de.", "xn--mnchen-3ya.de"),
        ("café.example", "xn--caf-dma.example"),
        ("xn--caf-dma.example", "xn--caf-dma.example"),
        ("straße.de", "xn--strae-oqa.de"),
        ("XN--STRAE-OQA.DE", "xn--strae-oqa.de"),
        ("βόλος.com", "xn--nxasmm1c.com"),
        ("xn--nxasmm1c.com", "xn--nxasmm1c.com"),
        ("localhost", "localhost"),
        ("a.b.c", "a.b.c"),
    ],
)
def test_valid_hostnames_canonicalize_deterministically(raw: str, expected: str) -> None:
    assert canonicalize_hostname(raw) == expected
    assert canonicalize_target_value(TargetType.HOSTNAME, raw) == expected


def test_idna_punycode_round_trip_matches_unicode_canonical_form() -> None:
    unicode_canonical = canonicalize_hostname("Bücher.Example.")
    punycode_canonical = canonicalize_hostname("XN--BCHER-KVA.example")
    assert unicode_canonical == "xn--bcher-kva.example"
    assert punycode_canonical == unicode_canonical
    assert canonicalize_hostname(unicode_canonical) == unicode_canonical

    assert canonicalize_hostname("straße.de") == canonicalize_hostname("xn--strae-oqa.de")
    assert canonicalize_hostname("βόλος.com") == canonicalize_hostname("xn--nxasmm1c.com")


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        ".",
        "..",
        ".example.com",
        "example..com",
        "example.com..",
        "*.example.com",
        "sub.*.example.com",
        "-bad.example.com",
        "bad-.example.com",
        "bad_underscore.example.com",
        "http://example.com",
        "example.com/path",
        "example.com:443",
        "user@example.com",
        "example com",
        "example.com\n",
        "192.168.1.1",
        "2001:db8::1",
        "host.123",
        "0x7f000001",
        "0x7f.0x0.0x0.0x1",
        "xn--a.example",
        "xn--0.example",
        "xn--999999999999.example",
        "xn--.example",
        "ab--cd.example",
        "ex\u200bample.com",
        "ex\u200cample.com",
        "ex\u200dample.com",
        "😀.example",
        "sub.🚀.example",
        "hello⚡.example",
        "bad\ufffd.example",
        "bad\u0080.example",
        f"{'a' * 64}.example.com",
        f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 63}.com",
    ],
)
def test_invalid_hostnames_are_rejected(raw: str) -> None:
    with pytest.raises(ValidationAppError):
        canonicalize_hostname(raw)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("192.0.2.10", "192.0.2.10"),
        ("  10.20.30.40 ", "10.20.30.40"),
        ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("::1", "::1"),
    ],
)
def test_valid_ips_canonicalize(raw: str, expected: str) -> None:
    assert canonicalize_ip(raw) == expected
    assert canonicalize_target_value(TargetType.IP, raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "999.1.1.1",
        "192.0.2.01",
        "192.0.2.1/24",
        "fe80::1%eth0",
        "example.com",
        "192.0.2.1\n",
    ],
)
def test_invalid_ips_are_rejected(raw: str) -> None:
    with pytest.raises(ValidationAppError):
        canonicalize_ip(raw)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("192.0.2.0/24", "192.0.2.0/24"),
        ("  198.51.100.0/24  ", "198.51.100.0/24"),
        ("10.10.0.0/16", "10.10.0.0/16"),
        ("192.0.2.5/32", "192.0.2.5/32"),
        ("2001:0db8:0000:0000::/64", "2001:db8::/64"),
        ("2001:0db8::1/128", "2001:db8::1/128"),
    ],
)
def test_valid_cidrs_canonicalize(raw: str, expected: str) -> None:
    assert canonicalize_cidr(raw) == expected
    assert canonicalize_target_value(TargetType.CIDR, raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "192.0.2.0",  # missing prefix
        "192.0.2.5/24",  # host bits set (strict=True rejects ambiguity)
        "2001:db8::1/64",  # host bits set
        "0.0.0.0/0",  # unrestricted IPv4
        "::/0",  # unrestricted IPv6
        "10.0.0.0/8",  # broader than IPv4 /16 floor
        "10.0.0.0/15",  # broader than IPv4 /16 floor
        "2001:db8::/48",  # broader than IPv6 /64 floor
        "2001:db8::/63",  # broader than IPv6 /64 floor
        "192.0.2.0/33",  # invalid prefix
        "192.0.2.0/-1",  # negative prefix
        "192.0.2.0/abc",  # non-numeric prefix
        "fe80::%eth0/64",  # zone ID
    ],
)
def test_invalid_or_overbroad_cidrs_are_rejected(raw: str) -> None:
    with pytest.raises(ValidationAppError):
        canonicalize_cidr(raw)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTP://Example.COM:80", "http://example.com/"),
        ("https://EXAMPLE.COM:443/api/v1?x=1", "https://example.com/api/v1?x=1"),
        ("https://example.com:8443/login", "https://example.com:8443/login"),
        ("http://example.com:8080", "http://example.com:8080/"),
        ("http://example.com:443/cross-port", "http://example.com:443/cross-port"),
        ("https://example.com:80/cross-port", "https://example.com:80/cross-port"),
        ("https://example.com/api/", "https://example.com/api/"),
        ("https://example.com/api", "https://example.com/api"),
        ("https://example.com/path", "https://example.com/path"),
        ("https://example.com/path?", "https://example.com/path?"),
        ("https://example.com/path/?", "https://example.com/path/?"),
        ("https://example.com?", "https://example.com/?"),
        ("https://example.com/path?x=1&y=2", "https://example.com/path?x=1&y=2"),
        ("https://example.com?x=1&y=2", "https://example.com/?x=1&y=2"),
        (
            "https://example.com/a%20b/c%2Fd?q=1%2B2&k=v",
            "https://example.com/a%20b/c%2Fd?q=1%2B2&k=v",
        ),
        ("https://example.com/a%3Fb", "https://example.com/a%3Fb"),
        ("https://bücher.example:443/search", "https://xn--bcher-kva.example/search"),
        ("https://straße.de:443/info", "https://xn--strae-oqa.de/info"),
        ("http://192.0.2.10:80/health", "http://192.0.2.10/health"),
        ("http://192.0.2.10:8080/api/?a=1", "http://192.0.2.10:8080/api/?a=1"),
        ("https://[2001:db8::1]:8443/", "https://[2001:db8::1]:8443/"),
        ("https://[2001:db8::1]:8443/path?", "https://[2001:db8::1]:8443/path?"),
        ("http://[::1]/", "http://[::1]/"),
        ("http://[::1]?", "http://[::1]/?"),
        ("http://[::1]:80/test", "http://[::1]/test"),
        ("https://[2001:db8::1]/path?x=1", "https://[2001:db8::1]/path?x=1"),
        ("https://[2001:0db8::1]:443/status", "https://[2001:db8::1]/status"),
        ("https://[2001:0db8::1]:8443/status", "https://[2001:db8::1]:8443/status"),
        ("https://[2001:db8::1]", "https://[2001:db8::1]/"),
    ],
)
def test_valid_urls_canonicalize_and_strip_default_ports(raw: str, expected: str) -> None:
    assert canonicalize_url(raw) == expected
    assert canonicalize_target_value(TargetType.URL, raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "example.com",
        "http:example.com",
        "https://user:pass@example.com/",
        "https://user@example.com/",
        "https://example.com:/path",
        "https://example.com:0/path",
        "https://example.com:65536/path",
        "https://example.com:080/path",
        "https://example.com:abc/path",
        "https://example.com/path#fragment",
        "https://example.com/path#",
        "https://exa mple.com/",
        "https://example.com/\r\nX-Injected: 1",
        "https://evil\\@example.com/",
        "https://example.com/a\\b",
        "https://example.com/%ZZ",
        "https://example.com/%2",
        "https://example.com/path?q=%G1",
        "http://0x7f000001/",
        "http://0x7f.0x0.0x0.0x1/",
        "https://*.example.com/",
        "https://2001:db8::1/",
        "https://[fe80::1%eth0]/",
        "https://[not-ipv6]/",
        "https://[2001:db8::1]:/",
        "https://[2001:db8::1]extra/",
    ],
)
def test_invalid_urls_are_rejected(raw: str) -> None:
    with pytest.raises(ValidationAppError):
        canonicalize_url(raw)
