"""Deterministic, offline validation and canonicalization for target assets.

Important boundary:
- Performs syntax, structural, and canonical normalization ONLY.
- Never performs DNS resolution, HTTP requests, redirects, or network I/O.
- Does NOT evaluate scope authorization, private-network policy, or execution eligibility
  (those belong strictly to Phase 3B's deterministic engagement policy engine).

CIDR host-bit policy:
- Uses `ipaddress.ip_network(..., strict=True)` so inputs with non-zero host bits
  (e.g. `192.168.1.5/24`) are explicitly rejected rather than silently broadened.
- Unrestricted networks (`0.0.0.0/0`, `::/0`) and overly broad prefixes are rejected:
  IPv4 requires prefix length >= 16 (`/16`..`/32`);
  IPv6 requires prefix length >= 64 (`/64`..`/128`).
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit, urlunsplit

import idna

from app.core.exceptions import ValidationAppError
from app.domain.engagements import TargetType

MAX_TARGET_VALUE_LENGTH = 2048
MAX_HOSTNAME_LENGTH = 253
MAX_HOSTNAME_LABEL_LENGTH = 63

MIN_IPV4_CIDR_PREFIX = 16
MIN_IPV6_CIDR_PREFIX = 64

ALLOWED_URL_SCHEMES: frozenset[str] = frozenset({"http", "https"})

_ASCII_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX_LITERAL_LABEL_RE = re.compile(r"^0x[0-9a-f]+$")
_INVALID_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
# Strict URL path safety: reject encoded dots (%2e), slashes (%2f), backslashes (%5c),
# NUL bytes (%00), and encoded percent signs (%25) to prevent multi-layer encoding bypasses.
_FORBIDDEN_URL_PATH_ENCODINGS_RE = re.compile(r"%(?:2e|2f|5c|00|25)", re.IGNORECASE)
_PERCENT_HEX_RE = re.compile(r"%([0-9A-Fa-f]{2})")
# RFC 3986 Section 2.3 unreserved ASCII characters excluding '.' (0x2E is rejected above).
_RFC3986_UNRESERVED_DECODABLE_BYTES: frozenset[int] = frozenset(
    {
        *range(ord("A"), ord("Z") + 1),
        *range(ord("a"), ord("z") + 1),
        *range(ord("0"), ord("9") + 1),
        ord("-"),
        ord("_"),
        ord("~"),
    }
)
_FORBIDDEN_HOSTNAME_CHARS = frozenset("*:/?#@\\[]% ")
_DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})


def normalize_and_validate_url_path(raw_path: str) -> str:
    """Validate and normalize a URL path per RFC 3986 §2.3 & §6.2.2.2 without I/O.

    Enforces:
    - Leading '/' and no backslashes or repeated '//' separators.
    - Rejects malformed percent-encoding, '%25', '%2e', '%2f', '%5c', and '%00'.
    - Decodes percent-encoded RFC 3986 unreserved ASCII characters (A-Z, a-z, 0-9, -, _, ~).
    - Normalizes remaining percent-encoded hex digits to uppercase (preserving UTF-8 e.g. %C3%A9).
    - Rejects '.' and '..' dot-segments before and after normalization.
    """
    path = raw_path if raw_path else "/"
    if not path.startswith("/"):
        raise ValidationAppError("URL path must start with '/'.")
    if _INVALID_PERCENT_RE.search(path):
        raise ValidationAppError("URL path contains malformed percent-encoding.")
    if "\\" in path or "//" in path:
        raise ValidationAppError("URL path contains ambiguous or prohibited separators.")
    if _FORBIDDEN_URL_PATH_ENCODINGS_RE.search(path):
        raise ValidationAppError(
            "URL path contains prohibited encoded traversal, separator, or re-encoding sequences."
        )

    def _replace(match: re.Match[str]) -> str:
        hex_pair = match.group(1)
        byte_val = int(hex_pair, 16)
        if byte_val in _RFC3986_UNRESERVED_DECODABLE_BYTES:
            return chr(byte_val)
        return f"%{hex_pair.upper()}"

    normalized = _PERCENT_HEX_RE.sub(_replace, path)

    # Encode literal non-ASCII characters directly to uppercase UTF-8 percent-escapes
    # without applying NFC/NFD/NFKC/NFKD normalization. Reject surrogates / invalid UTF-8.
    if any(ord(ch) >= 0x80 for ch in normalized):
        parts: list[str] = []
        for ch in normalized:
            code = ord(ch)
            if code < 0x80:
                parts.append(ch)
            else:
                if 0xD800 <= code <= 0xDFFF:
                    raise ValidationAppError(
                        "URL path contains invalid Unicode surrogate code point."
                    )
                try:
                    utf8_bytes = ch.encode("utf-8", errors="strict")
                except UnicodeEncodeError as exc:
                    raise ValidationAppError(
                        "URL path contains invalid Unicode characters."
                    ) from exc
                parts.append("".join(f"%{b:02X}" for b in utf8_bytes))
        normalized = "".join(parts)

    if not normalized.startswith("/") or "\\" in normalized or "//" in normalized:
        raise ValidationAppError("Normalized URL path contains prohibited separators.")
    if any(seg in {".", ".."} for seg in normalized.split("/")):
        raise ValidationAppError("URL path must not contain dot-segment traversal ('.' or '..').")

    return normalized


def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES
        for ch in value
    )


def _has_control_or_whitespace(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or ord(ch) == 0x7F
        or ch.isspace()
        or unicodedata.category(ch) in _DISALLOWED_UNICODE_CATEGORIES
        for ch in value
    )


def canonicalize_hostname(raw: str) -> str:
    """Validate and canonicalize a DNS hostname using IDNA2008 / UTS #46 (non-transitional).

    Rejects empty values, wildcards, schemes, paths, ports, credentials, IP literals,
    invalid labels, malformed Punycode A-labels, disallowed Unicode code points,
    invisible format characters, and control characters without performing DNS resolution.
    """
    if _has_control_chars(raw):
        raise ValidationAppError("Hostname must not contain control or invisible characters.")
    cleaned = raw.strip(" ")
    if not cleaned:
        raise ValidationAppError("Hostname must not be empty.")
    if len(cleaned) > MAX_TARGET_VALUE_LENGTH:
        raise ValidationAppError("Hostname exceeds maximum allowed length.")
    if _has_control_or_whitespace(cleaned) or any(
        ch in _FORBIDDEN_HOSTNAME_CHARS for ch in cleaned
    ):
        raise ValidationAppError("Hostname contains forbidden characters.")

    # Reject empty/double trailing dots, strip a single canonical DNS root dot.
    if cleaned.endswith(".."):
        raise ValidationAppError("Hostname contains an empty label.")
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]
    if not cleaned or cleaned.startswith(".") or ".." in cleaned:
        raise ValidationAppError("Hostname contains an empty label.")

    # Reject raw IPv4/IPv6 addresses submitted as hostnames.
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        raise ValidationAppError("IP address literals must use target_type 'ip', not 'hostname'.")

    # Convert internationalized labels via IDNA2008 (UTS #46 non-transitional, STD3 rules).
    try:
        ascii_host = (
            idna.encode(
                cleaned,
                uts46=True,
                transitional=False,
                std3_rules=True,
            )
            .decode("ascii")
            .lower()
        )
    except (idna.IDNAError, UnicodeError) as exc:
        raise ValidationAppError("Hostname is not a valid IDNA2008 DNS name.") from exc

    if not ascii_host or len(ascii_host) > MAX_HOSTNAME_LENGTH:
        raise ValidationAppError("Hostname exceeds maximum DNS length (253 characters).")

    labels = ascii_host.split(".")
    if any(not label or len(label) > MAX_HOSTNAME_LABEL_LENGTH for label in labels):
        raise ValidationAppError("Hostname contains a label with invalid length.")

    # Reject all-numeric or hexadecimal-literal final label (avoids ambiguous IPv4 forms).
    if labels[-1].isdigit() or _HEX_LITERAL_LABEL_RE.match(labels[-1]):
        raise ValidationAppError(
            "Hostname must not have an all-numeric or hexadecimal top-level label."
        )

    for label in labels:
        if not _ASCII_HOSTNAME_LABEL_RE.match(label):
            raise ValidationAppError("Hostname contains an invalid DNS label.")

    return ascii_host


def canonicalize_ip(raw: str) -> str:
    """Validate and canonicalize an IPv4 or IPv6 literal address."""
    if _has_control_chars(raw):
        raise ValidationAppError("IP address must not contain control characters.")
    cleaned = raw.strip(" ")
    if not cleaned:
        raise ValidationAppError("IP address must not be empty.")
    if _has_control_or_whitespace(cleaned) or "%" in cleaned or "/" in cleaned:
        raise ValidationAppError("IP address contains invalid or ambiguous characters.")

    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValidationAppError("Value is not a valid IPv4 or IPv6 address.") from exc

    return addr.compressed


def canonicalize_cidr(raw: str) -> str:
    """Validate and canonicalize an IPv4 or IPv6 CIDR network.

    Enforces `strict=True` (rejecting non-zero host bits), rejects unrestricted
    networks (`0.0.0.0/0`, `::/0`), and bounds prefix lengths (`/16`+ IPv4, `/64`+ IPv6)
    without ever expanding addresses.
    """
    if _has_control_chars(raw):
        raise ValidationAppError("CIDR must not contain control characters.")
    cleaned = raw.strip(" ")
    if not cleaned:
        raise ValidationAppError("CIDR network must not be empty.")
    if _has_control_or_whitespace(cleaned) or "%" in cleaned or "/" not in cleaned:
        raise ValidationAppError("CIDR must include an explicit network address and prefix length.")

    parts = cleaned.split("/")
    if len(parts) != 2 or not parts[1].isdigit():
        raise ValidationAppError("CIDR prefix length must be a valid non-negative integer.")

    try:
        network = ipaddress.ip_network(cleaned, strict=True)
    except ValueError as exc:
        raise ValidationAppError(
            "Invalid CIDR network (check syntax and ensure no host bits are set)."
        ) from exc

    if network.prefixlen == 0:
        raise ValidationAppError("Unrestricted CIDR networks (0.0.0.0/0 or ::/0) are prohibited.")

    if isinstance(network, ipaddress.IPv4Network) and network.prefixlen < MIN_IPV4_CIDR_PREFIX:
        raise ValidationAppError(
            f"IPv4 CIDR prefix length must be between /{MIN_IPV4_CIDR_PREFIX} and /32."
        )
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen < MIN_IPV6_CIDR_PREFIX:
        raise ValidationAppError(
            f"IPv6 CIDR prefix length must be between /{MIN_IPV6_CIDR_PREFIX} and /128."
        )

    return network.compressed


def canonicalize_url(raw: str) -> str:
    """Validate and canonicalize an HTTP or HTTPS target URL without network I/O.

    Enforces explicit http/https scheme, valid hostname or IP authority, rejects
    embedded credentials, control characters, backslashes, fragments, and invalid ports,
    and strips default ports (`:80` for http, `:443` for https).
    """
    if _has_control_chars(raw):
        raise ValidationAppError("URL must not contain control characters.")
    cleaned = raw.strip(" ")
    if not cleaned:
        raise ValidationAppError("URL must not be empty.")
    if len(cleaned) > MAX_TARGET_VALUE_LENGTH:
        raise ValidationAppError("URL exceeds maximum allowed length.")
    if _has_control_or_whitespace(cleaned):
        raise ValidationAppError("URL must not contain whitespace or control characters.")
    if "\\" in cleaned:
        raise ValidationAppError("URL must not contain backslashes.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise ValidationAppError("URL syntax or authority is invalid.") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        raise ValidationAppError("URL scheme must be 'http' or 'https'.")

    if not parsed.netloc:
        raise ValidationAppError("URL must include a valid host authority.")
    if "\\" in parsed.netloc or "@" in parsed.netloc:
        raise ValidationAppError("URL must not contain backslashes or embedded credentials.")
    if parsed.username is not None or parsed.password is not None:
        raise ValidationAppError("URL must not contain embedded username or password credentials.")
    if parsed.fragment:
        raise ValidationAppError("URL must not include a client-side fragment (#...).")
    if cleaned.endswith("#"):
        raise ValidationAppError("URL must not include a client-side fragment (#...).")
    if _INVALID_PERCENT_RE.search(parsed.path) or _INVALID_PERCENT_RE.search(parsed.query):
        raise ValidationAppError("URL path or query contains malformed percent-encoding.")

    # Validate explicit port syntax (reject empty trailing colon `example.com:` or bad digits).
    host_raw, port = _parse_url_authority(parsed.netloc)
    canonical_host = _canonicalize_url_host(host_raw)

    default_port = 80 if scheme == "http" else 443
    if port is not None and port != default_port:
        canonical_netloc = f"{canonical_host}:{port}"
    else:
        canonical_netloc = canonical_host

    canonical_path = normalize_and_validate_url_path(parsed.path)
    reconstructed = urlunsplit((scheme, canonical_netloc, canonical_path, parsed.query, ""))
    if not parsed.query and "?" in cleaned:
        return f"{reconstructed}?"
    return reconstructed


def _parse_url_authority(netloc: str) -> tuple[str, int | None]:
    """Parse `host[:port]` strictly, handling bracketed IPv6 literals."""
    if netloc.startswith("["):
        close_idx = netloc.find("]")
        if close_idx == -1:
            raise ValidationAppError("URL contains an unclosed IPv6 host bracket.")
        host_part = netloc[: close_idx + 1]
        rest = netloc[close_idx + 1 :]
        if not rest:
            return host_part, None
        if not rest.startswith(":"):
            raise ValidationAppError("URL contains an invalid authority after IPv6 literal.")
        port_str = rest[1:]
        return host_part, _parse_port(port_str)

    if "]" in netloc:
        raise ValidationAppError("URL contains an unmatched closing bracket in authority.")

    colon_count = netloc.count(":")
    if colon_count == 0:
        return netloc, None
    if colon_count > 1:
        raise ValidationAppError("IPv6 URL hosts must be enclosed in square brackets.")

    host_part, port_str = netloc.split(":", 1)
    return host_part, _parse_port(port_str)


def _parse_port(port_str: str) -> int:
    if not port_str or not port_str.isdigit():
        raise ValidationAppError("URL port must be a valid integer between 1 and 65535.")
    if len(port_str) > 1 and port_str.startswith("0"):
        raise ValidationAppError("URL port must not have leading zeros.")
    port = int(port_str)
    if port < 1 or port > 65535:
        raise ValidationAppError("URL port must be between 1 and 65535.")
    return port


def _canonicalize_url_host(host_raw: str) -> str:
    if not host_raw:
        raise ValidationAppError("URL host must not be empty.")

    if host_raw.startswith("[") and host_raw.endswith("]"):
        inner = host_raw[1:-1]
        if "%" in inner:
            raise ValidationAppError("URL IPv6 host must not contain a zone identifier.")
        try:
            ipv6 = ipaddress.IPv6Address(inner)
        except ValueError as exc:
            raise ValidationAppError("URL contains an invalid IPv6 host literal.") from exc
        return f"[{ipv6.compressed}]"

    # Accept canonical IPv4 host literal
    try:
        ipv4 = ipaddress.IPv4Address(host_raw)
    except ValueError:
        pass
    else:
        return ipv4.compressed

    # Otherwise validate & canonicalize as DNS hostname (including IDNA)
    return canonicalize_hostname(host_raw)


def canonicalize_target_value(target_type: TargetType, raw_value: str) -> str:
    """Dispatch deterministic target canonicalization by `TargetType`."""
    if target_type is TargetType.HOSTNAME:
        return canonicalize_hostname(raw_value)
    if target_type is TargetType.IP:
        return canonicalize_ip(raw_value)
    if target_type is TargetType.CIDR:
        return canonicalize_cidr(raw_value)
    if target_type is TargetType.URL:
        return canonicalize_url(raw_value)
    raise ValidationAppError(f"Unsupported target_type: {target_type!r}")
