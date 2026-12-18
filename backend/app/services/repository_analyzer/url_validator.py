"""Strict Git repository URL canonicalization and SSRF/DNS/redirect validation (Milestone 1).

Security invariants:
- Strictly allows `https://` Git repository URLs only.
- Rejects `file://`, `http://`, `ssh://`, `git://`, `ftp://`, `ext::`, embedded
  credentials, query strings, fragments, control characters, path traversal (`..`),
  and non-standard ports (only 443 allowed).
- Resolves hostnames via the bounded `AsyncDNSClient` and validates EVERY resolved
  IPv4/IPv6 address through `classify_ip_address()`, requiring `TIER_3_PUBLIC_GLOBAL`.
  Rejects loopback, private RFC 1918, ULA, CGNAT, link-local, cloud metadata,
  multicast, and reserved destinations.
- Rejects direct IP literals in repository URLs to prevent bypass of TLS/host checks
  and enforces redirect target validation (bounded hops, re-validating every redirect
  URL and its resolved IPs).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from app.core.exceptions import ValidationAppError
from app.domain.address_policy import AddressPolicyTier, classify_ip_address
from app.domain.dns_policy import DNSFamilyQueryStatus
from app.domain.target_canonicalizer import canonicalize_hostname
from app.domain.tools import MAX_REF_LEN, MAX_REPO_URL_LEN
from app.services.engagement_policy.dns_resolver import AsyncDNSClient

_SAFE_PATH_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,160}$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,128}$")
_MAX_REDIRECT_HOPS = 3


@dataclass(frozen=True, slots=True)
class ValidatedRepositoryUrl:
    """Canonicalized, validated HTTPS Git repository URL and resolved public IPs."""

    original_url: str
    canonical_url: str
    clone_url: str
    host: str
    owner: str
    repo_name: str
    resolved_ips: tuple[str, ...] = ()


def validate_requested_ref(ref: str | None) -> str | None:
    """Validate an optional Git branch/tag ref safely against argument injection."""
    if ref is None:
        return None
    if not isinstance(ref, str):
        raise ValidationAppError("requested_ref must be a string.")
    cleaned = ref.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_REF_LEN:
        raise ValidationAppError(f"requested_ref exceeds {MAX_REF_LEN} characters.")
    if cleaned.startswith("-") or ".." in cleaned or "\\" in cleaned or "~" in cleaned:
        raise ValidationAppError("requested_ref contains prohibited characters or flag syntax.")
    if not _SAFE_REF_RE.match(cleaned):
        raise ValidationAppError("requested_ref contains unsupported characters.")
    return cleaned


def canonicalize_repository_url(raw_url: str) -> ValidatedRepositoryUrl:
    """Purely parse, validate, and canonicalize an HTTPS Git repository URL (no network)."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValidationAppError("Repository URL must be a non-empty string.")
    cleaned = raw_url.strip()
    if len(cleaned) > MAX_REPO_URL_LEN:
        raise ValidationAppError(f"Repository URL exceeds {MAX_REPO_URL_LEN} characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise ValidationAppError(
            "Repository URL must not contain whitespace or control characters."
        )
    if "\\" in cleaned:
        raise ValidationAppError("Repository URL must not contain backslashes.")
    if cleaned.lower().startswith("ext::") or "::" in cleaned.split("/", 1)[0]:
        raise ValidationAppError("Unsupported Git transport syntax.")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme != "https":
        raise ValidationAppError(
            f"Unsupported repository protocol '{scheme or 'unknown'}'. "
            "Only HTTPS repository URLs are permitted."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValidationAppError("Repository URL must not embed credentials.")
    if parsed.query or parsed.fragment:
        raise ValidationAppError("Repository URL must not contain query parameters or fragments.")
    if parsed.port is not None and parsed.port != 443:
        raise ValidationAppError("Repository URL must use standard HTTPS port 443.")

    raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_host:
        raise ValidationAppError("Repository URL is missing a hostname.")

    # Reject raw IP literals (including loopback, private, metadata, IPv6 brackets)
    try:
        ipaddress.ip_address(raw_host)
    except ValueError:
        pass
    else:
        raise ValidationAppError(
            "Direct IP address URLs are not permitted for repository imports; "
            "use an HTTPS hostname."
        )

    if raw_host in {"localhost", "localhost.localdomain"} or raw_host.endswith(".localhost"):
        raise ValidationAppError("Loopback repository hostnames are prohibited.")

    host = canonicalize_hostname(raw_host)

    # Validate path segments: require at least /<owner>/<repo> (or nested group/owner/repo)
    raw_path = parsed.path
    if "//" in raw_path or "/." in raw_path or ".." in raw_path:
        raise ValidationAppError("Repository URL path contains unsafe segments.")
    segments = [seg for seg in raw_path.split("/") if seg]
    if len(segments) < 2 or len(segments) > 6:
        raise ValidationAppError(
            "Repository URL must specify an owner/namespace and repository name "
            "(e.g., https://github.com/owner/repo)."
        )
    for seg in segments:
        if seg in {".", ".."} or not _SAFE_PATH_SEGMENT_RE.match(seg):
            raise ValidationAppError(f"Repository URL contains invalid path segment: {seg!r}.")

    repo_seg = segments[-1]
    if repo_seg.lower().endswith(".git"):
        repo_name = repo_seg[:-4]
        if not repo_name or not _SAFE_PATH_SEGMENT_RE.match(repo_name):
            raise ValidationAppError("Repository name before '.git' is invalid.")
    else:
        repo_name = repo_seg

    owner = "/".join(segments[:-1])
    canonical_path = f"/{owner}/{repo_name}"
    canonical_url = f"https://{host}{canonical_path}"
    clone_url = f"{canonical_url}.git"

    return ValidatedRepositoryUrl(
        original_url=cleaned,
        canonical_url=canonical_url,
        clone_url=clone_url,
        host=host,
        owner=owner,
        repo_name=repo_name,
    )


RedirectProbeFn = Callable[[str], Awaitable[tuple[int, str | None]]]


class RepositoryUrlValidator:
    """Validates repository URLs with DNS classification and bounded redirect verification."""

    def __init__(
        self,
        *,
        dns_client: AsyncDNSClient,
        redirect_probe: RedirectProbeFn | None = None,
    ) -> None:
        self._dns_client = dns_client
        self._redirect_probe = redirect_probe

    async def validate_for_clone(self, raw_url: str) -> ValidatedRepositoryUrl:
        """Canonicalize URL, resolve and validate public IPs, and check redirects safely."""
        current = canonicalize_repository_url(raw_url)
        ips = await self._resolve_and_verify_public_ips(current.host)
        validated = ValidatedRepositoryUrl(
            original_url=current.original_url,
            canonical_url=current.canonical_url,
            clone_url=current.clone_url,
            host=current.host,
            owner=current.owner,
            repo_name=current.repo_name,
            resolved_ips=ips,
        )

        if self._redirect_probe is not None:
            validated = await self._verify_redirects(validated)

        return validated

    async def _resolve_and_verify_public_ips(self, host: str) -> tuple[str, ...]:
        raw = await self._dns_client.resolve(host)
        if (
            raw.a_status is DNSFamilyQueryStatus.ERROR
            and raw.aaaa_status is DNSFamilyQueryStatus.ERROR
        ):
            raise ValidationAppError(f"DNS resolution failed for repository host '{host}'.")

        collected: list[str] = []
        for ans in raw.answers:
            classification = classify_ip_address(ans.ip)
            if classification.tier is not AddressPolicyTier.TIER_3_PUBLIC_GLOBAL:
                raise ValidationAppError(
                    f"Repository host '{host}' resolved to prohibited non-public address "
                    f"({classification.category.value})."
                )
            if classification.normalized_address not in collected:
                collected.append(classification.normalized_address)

        if not collected:
            raise ValidationAppError(
                f"Repository host '{host}' did not resolve to any public IP address."
            )
        return tuple(collected)

    async def _verify_redirects(
        self,
        initial: ValidatedRepositoryUrl,
    ) -> ValidatedRepositoryUrl:
        if self._redirect_probe is None:
            return initial
        current = initial
        for _ in range(_MAX_REDIRECT_HOPS):
            status_code, location = await self._redirect_probe(current.clone_url)
            if status_code not in {301, 302, 303, 307, 308}:
                return current
            if not location or not location.strip():
                raise ValidationAppError("Repository server returned redirect without Location.")
            target_url = urljoin(current.clone_url, location.strip())
            next_parsed = canonicalize_repository_url(target_url)
            next_ips = await self._resolve_and_verify_public_ips(next_parsed.host)
            current = ValidatedRepositoryUrl(
                original_url=initial.original_url,
                canonical_url=next_parsed.canonical_url,
                clone_url=next_parsed.clone_url,
                host=next_parsed.host,
                owner=next_parsed.owner,
                repo_name=next_parsed.repo_name,
                resolved_ips=next_ips,
            )
        raise ValidationAppError(
            f"Repository URL exceeded maximum redirect limit ({_MAX_REDIRECT_HOPS})."
        )
