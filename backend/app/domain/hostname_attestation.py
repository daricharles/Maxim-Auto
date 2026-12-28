"""HTTPS hostname-scope attestation, Model B (ADR-020 §7.7, §26).

The engagement owner attests, with evidence and an expiry, that a pinned IP serves only the
hostnames listed. Nothing here verifies that claim: it is an *attested residual risk*, and the
product says so wherever the basis is shown (``NOTICE``). The evaluator is pure and deterministic:
it is required at prelaunch, and again at the fence with the content hash seen at prelaunch, so an
attestation that was revoked, expired, narrowed or replaced in between denies the launch.

Hostname targets over HTTPS are refused (``https_hostname_enforcement_unavailable``) unless this
attestation holds; ``TLS_INTERCEPT`` (Model A) is not implemented and stays refused.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime

NOTICE = "HTTPS hostname scope is not technically enforced; IP scope only"
MAX_HOSTNAMES = 16
MAX_EVIDENCE_LEN = 4000
MAX_VALIDITY_DAYS = 90

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class AttestationInvalid(ValueError):
    """The attestation cannot be stored; ``reason`` is a stable code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def normalize_hostname(raw: str) -> str:
    """A lowercase DNS name with no scheme, port, wildcard, IP literal or trailing dot."""
    name = raw.strip().lower()
    if not name or len(name) > 253 or name.endswith("."):
        raise AttestationInvalid("hostname_invalid")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise AttestationInvalid("hostname_is_ip_literal")
    labels = name.split(".")
    if len(labels) < 2 or not all(_LABEL.fullmatch(label) for label in labels):
        raise AttestationInvalid("hostname_invalid")
    return name


def normalize_pinned_ip(raw: str) -> str:
    """The pinned destination: one IPv4 literal (the only form the egress path pins)."""
    try:
        ip = ipaddress.ip_address(raw.strip())
    except ValueError as exc:
        raise AttestationInvalid("pinned_ip_invalid") from exc
    if ip.version != 4:
        raise AttestationInvalid("pinned_ip_not_ipv4")
    return str(ip)


def content_hash(
    *,
    engagement_id: str,
    pinned_ip: str,
    hostnames: tuple[str, ...],
    evidence: str,
    attested_by: str,
    valid_from: datetime,
    valid_until: datetime,
) -> str:
    """Digest of everything the attestation claims; any change yields a different value."""
    payload = {
        "engagement_id": engagement_id,
        "pinned_ip": pinned_ip,
        "hostnames": sorted(hostnames),
        "evidence": evidence,
        "attested_by": attested_by,
        "valid_from": valid_from.astimezone(UTC).isoformat(),
        "valid_until": valid_until.astimezone(UTC).isoformat(),
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


@dataclass(frozen=True, slots=True)
class AttestationFact:
    """One stored attestation as read now. ``revoked`` is whether it carries a revocation."""

    attestation_id: str
    engagement_id: str
    pinned_ip: str
    hostnames: tuple[str, ...]
    evidence_present: bool
    valid_from: datetime
    valid_until: datetime
    revoked: bool
    content_hash: str


@dataclass(frozen=True, slots=True)
class AttestationExpectation:
    """What the launch needs the attestation to cover (derived from the plan, never a tool)."""

    engagement_id: str
    pinned_ips: tuple[str, ...]
    hostnames: tuple[str, ...]
    bound_hash: str | None = None  # the hash seen at prelaunch; required at the fence


def attestation_reasons(
    fact: AttestationFact | None, expect: AttestationExpectation, *, now: datetime
) -> tuple[str, ...]:
    """Every reason the attestation does not hold. Empty means it holds. Fail closed."""
    if fact is None:
        return ("attestation_missing",)
    reasons: list[str] = []
    if fact.engagement_id != expect.engagement_id:
        reasons.append("attestation_engagement_mismatch")
    if not fact.evidence_present:
        reasons.append("attestation_evidence_missing")
    if fact.revoked:
        reasons.append("attestation_revoked")
    when = now.astimezone(UTC)
    if when < fact.valid_from.astimezone(UTC):
        reasons.append("attestation_not_yet_valid")
    if when >= fact.valid_until.astimezone(UTC):
        reasons.append("attestation_expired")
    if not expect.pinned_ips or any(ip != fact.pinned_ip for ip in expect.pinned_ips):
        reasons.append("attestation_ip_not_covered")
    if not expect.hostnames or not set(expect.hostnames) <= set(fact.hostnames):
        reasons.append("attestation_hostname_not_covered")
    if expect.bound_hash is not None and expect.bound_hash != fact.content_hash:
        reasons.append("attestation_changed")
    return tuple(reasons)
