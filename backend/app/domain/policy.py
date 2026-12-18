"""Deterministic engagement policy domain models, enums, and decision types (Phases 3B.1-3B.2).

Important boundary:
- Pure, immutable domain types with zero database, FastAPI, DNS, or network coupling.
- `PolicyOutcome.INDETERMINATE` NEVER authorizes execution; only `PolicyOutcome.ALLOW`
  may permit execution once full DNS pinning, immutable policy snapshots, and execution
  checkpoints are composed in Phases 3B.3-3B.5.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from app.domain.engagements import RedirectPolicy, TargetType

POLICY_ENGINE_VERSION = "3b.2"

__all__ = [
    "POLICY_ENGINE_VERSION",
    "PolicyCheckpoint",
    "PolicyDecision",
    "PolicyOutcome",
    "PolicyReasonCode",
    "RedirectPolicy",
    "ScopeExclusionRecord",
]


class PolicyOutcome(StrEnum):
    """Deterministic policy evaluation outcome (default-deny)."""

    ALLOW = "allow"
    DENY = "deny"
    INDETERMINATE = "indeterminate"


class PolicyCheckpoint(StrEnum):
    """Named authorization checkpoint identifiers for future orchestration stages."""

    ASSESSMENT_CREATE = "assessment_create"
    PRE_EXECUTION = "pre_execution"
    REDIRECT_HOP = "redirect_hop"


class PolicyReasonCode(StrEnum):
    """Stable, machine-readable reason codes for policy decisions."""

    ENGAGEMENT_NOT_FOUND = "ENGAGEMENT_NOT_FOUND"
    ENGAGEMENT_NOT_ACTIVE = "ENGAGEMENT_NOT_ACTIVE"
    AUTHORIZATION_MISSING = "AUTHORIZATION_MISSING"
    AUTHORIZATION_INCOMPLETE = "AUTHORIZATION_INCOMPLETE"
    AUTHORIZATION_NOT_YET_VALID = "AUTHORIZATION_NOT_YET_VALID"
    AUTHORIZATION_EXPIRED = "AUTHORIZATION_EXPIRED"
    AUTHORIZATION_REVOKED = "AUTHORIZATION_REVOKED"
    AUTHORIZATION_INVALID_DATES = "AUTHORIZATION_INVALID_DATES"
    TARGET_NOT_FOUND = "TARGET_NOT_FOUND"
    TARGET_OWNERSHIP_MISMATCH = "TARGET_OWNERSHIP_MISMATCH"
    TARGET_NOT_REGISTERED = "TARGET_NOT_REGISTERED"
    SCOPE_NOT_INCLUDED = "SCOPE_NOT_INCLUDED"
    SCOPE_MATCHED_OFFLINE = "SCOPE_MATCHED_OFFLINE"
    EXCLUSION_MATCHED = "EXCLUSION_MATCHED"
    DESTINATION_TIER1_PROHIBITED = "DESTINATION_TIER1_PROHIBITED"
    DESTINATION_PRIVATE_OPT_IN_REQUIRED = "DESTINATION_PRIVATE_OPT_IN_REQUIRED"
    DESTINATION_PRIVATE_OPT_IN_PERMITTED = "DESTINATION_PRIVATE_OPT_IN_PERMITTED"
    DESTINATION_PUBLIC_GLOBAL = "DESTINATION_PUBLIC_GLOBAL"
    DNS_VALIDATION_REQUIRED = "DNS_VALIDATION_REQUIRED"
    DNS_VALIDATED_PINNED = "DNS_VALIDATED_PINNED"
    DNS_RESOLUTION_FAILED = "DNS_RESOLUTION_FAILED"
    DNS_RESOLUTION_AMBIGUOUS = "DNS_RESOLUTION_AMBIGUOUS"
    DNS_EMPTY_RESPONSE = "DNS_EMPTY_RESPONSE"
    DNS_CNAME_INVALID = "DNS_CNAME_INVALID"
    DNS_CNAME_LOOP_DETECTED = "DNS_CNAME_LOOP_DETECTED"
    DNS_CNAME_DEPTH_EXCEEDED = "DNS_CNAME_DEPTH_EXCEEDED"
    DNS_TTL_INVALID = "DNS_TTL_INVALID"
    DNS_ZERO_TTL_PROHIBITED = "DNS_ZERO_TTL_PROHIBITED"
    DNS_MIXED_ADDRESS_TIERS_PROHIBITED = "DNS_MIXED_ADDRESS_TIERS_PROHIBITED"
    DNS_CONTEXT_MISMATCH = "DNS_CONTEXT_MISMATCH"
    DNS_PIN_EXPIRED = "DNS_PIN_EXPIRED"
    DNS_RECORD_TYPE_MISMATCH = "DNS_RECORD_TYPE_MISMATCH"
    CHECKPOINT_A_SNAPSHOT_MISSING = "CHECKPOINT_A_SNAPSHOT_MISSING"
    CHECKPOINT_A_SNAPSHOT_INVALID = "CHECKPOINT_A_SNAPSHOT_INVALID"
    CHECKPOINT_A_SNAPSHOT_STALE = "CHECKPOINT_A_SNAPSHOT_STALE"
    CHECKPOINT_TARGET_DRIFT = "CHECKPOINT_TARGET_DRIFT"
    CHECKPOINT_EXECUTION_DISABLED = "CHECKPOINT_EXECUTION_DISABLED"
    EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED = "EXECUTION_CHECKPOINTS_NOT_IMPLEMENTED"
    POLICY_INPUT_INVALID = "POLICY_INPUT_INVALID"
    POLICY_EVALUATION_ERROR = "POLICY_EVALUATION_ERROR"
    SCOPE_MATCHING_NOT_IMPLEMENTED = "SCOPE_MATCHING_NOT_IMPLEMENTED"


@dataclass(frozen=True, slots=True)
class ScopeExclusionRecord:
    """Persisted engagement-owned scope exclusion rule.

    Canonicalized offline via `target_canonicalizer`; `include_subdomains` is
    meaningful only when `exclusion_type is TargetType.HOSTNAME`.
    """

    id: str
    engagement_id: str
    exclusion_type: TargetType
    submitted_value: str
    canonical_value: str
    include_subdomains: bool
    description: str | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Immutable, deterministic policy evaluation decision."""

    decision_id: str
    outcome: PolicyOutcome
    engagement_id: str
    target_id: str | None
    assessment_id: str | None
    checkpoint: PolicyCheckpoint
    evaluated_at: datetime
    policy_version: str
    reason_codes: tuple[PolicyReasonCode, ...]
    explanation: str
    matched_authorization_ids: tuple[str, ...]
    retryable: bool
    scope_status: str | None = None
    address_tier: str | None = None
    address_category: str | None = None
    dns_verified: bool = False
    matcher_version: str | None = None
    classifier_version: str | None = None

    @property
    def allows_execution(self) -> bool:
        """Return True ONLY for an explicit ALLOW outcome (INDETERMINATE blocks execution)."""
        return self.outcome is PolicyOutcome.ALLOW
