"""Strict Pydantic schemas for policy settings, revocation, exclusions, and evaluation."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.domain.engagements import (
    AuthorizationRecord,
    EngagementRecord,
    RedirectPolicy,
    TargetType,
)
from app.domain.policy import (
    PolicyCheckpoint,
    PolicyDecision,
    PolicyOutcome,
    PolicyReasonCode,
    ScopeExclusionRecord,
)

# ---------------------------------------------------------------------------
# Engagement Policy Settings
# ---------------------------------------------------------------------------


class EngagementPolicySettingsRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    allow_private_targets: bool
    redirect_policy: RedirectPolicy
    updated_at: datetime

    @classmethod
    def from_domain(cls, record: EngagementRecord) -> EngagementPolicySettingsRead:
        return cls(
            engagement_id=record.id,
            allow_private_targets=record.allow_private_targets,
            redirect_policy=record.redirect_policy,
            updated_at=record.updated_at,
        )


class EngagementPolicySettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allow_private_targets: bool | None = None
    redirect_policy: RedirectPolicy | None = None


class EngagementLabFlagRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engagement_id: str
    lab_host_attested: bool
    host_boundary: str = "operator_attested_lab (unverified)"
    updated_at: datetime

    @classmethod
    def from_domain(cls, record: EngagementRecord) -> EngagementLabFlagRead:
        return cls(
            engagement_id=record.id,
            lab_host_attested=record.lab_host_attested,
            updated_at=record.updated_at,
        )


class EngagementLabFlagUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    lab_host_attested: bool


# ---------------------------------------------------------------------------
# Authorization Revocation
# ---------------------------------------------------------------------------


class AuthorizationRevokeRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    engagement_id: str
    revoked_at: datetime
    updated_at: datetime

    @classmethod
    def from_domain(cls, record: AuthorizationRecord) -> AuthorizationRevokeRead:
        if record.revoked_at is None:
            raise ValueError("Authorization record has not been revoked.")
        return cls(
            id=record.id,
            engagement_id=record.engagement_id,
            revoked_at=record.revoked_at,
            updated_at=record.updated_at,
        )


# ---------------------------------------------------------------------------
# Scope Exclusions
# ---------------------------------------------------------------------------


class ScopeExclusionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exclusion_type: TargetType
    value: str = Field(min_length=1, max_length=2048)
    include_subdomains: bool = False
    description: str | None = Field(default=None, max_length=2000)


class ScopeExclusionUpdate(BaseModel):
    """Metadata update for an existing exclusion (`exclusion_type`, `canonical_value`, and
    `include_subdomains` remain immutable after creation)."""

    model_config = ConfigDict(extra="forbid")

    description: str | None = Field(default=None, max_length=2000)


class ScopeExclusionRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    engagement_id: str
    exclusion_type: TargetType
    submitted_value: str
    canonical_value: str
    include_subdomains: bool
    description: str | None = None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_domain(cls, record: ScopeExclusionRecord) -> ScopeExclusionRead:
        return cls(
            id=record.id,
            engagement_id=record.engagement_id,
            exclusion_type=record.exclusion_type,
            submitted_value=record.submitted_value,
            canonical_value=record.canonical_value,
            include_subdomains=record.include_subdomains,
            description=record.description,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )


class ScopeExclusionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ScopeExclusionRead]
    total: int
    limit: int
    offset: int


# ---------------------------------------------------------------------------
# Deterministic Policy Evaluation
# ---------------------------------------------------------------------------


class PolicyEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: UUID | None = None
    checkpoint: PolicyCheckpoint = PolicyCheckpoint.ASSESSMENT_CREATE
    require_target: bool = True


class PolicyDecisionRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision_id: str
    outcome: PolicyOutcome
    allows_execution: bool
    engagement_id: str
    target_id: str | None = None
    assessment_id: str | None = None
    checkpoint: PolicyCheckpoint
    evaluated_at: datetime
    policy_version: str
    reason_codes: list[PolicyReasonCode]
    explanation: str
    matched_authorization_ids: list[str]
    retryable: bool
    scope_status: str | None = None
    address_tier: str | None = None
    address_category: str | None = None
    dns_verified: bool = False
    matcher_version: str | None = None
    classifier_version: str | None = None

    @classmethod
    def from_domain(cls, decision: PolicyDecision) -> PolicyDecisionRead:
        return cls(
            decision_id=decision.decision_id,
            outcome=decision.outcome,
            allows_execution=decision.allows_execution,
            engagement_id=decision.engagement_id,
            target_id=decision.target_id,
            assessment_id=decision.assessment_id,
            checkpoint=decision.checkpoint,
            evaluated_at=decision.evaluated_at,
            policy_version=decision.policy_version,
            reason_codes=list(decision.reason_codes),
            explanation=decision.explanation,
            matched_authorization_ids=list(decision.matched_authorization_ids),
            retryable=decision.retryable,
            scope_status=decision.scope_status,
            address_tier=decision.address_tier,
            address_category=decision.address_category,
            dns_verified=decision.dns_verified,
            matcher_version=decision.matcher_version,
            classifier_version=decision.classifier_version,
        )
