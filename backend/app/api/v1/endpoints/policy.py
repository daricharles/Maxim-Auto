"""Authenticated API endpoints for engagement policy settings, revocation, exclusions,
and deterministic policy evaluation (Phase 3B.1).

Strictly read/manage/evaluate policy metadata only — does not perform DNS lookups,
HTTP requests, Docker execution, or assessment launching.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from app.api.deps import (
    get_authorization_service,
    get_engagement_policy_service,
    get_engagement_service,
    get_scope_exclusion_service,
    require_api_token,
)
from app.schemas.policy import (
    AuthorizationRevokeRead,
    EngagementLabFlagRead,
    EngagementLabFlagUpdate,
    EngagementPolicySettingsRead,
    EngagementPolicySettingsUpdate,
    PolicyDecisionRead,
    PolicyEvaluationRequest,
    ScopeExclusionCreate,
    ScopeExclusionListResponse,
    ScopeExclusionRead,
    ScopeExclusionUpdate,
)
from app.services.authorization_service import AuthorizationService
from app.services.engagement_policy.service import EngagementPolicyService
from app.services.engagement_service import EngagementService
from app.services.scope_exclusion_service import MAX_LIST_LIMIT, ScopeExclusionService

router = APIRouter(
    prefix="/engagements",
    tags=["policy"],
    dependencies=[Depends(require_api_token)],
)


# ---------------------------------------------------------------------------
# Engagement Policy Settings
# ---------------------------------------------------------------------------


@router.get(
    "/{engagement_id}/policy-settings",
    response_model=EngagementPolicySettingsRead,
    summary="Read engagement-level private-target and redirect policy settings",
)
async def get_engagement_policy_settings(
    engagement_id: UUID,
    service: EngagementService = Depends(get_engagement_service),
) -> EngagementPolicySettingsRead:
    record = await service.get_engagement(str(engagement_id))
    return EngagementPolicySettingsRead.from_domain(record)


@router.get(
    "/{engagement_id}/lab-flag",
    response_model=EngagementLabFlagRead,
    summary="Read the owner-set c0 lab flag (operator_attested_lab, unverified)",
)
async def get_engagement_lab_flag(
    engagement_id: UUID,
    service: EngagementService = Depends(get_engagement_service),
) -> EngagementLabFlagRead:
    return EngagementLabFlagRead.from_domain(await service.get_engagement(str(engagement_id)))


@router.put(
    "/{engagement_id}/lab-flag",
    response_model=EngagementLabFlagRead,
    summary="Set the owner-set c0 lab flag (draft engagements only; audited)",
)
async def set_engagement_lab_flag(
    engagement_id: UUID,
    payload: EngagementLabFlagUpdate,
    service: EngagementService = Depends(get_engagement_service),
) -> EngagementLabFlagRead:
    record = await service.set_lab_host_attested(
        str(engagement_id), value=payload.lab_host_attested
    )
    return EngagementLabFlagRead.from_domain(record)


@router.patch(
    "/{engagement_id}/policy-settings",
    response_model=EngagementPolicySettingsRead,
    summary="Update engagement-level private-target and redirect policy settings",
)
async def update_engagement_policy_settings(
    engagement_id: UUID,
    payload: EngagementPolicySettingsUpdate,
    service: EngagementService = Depends(get_engagement_service),
) -> EngagementPolicySettingsRead:
    fields = payload.model_fields_set
    record = await service.update_policy_settings(
        str(engagement_id),
        allow_private_targets=payload.allow_private_targets,
        allow_private_targets_provided="allow_private_targets" in fields,
        redirect_policy=payload.redirect_policy,
        redirect_policy_provided="redirect_policy" in fields,
    )
    return EngagementPolicySettingsRead.from_domain(record)


# ---------------------------------------------------------------------------
# Explicit Authorization Revocation
# ---------------------------------------------------------------------------


@router.post(
    "/{engagement_id}/authorizations/{authorization_id}/revoke",
    response_model=AuthorizationRevokeRead,
    summary="Explicitly and permanently revoke an engagement authorization record",
)
async def revoke_authorization(
    engagement_id: UUID,
    authorization_id: UUID,
    service: AuthorizationService = Depends(get_authorization_service),
) -> AuthorizationRevokeRead:
    record = await service.revoke_authorization(str(engagement_id), str(authorization_id))
    return AuthorizationRevokeRead.from_domain(record)


# ---------------------------------------------------------------------------
# Engagement-Owned Scope Exclusions
# ---------------------------------------------------------------------------


@router.post(
    "/{engagement_id}/exclusions",
    response_model=ScopeExclusionRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a canonicalized scope exclusion under an engagement",
)
async def create_scope_exclusion(
    engagement_id: UUID,
    payload: ScopeExclusionCreate,
    service: ScopeExclusionService = Depends(get_scope_exclusion_service),
) -> ScopeExclusionRead:
    record = await service.create_exclusion(
        engagement_id=str(engagement_id),
        exclusion_type=payload.exclusion_type,
        value=payload.value,
        include_subdomains=payload.include_subdomains,
        description=payload.description,
    )
    return ScopeExclusionRead.from_domain(record)


@router.get(
    "/{engagement_id}/exclusions",
    response_model=ScopeExclusionListResponse,
    summary="List scope exclusions owned by an engagement",
)
async def list_scope_exclusions(
    engagement_id: UUID,
    limit: int = Query(default=50, ge=1, le=MAX_LIST_LIMIT),
    offset: int = Query(default=0, ge=0),
    service: ScopeExclusionService = Depends(get_scope_exclusion_service),
) -> ScopeExclusionListResponse:
    records, total = await service.list_exclusions(
        str(engagement_id),
        limit=limit,
        offset=offset,
    )
    return ScopeExclusionListResponse(
        items=[ScopeExclusionRead.from_domain(record) for record in records],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{engagement_id}/exclusions/{exclusion_id}",
    response_model=ScopeExclusionRead,
    summary="Get a single scope exclusion within its owning engagement",
)
async def get_scope_exclusion(
    engagement_id: UUID,
    exclusion_id: UUID,
    service: ScopeExclusionService = Depends(get_scope_exclusion_service),
) -> ScopeExclusionRead:
    record = await service.get_exclusion(str(engagement_id), str(exclusion_id))
    return ScopeExclusionRead.from_domain(record)


@router.patch(
    "/{engagement_id}/exclusions/{exclusion_id}",
    response_model=ScopeExclusionRead,
    summary="Update scope exclusion description (canonical value and type remain immutable)",
)
async def update_scope_exclusion(
    engagement_id: UUID,
    exclusion_id: UUID,
    payload: ScopeExclusionUpdate,
    service: ScopeExclusionService = Depends(get_scope_exclusion_service),
) -> ScopeExclusionRead:
    fields = payload.model_fields_set
    record = await service.update_exclusion(
        str(engagement_id),
        str(exclusion_id),
        description=payload.description,
        description_provided="description" in fields,
    )
    return ScopeExclusionRead.from_domain(record)


# ---------------------------------------------------------------------------
# Deterministic Policy Context Evaluation
# ---------------------------------------------------------------------------


@router.post(
    "/{engagement_id}/policy/evaluate",
    response_model=PolicyDecisionRead,
    summary="Evaluate Phase 3B.1 engagement, target ownership, and authorization prerequisites",
)
async def evaluate_engagement_policy(
    engagement_id: UUID,
    payload: PolicyEvaluationRequest,
    service: EngagementPolicyService = Depends(get_engagement_policy_service),
) -> PolicyDecisionRead:
    decision = await service.evaluate_engagement_policy(
        engagement_id=str(engagement_id),
        target_id=str(payload.target_id) if payload.target_id is not None else None,
        checkpoint=payload.checkpoint,
        require_target=payload.require_target,
    )
    return PolicyDecisionRead.from_domain(decision)
