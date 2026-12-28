"""Authenticated API endpoints for engagements, targets, and authorization records.

Thin HTTP layer delegating all domain validation, canonicalization, ownership
checks, and atomic audit logging to the service layer. Does not expose any
assessment execution, scanning, Docker, DNS, or target network operations.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from app.api.deps import (
    get_authorization_service,
    get_class_permission_service,
    get_engagement_service,
    get_hostname_attestation_service,
    get_target_service,
    require_api_token,
)
from app.domain.engagements import EngagementStatus
from app.domain.execution_classification import ExecutionClass
from app.schemas.engagements import (
    AuthorizationCreate,
    AuthorizationListResponse,
    AuthorizationRead,
    AuthorizationUpdate,
    EngagementCreate,
    EngagementListResponse,
    EngagementRead,
    EngagementUpdate,
    TargetCreate,
    TargetListResponse,
    TargetRead,
    TargetUpdate,
)
from app.schemas.hostname_attestation import (
    HostnameAttestationCreate,
    HostnameAttestationListResponse,
    HostnameAttestationRead,
)
from app.schemas.permitted_classes import PermittedClassesRead, PermittedClassesUpdate
from app.services.authorization_service import AuthorizationService
from app.services.engagement_class_permission_service import (
    REAL_NETWORK_WARNING,
    EngagementClassPermissionService,
)
from app.services.engagement_service import MAX_LIST_LIMIT, EngagementService
from app.services.hostname_attestation_service import HostnameAttestationService
from app.services.target_service import TargetService

router = APIRouter(
    prefix="/engagements",
    tags=["engagements"],
    dependencies=[Depends(require_api_token)],
)


# ---------------------------------------------------------------------------
# Engagements
# ---------------------------------------------------------------------------


@router.post(
    "",
    response_model=EngagementRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a security assessment engagement",
)
async def create_engagement(
    payload: EngagementCreate,
    service: EngagementService = Depends(get_engagement_service),
) -> EngagementRead:
    record = await service.create_engagement(
        name=payload.name,
        description=payload.description,
        status=payload.status,
    )
    return EngagementRead.from_domain(record)


@router.get(
    "",
    response_model=EngagementListResponse,
    summary="List security assessment engagements",
)
async def list_engagements(
    limit: int = Query(default=50, ge=1, le=MAX_LIST_LIMIT),
    offset: int = Query(default=0, ge=0),
    engagement_status: EngagementStatus | None = Query(default=None, alias="status"),
    service: EngagementService = Depends(get_engagement_service),
) -> EngagementListResponse:
    records, total = await service.list_engagements(
        limit=limit,
        offset=offset,
        status=engagement_status,
    )
    return EngagementListResponse(
        items=[EngagementRead.from_domain(record) for record in records],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{engagement_id}",
    response_model=EngagementRead,
    summary="Get a single engagement by ID",
)
async def get_engagement(
    engagement_id: UUID,
    service: EngagementService = Depends(get_engagement_service),
) -> EngagementRead:
    record = await service.get_engagement(str(engagement_id))
    return EngagementRead.from_domain(record)


@router.patch(
    "/{engagement_id}",
    response_model=EngagementRead,
    summary="Update engagement metadata or status",
)
async def update_engagement(
    engagement_id: UUID,
    payload: EngagementUpdate,
    service: EngagementService = Depends(get_engagement_service),
) -> EngagementRead:
    fields = payload.model_fields_set
    record = await service.update_engagement(
        str(engagement_id),
        name=payload.name,
        name_provided="name" in fields,
        description=payload.description,
        description_provided="description" in fields,
        status=payload.status,
        status_provided="status" in fields,
    )
    return EngagementRead.from_domain(record)


# ---------------------------------------------------------------------------
# Engagement-owned Targets
# ---------------------------------------------------------------------------


@router.post(
    "/{engagement_id}/targets",
    response_model=TargetRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a canonicalized target under an engagement",
)
async def create_target(
    engagement_id: UUID,
    payload: TargetCreate,
    service: TargetService = Depends(get_target_service),
) -> TargetRead:
    record = await service.create_target(
        engagement_id=str(engagement_id),
        name=payload.name,
        target_type=payload.target_type,
        value=payload.value,
        description=payload.description,
    )
    return TargetRead.from_domain(record)


@router.get(
    "/{engagement_id}/targets",
    response_model=TargetListResponse,
    summary="List targets owned by an engagement",
)
async def list_targets(
    engagement_id: UUID,
    limit: int = Query(default=50, ge=1, le=MAX_LIST_LIMIT),
    offset: int = Query(default=0, ge=0),
    service: TargetService = Depends(get_target_service),
) -> TargetListResponse:
    records, total = await service.list_targets(
        str(engagement_id),
        limit=limit,
        offset=offset,
    )
    return TargetListResponse(
        items=[TargetRead.from_domain(record) for record in records],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{engagement_id}/targets/{target_id}",
    response_model=TargetRead,
    summary="Get a single target within its owning engagement",
)
async def get_target(
    engagement_id: UUID,
    target_id: UUID,
    service: TargetService = Depends(get_target_service),
) -> TargetRead:
    record = await service.get_target(str(engagement_id), str(target_id))
    return TargetRead.from_domain(record)


@router.patch(
    "/{engagement_id}/targets/{target_id}",
    response_model=TargetRead,
    summary="Update target metadata within its owning engagement",
)
async def update_target(
    engagement_id: UUID,
    target_id: UUID,
    payload: TargetUpdate,
    service: TargetService = Depends(get_target_service),
) -> TargetRead:
    fields = payload.model_fields_set
    record = await service.update_target(
        str(engagement_id),
        str(target_id),
        name=payload.name,
        name_provided="name" in fields,
        description=payload.description,
        description_provided="description" in fields,
    )
    return TargetRead.from_domain(record)


# ---------------------------------------------------------------------------
# Engagement-owned Authorization Records
# ---------------------------------------------------------------------------


@router.post(
    "/{engagement_id}/authorizations",
    response_model=AuthorizationRead,
    status_code=status.HTTP_201_CREATED,
    summary="Record authorization documentation for an engagement",
)
async def create_authorization(
    engagement_id: UUID,
    payload: AuthorizationCreate,
    service: AuthorizationService = Depends(get_authorization_service),
) -> AuthorizationRead:
    record = await service.create_authorization(
        engagement_id=str(engagement_id),
        authorization_reference=payload.authorization_reference,
        authorized_by=payload.authorized_by,
        valid_from=payload.valid_from,
        valid_until=payload.valid_until,
        notes=payload.notes,
    )
    return AuthorizationRead.from_domain(record)


@router.get(
    "/{engagement_id}/authorizations",
    response_model=AuthorizationListResponse,
    summary="List authorization records for an engagement",
)
async def list_authorizations(
    engagement_id: UUID,
    limit: int = Query(default=50, ge=1, le=MAX_LIST_LIMIT),
    offset: int = Query(default=0, ge=0),
    service: AuthorizationService = Depends(get_authorization_service),
) -> AuthorizationListResponse:
    records, total = await service.list_authorizations(
        str(engagement_id),
        limit=limit,
        offset=offset,
    )
    return AuthorizationListResponse(
        items=[AuthorizationRead.from_domain(record) for record in records],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.patch(
    "/{engagement_id}/authorizations/{authorization_id}",
    response_model=AuthorizationRead,
    summary="Update an authorization record within its owning engagement",
)
async def update_authorization(
    engagement_id: UUID,
    authorization_id: UUID,
    payload: AuthorizationUpdate,
    service: AuthorizationService = Depends(get_authorization_service),
) -> AuthorizationRead:
    fields = payload.model_fields_set
    record = await service.update_authorization(
        str(engagement_id),
        str(authorization_id),
        authorization_reference=payload.authorization_reference,
        authorization_reference_provided="authorization_reference" in fields,
        authorized_by=payload.authorized_by,
        authorized_by_provided="authorized_by" in fields,
        valid_from=payload.valid_from,
        valid_from_provided="valid_from" in fields,
        valid_until=payload.valid_until,
        valid_until_provided="valid_until" in fields,
        notes=payload.notes,
        notes_provided="notes" in fields,
    )
    return AuthorizationRead.from_domain(record)


# ---------------------------------------------------------------------------
# HTTPS hostname-scope attestations (ADR-020 §7.7 Model B). An attested residual risk.
# ---------------------------------------------------------------------------


@router.post(
    "/{engagement_id}/hostname-attestations",
    response_model=HostnameAttestationRead,
    status_code=status.HTTP_201_CREATED,
    summary="Attest that a pinned IP serves only the listed hostnames (not technically enforced)",
)
async def create_hostname_attestation(
    engagement_id: UUID,
    payload: HostnameAttestationCreate,
    service: HostnameAttestationService = Depends(get_hostname_attestation_service),
) -> HostnameAttestationRead:
    row = await service.create(
        engagement_id=str(engagement_id),
        pinned_ip=payload.pinned_ip,
        hostnames=payload.hostnames,
        evidence=payload.evidence,
        attested_by=payload.attested_by,
        valid_from=payload.valid_from,
        valid_until=payload.valid_until,
    )
    return HostnameAttestationRead.from_model(row)


@router.get(
    "/{engagement_id}/hostname-attestations",
    response_model=HostnameAttestationListResponse,
    summary="List hostname-scope attestations for an engagement",
)
async def list_hostname_attestations(
    engagement_id: UUID,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    service: HostnameAttestationService = Depends(get_hostname_attestation_service),
) -> HostnameAttestationListResponse:
    rows, total = await service.list(str(engagement_id), limit=limit, offset=offset)
    return HostnameAttestationListResponse(
        items=[HostnameAttestationRead.from_model(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/{engagement_id}/hostname-attestations/{attestation_id}/revoke",
    response_model=HostnameAttestationRead,
    summary="Revoke a hostname-scope attestation (final)",
)
async def revoke_hostname_attestation(
    engagement_id: UUID,
    attestation_id: UUID,
    service: HostnameAttestationService = Depends(get_hostname_attestation_service),
) -> HostnameAttestationRead:
    row = await service.revoke(str(engagement_id), str(attestation_id))
    return HostnameAttestationRead.from_model(row)


def _permitted_read(
    engagement_id: str, classes: tuple[ExecutionClass, ...]
) -> PermittedClassesRead:
    return PermittedClassesRead(
        engagement_id=engagement_id,
        classes=[c.value for c in classes],
        real_permitted=ExecutionClass.REAL in classes,
        warning=REAL_NETWORK_WARNING,
    )


@router.get(
    "/{engagement_id}/permitted-execution-classes",
    response_model=PermittedClassesRead,
    summary="The execution classes this engagement permits",
)
async def get_permitted_execution_classes(
    engagement_id: UUID,
    service: EngagementClassPermissionService = Depends(get_class_permission_service),
) -> PermittedClassesRead:
    return _permitted_read(str(engagement_id), await service.get(str(engagement_id)))


@router.put(
    "/{engagement_id}/permitted-execution-classes",
    response_model=PermittedClassesRead,
    summary="Permit or withdraw `real` for this engagement (explicit, audited, owner only)",
)
async def set_permitted_execution_classes(
    engagement_id: UUID,
    payload: PermittedClassesUpdate,
    service: EngagementClassPermissionService = Depends(get_class_permission_service),
) -> PermittedClassesRead:
    classes = await service.set(
        str(engagement_id),
        payload.classes,
        confirm_real_network_actions=payload.confirm_real_network_actions,
    )
    return _permitted_read(str(engagement_id), classes)
