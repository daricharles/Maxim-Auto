"""Authenticated REST endpoints for policy-gated Assessments (Phase 3C.2).

All operations delegate exclusively to `AssessmentService`, which enforces
Checkpoint A unconditionally and keeps `allows_execution=False`.
No execution, Checkpoint B, Docker, scanner, or LLM capabilities are exposed.
"""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status

from app.api.deps import get_assessment_service, require_api_token
from app.domain.assessments import AssessmentStatus
from app.schemas.assessments import (
    AssessmentCancelRequest,
    AssessmentCreate,
    AssessmentListResponse,
    AssessmentRead,
)
from app.services.assessment_service import MAX_LIST_LIMIT, AssessmentService

router = APIRouter(
    tags=["assessments"],
    dependencies=[Depends(require_api_token)],
)


@router.post(
    "/engagements/{engagement_id}/assessments",
    response_model=AssessmentRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create a policy-gated assessment via Checkpoint A",
)
async def create_assessment(
    engagement_id: UUID,
    payload: AssessmentCreate,
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentRead:
    record = await service.create_assessment(
        engagement_id=str(engagement_id),
        target_id=str(payload.target_id),
        name=payload.name,
        description=payload.description,
        source="desktop_api",
    )
    return AssessmentRead.from_domain(record)


@router.get(
    "/engagements/{engagement_id}/assessments",
    response_model=AssessmentListResponse,
    summary="List assessments belonging to a single engagement",
)
async def list_engagement_assessments(
    engagement_id: UUID,
    assessment_status: AssessmentStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=MAX_LIST_LIMIT),
    offset: int = Query(default=0, ge=0),
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentListResponse:
    records, total = await service.list_assessments(
        str(engagement_id),
        status=assessment_status,
        limit=limit,
        offset=offset,
    )
    return AssessmentListResponse(
        items=[AssessmentRead.from_domain(record) for record in records],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/assessments/{assessment_id}",
    response_model=AssessmentRead,
    summary="Retrieve a single persisted assessment by ID",
)
async def get_assessment(
    assessment_id: UUID,
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentRead:
    record = await service.get_assessment_by_id(str(assessment_id))
    return AssessmentRead.from_domain(record)


@router.post(
    "/assessments/{assessment_id}/cancel",
    response_model=AssessmentRead,
    summary="Cancel an eligible POLICY_VERIFIED assessment",
)
async def cancel_assessment(
    assessment_id: UUID,
    payload: AssessmentCancelRequest,
    service: AssessmentService = Depends(get_assessment_service),
) -> AssessmentRead:
    record = await service.cancel_assessment_by_id(
        str(assessment_id),
        reason=payload.reason,
        source="desktop_api",
    )
    return AssessmentRead.from_domain(record)


@router.delete(
    "/assessments/{assessment_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Soft-delete an assessment while preserving audit history and evidence",
)
async def delete_assessment(
    assessment_id: UUID,
    service: AssessmentService = Depends(get_assessment_service),
) -> Response:
    await service.delete_assessment(str(assessment_id), source="desktop_api")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
