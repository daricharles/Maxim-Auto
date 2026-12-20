"""Minimal authenticated REST endpoints for Execution preparation, status, findings, & cancel."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from app.api.deps import (
    get_evidence_repository,
    get_execution_repository,
    get_execution_service,
    get_finding_repository,
    get_scanner_registry,
    require_api_token,
    require_work_allowed,
)
from app.core.exceptions import NotFoundError
from app.domain.scanners import ClosedScannerRegistry
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.finding_repository import (
    SQLAlchemyEvidenceRepository,
    SQLAlchemyFindingRepository,
)
from app.schemas.executions import (
    EvidenceListResponse,
    EvidenceRead,
    ExecutionCancelRequest,
    ExecutionCreateRequest,
    ExecutionPrepareResponse,
    ExecutionRead,
    FindingListResponse,
    FindingRead,
)
from app.services.execution_service import ExecutionService

router = APIRouter(
    tags=["executions"],
    dependencies=[Depends(require_api_token)],
)


@router.post(
    "/assessments/{assessment_id}/executions",
    dependencies=[Depends(require_work_allowed)],
    response_model=ExecutionPrepareResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Prepare an approved scanner execution via Checkpoint B",
)
async def prepare_execution(
    assessment_id: UUID,
    payload: ExecutionCreateRequest,
    registry: ClosedScannerRegistry = Depends(get_scanner_registry),
    service: ExecutionService = Depends(get_execution_service),
) -> ExecutionPrepareResponse:
    adapter = registry.resolve(tool_id=payload.tool_id, tool_version=payload.tool_version)
    validated_config = adapter.validate_config(payload.tool_config)
    effective_timeout = min(
        payload.timeout_seconds,
        adapter.profile.resource_limits.max_timeout_seconds,
    )
    result = await service.prepare_execution(
        assessment_id=str(assessment_id),
        tool_id=adapter.profile.tool_id,
        tool_version=adapter.profile.tool_version,
        tool_image_digest=adapter.profile.image_digest,
        tool_config=validated_config,
        timeout_seconds=effective_timeout,
        source="desktop_api",
    )
    return ExecutionPrepareResponse.from_domain(result)


@router.get(
    "/executions/{execution_id}",
    response_model=ExecutionRead,
    summary="Retrieve execution status and metadata",
)
async def get_execution(
    execution_id: UUID,
    repo: SQLAlchemyExecutionRepository = Depends(get_execution_repository),
) -> ExecutionRead:
    record = await repo.get_by_id(str(execution_id))
    if record is None:
        raise NotFoundError("Execution not found.")
    return ExecutionRead.from_domain(record)


@router.get(
    "/executions/{execution_id}/findings",
    response_model=FindingListResponse,
    summary="Retrieve structured findings for an execution",
)
async def list_execution_findings(
    execution_id: UUID,
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    exec_repo: SQLAlchemyExecutionRepository = Depends(get_execution_repository),
    finding_repo: SQLAlchemyFindingRepository = Depends(get_finding_repository),
) -> FindingListResponse:
    if await exec_repo.get_by_id(str(execution_id)) is None:
        raise NotFoundError("Execution not found.")
    items, total = await finding_repo.list_by_execution(
        str(execution_id), limit=limit, offset=offset
    )
    return FindingListResponse(
        items=[FindingRead.from_domain(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/executions/{execution_id}/evidence",
    response_model=EvidenceListResponse,
    summary="Retrieve hashed evidence metadata for an execution",
)
async def list_execution_evidence(
    execution_id: UUID,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    exec_repo: SQLAlchemyExecutionRepository = Depends(get_execution_repository),
    evidence_repo: SQLAlchemyEvidenceRepository = Depends(get_evidence_repository),
) -> EvidenceListResponse:
    if await exec_repo.get_by_id(str(execution_id)) is None:
        raise NotFoundError("Execution not found.")
    items, total = await evidence_repo.list_by_execution(
        str(execution_id), limit=limit, offset=offset
    )
    return EvidenceListResponse(
        items=[EvidenceRead.from_domain(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/executions/{execution_id}/cancel",
    response_model=ExecutionRead,
    summary="Request cancellation for an execution attempt",
)
async def cancel_execution(
    execution_id: UUID,
    payload: ExecutionCancelRequest,
    service: ExecutionService = Depends(get_execution_service),
) -> ExecutionRead:
    record = await service.request_cancellation(
        execution_id=str(execution_id),
        reason=payload.reason,
        source="desktop_api",
    )
    return ExecutionRead.from_domain(record)
