"""Authenticated REST endpoints for multi-tool AssessmentRun orchestration (Milestone 3)."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from app.api.deps import (
    get_execution_repository,
    get_finding_repository,
    get_run_service,
    require_api_token,
    require_work_allowed,
)
from app.domain.runs import ToolSlotPlan
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.finding_repository import SQLAlchemyFindingRepository
from app.schemas.executions import FindingRead
from app.schemas.runs import (
    AssessmentRunCancelRequest,
    AssessmentRunCreateRequest,
    AssessmentRunDetailRead,
    AssessmentRunListResponse,
    AssessmentRunRead,
    RunFindingsResponse,
)
from app.services.evidence_normalizer import _fingerprint_for_overlap
from app.services.run_service import AssessmentRunService

router = APIRouter(
    tags=["runs"],
    dependencies=[Depends(require_api_token)],
)


@router.post(
    "/assessments/{assessment_id}/runs",
    dependencies=[Depends(require_work_allowed)],
    response_model=AssessmentRunDetailRead,
    status_code=status.HTTP_201_CREATED,
    summary="Create and prepare a multi-tool AssessmentRun (sequential by default)",
)
async def create_assessment_run(
    assessment_id: UUID,
    payload: AssessmentRunCreateRequest,
    service: AssessmentRunService = Depends(get_run_service),
) -> AssessmentRunDetailRead:
    slots = [
        ToolSlotPlan(
            slot_index=idx,
            tool_id=slot.tool_id,
            tool_version=slot.tool_version,
            tool_config=slot.tool_config,
            timeout_seconds=slot.timeout_seconds,
            tool_profile_id=str(slot.tool_profile_id) if slot.tool_profile_id else None,
            tool_environment_id=str(slot.tool_environment_id) if slot.tool_environment_id else None,
            tool_commit_sha=slot.tool_commit_sha,
            llm_provider_id=str(slot.llm_provider_id) if slot.llm_provider_id else None,
            llm_model_id=slot.llm_model_id,
        )
        for idx, slot in enumerate(payload.tool_slots)
    ]
    detail = await service.create_run(
        assessment_id=str(assessment_id),
        tool_slots=slots,
        execution_mode=payload.execution_mode,
        max_concurrency=payload.max_concurrency,
        source="desktop_api",
    )
    return AssessmentRunDetailRead.from_domain(detail)


@router.get(
    "/assessments/{assessment_id}/runs",
    response_model=AssessmentRunListResponse,
    summary="List multi-tool runs for an assessment",
)
async def list_assessment_runs(
    assessment_id: UUID,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    service: AssessmentRunService = Depends(get_run_service),
) -> AssessmentRunListResponse:
    items, total = await service.list_runs_for_assessment(
        str(assessment_id), limit=limit, offset=offset
    )
    return AssessmentRunListResponse(
        items=[AssessmentRunRead.from_domain(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/runs/{run_id}",
    response_model=AssessmentRunDetailRead,
    summary="Retrieve a multi-tool run and all independent child executions",
)
async def get_assessment_run(
    run_id: UUID,
    service: AssessmentRunService = Depends(get_run_service),
) -> AssessmentRunDetailRead:
    detail = await service.get_run_detail(str(run_id))
    return AssessmentRunDetailRead.from_domain(detail)


@router.post(
    "/runs/{run_id}/cancel",
    response_model=AssessmentRunDetailRead,
    summary="Emergency Stop: cancel an active multi-tool run and all remaining children",
)
async def cancel_assessment_run(
    run_id: UUID,
    payload: AssessmentRunCancelRequest,
    service: AssessmentRunService = Depends(get_run_service),
) -> AssessmentRunDetailRead:
    detail = await service.cancel_run(
        run_id=str(run_id),
        reason=payload.reason,
        source="desktop_api",
        require_visible_assessment=True,
    )
    return AssessmentRunDetailRead.from_domain(detail)


@router.post(
    "/runs/{run_id}/executions/{execution_id}/cancel",
    response_model=AssessmentRunDetailRead,
    summary="Cancel a single child execution independently without aborting siblings",
)
async def cancel_run_child_execution(
    run_id: UUID,
    execution_id: UUID,
    payload: AssessmentRunCancelRequest,
    service: AssessmentRunService = Depends(get_run_service),
) -> AssessmentRunDetailRead:
    detail = await service.cancel_child_execution(
        run_id=str(run_id),
        execution_id=str(execution_id),
        reason=payload.reason,
        source="desktop_api",
        require_visible_assessment=True,
    )
    return AssessmentRunDetailRead.from_domain(detail)


@router.get(
    "/runs/{run_id}/findings",
    response_model=RunFindingsResponse,
    summary="Retrieve consolidated findings across all child executions in a run",
)
async def list_run_findings(
    run_id: UUID,
    service: AssessmentRunService = Depends(get_run_service),
    exec_repo: SQLAlchemyExecutionRepository = Depends(get_execution_repository),
    finding_repo: SQLAlchemyFindingRepository = Depends(get_finding_repository),
) -> RunFindingsResponse:
    await service.get_run_detail(str(run_id))
    children = await exec_repo.list_by_run(str(run_id))
    all_findings: list[FindingRead] = []
    tools_by_fp: dict[str, set[str]] = {}
    for child in children:
        items, _ = await finding_repo.list_by_execution(child.id, limit=200, offset=0)
        for item in items:
            fp = _fingerprint_for_overlap(item.affected_asset, item.title)
            tools_by_fp.setdefault(fp, set()).add(item.scanner_id)
            all_findings.append(FindingRead.from_domain(item))

    overlap_groups = {fp: sorted(tools) for fp, tools in tools_by_fp.items() if len(tools) > 1}
    return RunFindingsResponse(
        run_id=str(run_id),
        items=all_findings,
        total=len(all_findings),
        overlap_groups=overlap_groups,
    )
