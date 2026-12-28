"""Minimal authenticated REST endpoints for Execution preparation, status, findings, & cancel."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_app_settings,
    get_db_session,
    get_evidence_repository,
    get_execution_repository,
    get_execution_service,
    get_finding_repository,
    get_real_launch_gateway,
    get_runtime_factory,
    get_scanner_registry,
    require_api_token,
    require_work_allowed,
)
from app.core.config import Settings
from app.core.exceptions import ConflictError, NotFoundError, ServiceUnavailableError
from app.db.models.launch_decision import ExecutionLaunchDecisionModel
from app.domain.environments import BuilderIsolationMode
from app.domain.execution_adapters import (
    SHANNON_DEFAULT_IMAGE,
    ExecutionAdapterRegistry,
    MockExecutionAdapter,
    ShannonExecutionAdapter,
)
from app.domain.execution_classification import ExecutionClass
from app.domain.executions import ExecutionStatus
from app.domain.runtime import RuntimeKind
from app.domain.scanners import ClosedScannerRegistry
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.finding_repository import (
    SQLAlchemyEvidenceRepository,
    SQLAlchemyFindingRepository,
)
from app.schemas.executions import (
    EvidenceListResponse,
    EvidenceRead,
    ExecutionAdapterListResponse,
    ExecutionAdapterReadinessRead,
    ExecutionCancelRequest,
    ExecutionCreateRequest,
    ExecutionPrepareResponse,
    ExecutionRead,
    FindingListResponse,
    FindingRead,
)
from app.schemas.launch_decisions import LaunchDecisionListResponse, LaunchDecisionRead
from app.services.execution_service import ExecutionService
from app.services.real_launch.gateway import RealLaunchGateway
from app.services.runtime_factory import ContainerRuntimeFactory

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
    "/executions/adapters",
    response_model=ExecutionAdapterListResponse,
    summary="List registered execution adapters with live readiness verification",
)
async def list_execution_adapters(
    settings: Settings = Depends(get_app_settings),
    runtime_factory: ContainerRuntimeFactory = Depends(get_runtime_factory),
) -> ExecutionAdapterListResponse:
    registry = ExecutionAdapterRegistry.default()
    builder = runtime_factory.builder(
        allow_rootful_constrained_build=settings.allow_rootful_constrained_build,
    )
    isolation_mode, isolation_note = await builder.detect_isolation_mode()
    rootless_available = (
        runtime_factory.selected is RuntimeKind.ROOTLESS
        and isolation_mode is BuilderIsolationMode.ROOTLESS_DOCKER
    )
    docker_runtime = runtime_factory.runtime()

    items: list[ExecutionAdapterReadinessRead] = []
    for cap in registry.list_capabilities():
        adapter = registry.resolve(tool_id=cap.tool_id, tool_version=cap.tool_version)
        if isolation_mode is BuilderIsolationMode.UNAVAILABLE:
            ready = False
            reason_code = "RUNTIME_UNAVAILABLE"
            detail = isolation_note
        else:
            if isinstance(adapter, MockExecutionAdapter):
                image_ref = adapter.inner_scanner.profile.image_ref
            elif isinstance(adapter, ShannonExecutionAdapter):
                image_ref = SHANNON_DEFAULT_IMAGE
            else:
                image_ref = cap.tool_id
            image_present = await docker_runtime.image_exists(image_ref)
            readiness = adapter.verify_readiness(
                image_ref=image_ref,
                image_present=image_present,
                rootless_available=rootless_available,
            )
            ready = readiness.ready
            reason_code = readiness.reason_code
            detail = readiness.detail
            if not cap.is_simulated and ready:
                ready = False
                reason_code = "RUNTIME_NOT_IMPLEMENTED"
                detail = (
                    f"Adapter '{cap.tool_id}' runtime execution is not yet enabled "
                    "in the execution worker."
                )
        items.append(
            ExecutionAdapterReadinessRead(
                tool_id=cap.tool_id,
                tool_version=cap.tool_version,
                display_name=cap.display_name,
                pinned_commit_sha=cap.pinned_commit_sha,
                supported_target_types=list(cap.supported_target_types),
                requires_llm_broker=cap.requires_llm_broker,
                requires_temporal_sidecar=cap.requires_temporal_sidecar,
                requires_source_mount_ro=cap.requires_source_mount_ro,
                network_mode=cap.network_mode.value,
                output_formats=list(cap.output_formats),
                is_simulated=cap.is_simulated,
                default_timeout_seconds=cap.resource_limits.default_timeout_seconds,
                max_timeout_seconds=cap.resource_limits.max_timeout_seconds,
                ready=ready,
                readiness_reason_code=reason_code,
                readiness_detail=detail,
            )
        )

    return ExecutionAdapterListResponse(
        items=items,
        builder_isolation_mode=isolation_mode.value,
        builder_isolation_note=isolation_note,
    )


@router.get(
    "/executions/{execution_id}",
    response_model=ExecutionRead,
    summary="Retrieve execution status and metadata",
)
async def get_execution(
    execution_id: UUID,
    repo: SQLAlchemyExecutionRepository = Depends(get_execution_repository),
) -> ExecutionRead:
    record = await repo.get_visible_by_id(str(execution_id))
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
    execution = await exec_repo.get_visible_by_id(str(execution_id))
    if execution is None:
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
    if await exec_repo.get_visible_by_id(str(execution_id)) is None:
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


def refuses_per_run_cancel(execution_class: ExecutionClass, status: ExecutionStatus) -> bool:
    """True for a ``real`` run that is preparing or running (queued ones never started)."""
    return execution_class is ExecutionClass.REAL and status in (
        ExecutionStatus.PREPARING,
        ExecutionStatus.RUNNING,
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
    repo: SQLAlchemyExecutionRepository = Depends(get_execution_repository),
) -> ExecutionRead:
    current = await repo.get_visible_by_id(str(execution_id))
    if current is not None and refuses_per_run_cancel(current.execution_class, current.status):
        # A real run in flight is stopped by the emergency stop (the reaper latch) only: marking
        # it CANCELLING would claim a stop that nothing performs (ADR-020 §22.17).
        raise ConflictError(
            "A real run in progress cannot be cancelled individually. Use Emergency Stop.",
            code="real_run_use_emergency_stop",
        )
    record = await service.request_cancellation(
        execution_id=str(execution_id),
        reason=payload.reason,
        source="desktop_api",
        require_visible_assessment=True,
    )
    return ExecutionRead.from_domain(record)


@router.post(
    "/executions/{execution_id}/real-launch",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Hand a queued real execution to the fenced launch path",
    dependencies=[Depends(require_work_allowed)],
)
async def request_real_launch(
    execution_id: UUID,
    gateway: RealLaunchGateway = Depends(get_real_launch_gateway),
) -> dict[str, str]:
    """Fail-closed: while any real control is off, the recorded prelaunch decision denies."""
    outcome = await gateway.launch(str(execution_id))
    if outcome.launched:
        return {"execution_id": outcome.execution_id, "status": outcome.status or ""}
    if outcome.reason == "real_launch_not_configured":
        raise ServiceUnavailableError("Real launch is not configured.", code=outcome.reason)
    if outcome.reason in ("reaper_heartbeat_unhealthy", "real_launcher_unavailable"):
        raise ServiceUnavailableError("Real launch is not available now.", code=outcome.reason)
    if outcome.reason == "execution_not_found":
        raise NotFoundError("Execution not found.")
    raise ConflictError(
        "Real launch was refused.",
        code=outcome.reason,
        details={"reasons": list(outcome.reasons), "status": outcome.status},
    )


@router.get(
    "/executions/{execution_id}/launch-decisions",
    response_model=LaunchDecisionListResponse,
    summary="The recorded prelaunch and fence decisions of one execution (reason codes only)",
)
async def list_launch_decisions(
    execution_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    repo: SQLAlchemyExecutionRepository = Depends(get_execution_repository),
) -> LaunchDecisionListResponse:
    if await repo.get_visible_by_id(str(execution_id)) is None:
        raise NotFoundError("Execution not found.")
    rows = (
        (
            await session.execute(
                select(ExecutionLaunchDecisionModel)
                .where(ExecutionLaunchDecisionModel.execution_id == str(execution_id))
                .order_by(ExecutionLaunchDecisionModel.decided_at)
            )
        )
        .scalars()
        .all()
    )
    return LaunchDecisionListResponse(items=[LaunchDecisionRead.from_model(r) for r in rows])
