"""Authenticated REST endpoints for LLM Providers & Tool Environment Preparation (Milestone 2)."""

from __future__ import annotations

from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, status

from app.api.deps import (
    get_environment_preparation_service,
    get_llm_provider_service,
    get_work_registry,
    require_api_token,
    require_work_allowed,
)
from app.schemas.environments import (
    LLMHealthCheckRead,
    LLMProviderCreateRequest,
    LLMProviderListResponse,
    LLMProviderRead,
    LLMProviderTestRequest,
    PreparationPlanRead,
    ToolConfigurationRead,
    ToolConfigurationSaveRequest,
    ToolEnvironmentListResponse,
    ToolEnvironmentPrepareRequest,
    ToolEnvironmentRead,
)
from app.services.environment_manager.service import EnvironmentPreparationService
from app.services.llm_manager.provider_service import LLMProviderService
from app.services.work_guard import WorkRegistry

router = APIRouter(
    tags=["environments-and-llm"],
    dependencies=[Depends(require_api_token)],
)


@router.post(
    "/llm/providers",
    response_model=LLMProviderRead,
    status_code=status.HTTP_201_CREATED,
    summary="Register an LLM provider (secrets stored in OS keyring / dev env)",
)
async def create_llm_provider(
    payload: LLMProviderCreateRequest,
    service: LLMProviderService = Depends(get_llm_provider_service),
) -> LLMProviderRead:
    rec = await service.create_provider(
        name=payload.name,
        provider_kind=payload.provider_kind,
        base_url=payload.base_url,
        default_model=payload.default_model,
        api_key=payload.api_key,
        source="desktop_api",
    )
    return LLMProviderRead.from_domain(rec)


@router.get(
    "/llm/providers",
    response_model=LLMProviderListResponse,
    summary="List configured LLM providers (never returns secret values)",
)
async def list_llm_providers(
    service: LLMProviderService = Depends(get_llm_provider_service),
) -> LLMProviderListResponse:
    items = await service.list_providers()
    return LLMProviderListResponse(items=[LLMProviderRead.from_domain(r) for r in items])


@router.post(
    "/llm/providers/{provider_id}/test",
    response_model=LLMHealthCheckRead,
    dependencies=[Depends(require_work_allowed)],
    summary="Test LLM provider connectivity, authentication, and model availability",
)
async def test_llm_provider(
    provider_id: UUID,
    payload: LLMProviderTestRequest,
    service: LLMProviderService = Depends(get_llm_provider_service),
    registry: WorkRegistry = Depends(get_work_registry),
) -> LLMHealthCheckRead:
    res = await registry.run_cancellable(
        "llm_test",
        str(uuid4()),
        service.test_connectivity(
            str(provider_id),
            allow_external_probe=payload.allow_external_probe,
            source="desktop_api",
        ),
    )
    return LLMHealthCheckRead.from_domain(res)


@router.delete(
    "/llm/providers/{provider_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an LLM provider and clear its OS keyring credential",
)
async def delete_llm_provider(
    provider_id: UUID,
    service: LLMProviderService = Depends(get_llm_provider_service),
) -> None:
    await service.delete_provider(str(provider_id), source="desktop_api")


@router.get(
    "/tools/{tool_id}/preparation-plan",
    response_model=PreparationPlanRead,
    summary="Generate an operator-reviewable environment preparation plan for a tool",
)
async def get_tool_preparation_plan(
    tool_id: UUID,
    service: EnvironmentPreparationService = Depends(get_environment_preparation_service),
) -> PreparationPlanRead:
    plan = await service.get_preparation_plan(str(tool_id))
    return PreparationPlanRead.from_domain(plan)


@router.get(
    "/tools/{tool_id}/configuration",
    response_model=ToolConfigurationRead | None,
    summary="Retrieve saved non-secret configuration and secret status for a tool",
)
async def get_tool_configuration(
    tool_id: UUID,
    service: EnvironmentPreparationService = Depends(get_environment_preparation_service),
) -> ToolConfigurationRead | None:
    cfg = await service.get_configuration(str(tool_id))
    return ToolConfigurationRead.from_domain(cfg) if cfg is not None else None


@router.put(
    "/tools/{tool_id}/configuration",
    response_model=ToolConfigurationRead,
    summary="Save per-tool configuration (secrets stored strictly in OS keyring)",
)
async def save_tool_configuration(
    tool_id: UUID,
    payload: ToolConfigurationSaveRequest,
    service: EnvironmentPreparationService = Depends(get_environment_preparation_service),
) -> ToolConfigurationRead:
    cfg = await service.save_configuration(
        str(tool_id),
        non_secret_values=payload.non_secret_values,
        secret_values=payload.secret_values,
        llm_provider_id=str(payload.llm_provider_id) if payload.llm_provider_id else None,
        llm_model=payload.llm_model,
        operator_approved=payload.operator_approved,
        source="desktop_api",
    )
    return ToolConfigurationRead.from_domain(cfg)


@router.post(
    "/tools/{tool_id}/prepare",
    response_model=ToolEnvironmentRead,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_work_allowed)],
    summary="Approve and run isolated environment preparation and validation for a tool",
)
async def prepare_tool_environment(
    tool_id: UUID,
    payload: ToolEnvironmentPrepareRequest,
    service: EnvironmentPreparationService = Depends(get_environment_preparation_service),
    registry: WorkRegistry = Depends(get_work_registry),
) -> ToolEnvironmentRead:
    env, build = await service.begin_preparation(
        str(tool_id),
        operator_approved=payload.operator_approved,
        source="desktop_api",
    )
    cancel_event = registry.register("environment_build", env.id)

    async def run_build() -> None:
        try:
            await build(cancel_event)
        finally:
            registry.done("environment_build", env.id)

    registry.spawn(run_build(), name=f"environment-build-{env.id}")
    return ToolEnvironmentRead.from_domain(env)


@router.get(
    "/tools/{tool_id}/environments",
    response_model=ToolEnvironmentListResponse,
    summary="List environment preparation attempts and validation results for a tool",
)
async def list_tool_environments(
    tool_id: UUID,
    service: EnvironmentPreparationService = Depends(get_environment_preparation_service),
) -> ToolEnvironmentListResponse:
    items = await service.list_environments(str(tool_id))
    return ToolEnvironmentListResponse(items=[ToolEnvironmentRead.from_domain(r) for r in items])
