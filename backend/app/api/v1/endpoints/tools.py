"""Authenticated REST endpoints for Tool Intelligence & Repository Management (Milestone 1)."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, status

from app.api.deps import get_tool_library_service, require_api_token, require_work_allowed
from app.domain.tools import ToolReadinessStatus
from app.schemas.tools import (
    ToolImportRequest,
    ToolMetadataUpdateRequest,
    ToolProfileListResponse,
    ToolProfileRead,
)
from app.services.tool_library_service import MAX_TOOL_LIST_LIMIT, ToolLibraryService

router = APIRouter(
    tags=["tools"],
    dependencies=[Depends(require_api_token)],
)


@router.post(
    "/tools/import",
    dependencies=[Depends(require_work_allowed)],
    response_model=ToolProfileRead,
    status_code=status.HTTP_201_CREATED,
    summary="Import and statically analyze a Git repository into the Tool Library",
)
async def import_tool_repository(
    payload: ToolImportRequest,
    service: ToolLibraryService = Depends(get_tool_library_service),
) -> ToolProfileRead:
    record = await service.import_repository(
        repository_url=payload.repository_url,
        requested_ref=payload.requested_ref,
        duplicate_strategy=payload.duplicate_strategy,
        run_async=payload.run_async,
        source="desktop_api",
    )
    return ToolProfileRead.from_domain(record)


@router.get(
    "/tools",
    response_model=ToolProfileListResponse,
    summary="List imported Tool Profiles in the Tool Library",
)
async def list_tools(
    tool_status: ToolReadinessStatus | None = Query(default=None, alias="status"),
    include_removed: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=MAX_TOOL_LIST_LIMIT),
    offset: int = Query(default=0, ge=0),
    service: ToolLibraryService = Depends(get_tool_library_service),
) -> ToolProfileListResponse:
    items, total = await service.list_tools(
        status=tool_status,
        include_removed=include_removed,
        limit=limit,
        offset=offset,
    )
    return ToolProfileListResponse(
        items=[ToolProfileRead.from_domain(r) for r in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/tools/{tool_id}",
    response_model=ToolProfileRead,
    summary="Retrieve a single Tool Profile with full static analysis and evidence",
)
async def get_tool(
    tool_id: UUID,
    service: ToolLibraryService = Depends(get_tool_library_service),
) -> ToolProfileRead:
    record = await service.get_tool(str(tool_id))
    return ToolProfileRead.from_domain(record)


@router.patch(
    "/tools/{tool_id}/metadata",
    response_model=ToolProfileRead,
    summary="Update manual operator metadata overrides and review flags",
)
async def update_tool_metadata(
    tool_id: UUID,
    payload: ToolMetadataUpdateRequest,
    service: ToolLibraryService = Depends(get_tool_library_service),
) -> ToolProfileRead:
    record = await service.update_manual_metadata(
        str(tool_id),
        display_name=payload.display_name,
        description=payload.description,
        operator_notes=payload.operator_notes,
        marked_for_manual_review=payload.marked_for_manual_review,
        source="desktop_api",
    )
    return ToolProfileRead.from_domain(record)


@router.post(
    "/tools/{tool_id}/retry",
    dependencies=[Depends(require_work_allowed)],
    response_model=ToolProfileRead,
    summary="Retry a failed repository import or static analysis",
)
async def retry_tool_import(
    tool_id: UUID,
    run_async: bool = Query(default=True),
    service: ToolLibraryService = Depends(get_tool_library_service),
) -> ToolProfileRead:
    record = await service.retry_tool(str(tool_id), run_async=run_async, source="desktop_api")
    return ToolProfileRead.from_domain(record)


@router.post(
    "/tools/{tool_id}/cancel",
    response_model=ToolProfileRead,
    summary="Cancel an in-flight repository import or static analysis",
)
async def cancel_tool_import(
    tool_id: UUID,
    service: ToolLibraryService = Depends(get_tool_library_service),
) -> ToolProfileRead:
    record = await service.cancel_tool_import(str(tool_id), source="desktop_api")
    return ToolProfileRead.from_domain(record)


@router.post(
    "/tools/{tool_id}/disable",
    response_model=ToolProfileRead,
    summary="Disable an imported tool in the Tool Library",
)
async def disable_tool(
    tool_id: UUID,
    service: ToolLibraryService = Depends(get_tool_library_service),
) -> ToolProfileRead:
    record = await service.disable_tool(str(tool_id), source="desktop_api")
    return ToolProfileRead.from_domain(record)


@router.post(
    "/tools/{tool_id}/enable",
    response_model=ToolProfileRead,
    summary="Re-enable a disabled tool (restoring its prior non-ready status)",
)
async def enable_tool(
    tool_id: UUID,
    service: ToolLibraryService = Depends(get_tool_library_service),
) -> ToolProfileRead:
    record = await service.enable_tool(str(tool_id), source="desktop_api")
    return ToolProfileRead.from_domain(record)


@router.delete(
    "/tools/{tool_id}",
    response_model=ToolProfileRead,
    summary="Soft-remove a tool profile and clean up its cloned workspace",
)
async def remove_tool(
    tool_id: UUID,
    service: ToolLibraryService = Depends(get_tool_library_service),
) -> ToolProfileRead:
    record = await service.remove_tool(str(tool_id), source="desktop_api")
    return ToolProfileRead.from_domain(record)
