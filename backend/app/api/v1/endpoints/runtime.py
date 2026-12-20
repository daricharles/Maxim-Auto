"""Container runtime status, deliberately separate from backend readiness."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db_session, get_runtime_factory, require_api_token
from app.schemas.runtime import RuntimeStatusResponse
from app.services.cleanup_ledger import outstanding_cleanup_counts
from app.services.runtime_factory import ContainerRuntimeFactory

router = APIRouter(prefix="/runtime", tags=["runtime"], dependencies=[Depends(require_api_token)])


@router.get("/status", response_model=RuntimeStatusResponse)
async def get_runtime_status(
    factory: ContainerRuntimeFactory = Depends(get_runtime_factory),
    session: AsyncSession = Depends(get_db_session),
) -> RuntimeStatusResponse:
    available, detail = await factory.availability()
    counts = await outstanding_cleanup_counts(session)
    return RuntimeStatusResponse(
        selected=factory.selected,
        available=available,
        detail=detail,
        cleanup_pending=counts.get("pending", 0),
        cleanup_failed=counts.get("failed", 0),
        cleanup_ownership_unknown=counts.get("ownership_unknown", 0),
        timestamp=datetime.now(UTC),
    )
