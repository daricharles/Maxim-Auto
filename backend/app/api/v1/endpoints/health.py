"""Health and readiness endpoints."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Response, status

from app import __version__
from app.api.deps import get_app_settings, get_db_manager
from app.core.config import Settings
from app.core.transport import API_CONTRACT
from app.db.session import DatabaseManager
from app.schemas.common import HealthResponse, ReadinessResponse

logger = logging.getLogger(__name__)

router = APIRouter(tags=["health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Liveness check",
)
async def get_health(
    settings: Settings = Depends(get_app_settings),
) -> HealthResponse:
    """Confirm that the FastAPI backend process is running and responsive."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=__version__,
        environment=settings.env,
        transport=settings.transport.value,
        api_contract=API_CONTRACT,
        timestamp=datetime.now(UTC),
    )


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    summary="Readiness check (verifies live database connectivity)",
)
async def get_readiness(
    response: Response,
    db_manager: DatabaseManager = Depends(get_db_manager),
) -> ReadinessResponse:
    """Verify live database connectivity without exposing sensitive details."""
    db_ok = False
    try:
        db_ok = await db_manager.check_connection()
    except Exception:
        logger.warning("Readiness database connectivity check failed", exc_info=True)
        db_ok = False

    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return ReadinessResponse(
            status="not_ready",
            checks={"database": "unavailable"},
            timestamp=datetime.now(UTC),
        )

    return ReadinessResponse(
        status="ready",
        checks={"database": "ok"},
        timestamp=datetime.now(UTC),
    )
