"""Authenticated API endpoints for durable local application preferences."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api.deps import get_preferences_service, require_api_token
from app.schemas.preferences import PreferencesRead, PreferencesUpdate
from app.services.preferences_service import PreferencesService

router = APIRouter(
    prefix="/settings",
    tags=["settings"],
    dependencies=[Depends(require_api_token)],
)


@router.get(
    "/preferences",
    response_model=PreferencesRead,
    summary="Read durable local application preferences",
)
async def get_preferences(
    preferences_service: PreferencesService = Depends(get_preferences_service),
) -> PreferencesRead:
    """Return persisted local preferences or safe defaults."""
    record = await preferences_service.get_preferences()
    return PreferencesRead.from_domain(record)


@router.put(
    "/preferences",
    response_model=PreferencesRead,
    summary="Update durable local application preferences",
)
async def update_preferences(
    payload: PreferencesUpdate,
    preferences_service: PreferencesService = Depends(get_preferences_service),
) -> PreferencesRead:
    """Validate and persist updated local application preferences."""
    record = await preferences_service.update_theme(payload.theme)
    return PreferencesRead.from_domain(record)
