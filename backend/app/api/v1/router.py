"""API v1 router composition."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import audit, health, preferences

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(health.router)
api_v1_router.include_router(audit.router)
api_v1_router.include_router(preferences.router)
