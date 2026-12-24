"""API v1 router composition."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import (
    assessments,
    audit,
    control,
    engagements,
    environments,
    executions,
    health,
    policy,
    preferences,
    report_export,
    results,
    runs,
    runtime,
    tools,
)

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(health.router)
api_v1_router.include_router(audit.router)
api_v1_router.include_router(control.router)
api_v1_router.include_router(preferences.router)
api_v1_router.include_router(engagements.router)
api_v1_router.include_router(policy.router)
api_v1_router.include_router(assessments.router)
api_v1_router.include_router(executions.router)
api_v1_router.include_router(results.router)
api_v1_router.include_router(report_export.router)
api_v1_router.include_router(runs.router)
api_v1_router.include_router(runtime.router)
api_v1_router.include_router(tools.router)
api_v1_router.include_router(environments.router)
