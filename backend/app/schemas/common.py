"""Shared API response schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


class ErrorDetail(BaseModel):
    """Consistent error payload returned to API clients."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    request_id: str | None = None
    details: Any = None


class ErrorResponse(BaseModel):
    """Top-level error envelope."""

    model_config = ConfigDict(extra="forbid")

    error: ErrorDetail


class HealthResponse(BaseModel):
    """Liveness response confirming the backend process is responsive."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"]
    service: str
    version: str
    environment: str
    transport: str
    api_contract: int
    timestamp: datetime


class ReadinessResponse(BaseModel):
    """Readiness response verifying live database connectivity."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ready", "not_ready"]
    checks: dict[str, Literal["ok", "unavailable"]]
    timestamp: datetime
