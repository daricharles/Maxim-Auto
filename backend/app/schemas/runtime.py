"""Container runtime status response."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.domain.runtime import RuntimeKind


class RuntimeStatusResponse(BaseModel):
    """Selected daemon availability and cleanups still outstanding."""

    model_config = ConfigDict(extra="forbid")

    selected: RuntimeKind
    available: bool
    detail: str
    cleanup_pending: int
    cleanup_failed: int
    cleanup_ownership_unknown: int
    timestamp: datetime
