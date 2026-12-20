"""Control-plane request and response schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class EmergencyStopRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=512)


class StopItemRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str
    item_id: str
    state: str
    detail: str


class StopStatusRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: str
    latched: bool
    items: list[StopItemRead]
    active_work: int


class SessionRead(BaseModel):
    """Returned once. The secret is never readable again."""

    model_config = ConfigDict(extra="forbid")

    session_id: str
    epoch: int
    secret: str
    ttl_seconds: float


class RequestRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str
    state: str
    status_code: int | None
    resource_id: str | None
    created_at: datetime
