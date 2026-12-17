"""Strict Pydantic schemas for engagements, targets, and authorization records."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.domain.engagements import (
    AuthorizationRecord,
    EngagementRecord,
    EngagementStatus,
    TargetRecord,
    TargetType,
)

# ---------------------------------------------------------------------------
# Engagements
# ---------------------------------------------------------------------------


class EngagementCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    status: EngagementStatus = EngagementStatus.DRAFT


class EngagementUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    status: EngagementStatus | None = None


class EngagementRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    description: str | None = None
    status: EngagementStatus
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_domain(cls, record: EngagementRecord) -> EngagementRead:
        return cls(
            id=record.id,
            name=record.name,
            description=record.description,
            status=record.status,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )


class EngagementListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[EngagementRead]
    total: int
    limit: int
    offset: int


# ---------------------------------------------------------------------------
# Targets (strictly engagement-owned)
# ---------------------------------------------------------------------------


class TargetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    target_type: TargetType
    value: str = Field(min_length=1, max_length=2048)
    description: str | None = Field(default=None, max_length=2000)


class TargetUpdate(BaseModel):
    """Metadata update for an existing target (`target_type` and `value` remain immutable)."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)


class TargetRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    engagement_id: str
    name: str
    target_type: TargetType
    value: str
    description: str | None = None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_domain(cls, record: TargetRecord) -> TargetRead:
        return cls(
            id=record.id,
            engagement_id=record.engagement_id,
            name=record.name,
            target_type=record.target_type,
            value=record.value,
            description=record.description,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )


class TargetListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[TargetRead]
    total: int
    limit: int
    offset: int


# ---------------------------------------------------------------------------
# Authorization Records (strictly engagement-owned, documentation only in 3A.1)
# ---------------------------------------------------------------------------


class AuthorizationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization_reference: str | None = Field(default=None, max_length=256)
    authorized_by: str | None = Field(default=None, max_length=256)
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    notes: str | None = Field(default=None, max_length=4000)


class AuthorizationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorization_reference: str | None = Field(default=None, max_length=256)
    authorized_by: str | None = Field(default=None, max_length=256)
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    notes: str | None = Field(default=None, max_length=4000)


class AuthorizationRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    engagement_id: str
    authorization_reference: str | None = None
    authorized_by: str | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    notes: str | None = None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_domain(cls, record: AuthorizationRecord) -> AuthorizationRead:
        return cls(
            id=record.id,
            engagement_id=record.engagement_id,
            authorization_reference=record.authorization_reference,
            authorized_by=record.authorized_by,
            valid_from=record.valid_from,
            valid_until=record.valid_until,
            notes=record.notes,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )


class AuthorizationListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[AuthorizationRead]
    total: int
    limit: int
    offset: int
