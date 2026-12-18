"""Strict Pydantic schemas for authenticated Assessment REST endpoints (Phase 3C.2)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.domain.assessments import (
    MAX_ASSESSMENT_DESCRIPTION_LEN,
    MAX_ASSESSMENT_NAME_LEN,
    MAX_CANCELLATION_REASON_LEN,
    AssessmentRecord,
    AssessmentStatus,
)
from app.domain.policy import PolicyOutcome, PolicyReasonCode


class AssessmentCreate(BaseModel):
    """Client request to create a policy-gated assessment under an engagement.

    Strictly forbids extra fields so clients cannot inject policy decisions,
    snapshots, authorization assertions, DNS results, or `allows_execution`.
    """

    model_config = ConfigDict(extra="forbid")

    target_id: UUID
    name: str = Field(min_length=1, max_length=MAX_ASSESSMENT_NAME_LEN)
    description: str | None = Field(default=None, max_length=MAX_ASSESSMENT_DESCRIPTION_LEN)

    @field_validator("name")
    @classmethod
    def _reject_blank_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Assessment name must not be empty or whitespace-only.")
        return cleaned


class AssessmentCancelRequest(BaseModel):
    """Client request to explicitly cancel an eligible `POLICY_VERIFIED` assessment."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=MAX_CANCELLATION_REASON_LEN)

    @field_validator("reason")
    @classmethod
    def _reject_blank_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Cancellation reason must not be empty or whitespace-only.")
        return cleaned


class AssessmentRead(BaseModel):
    """Explicit response schema for persisted policy-gated assessments."""

    model_config = ConfigDict(extra="forbid")

    id: str
    engagement_id: str
    target_id: str
    name: str
    description: str | None = None
    status: AssessmentStatus
    checkpoint_a_outcome: PolicyOutcome
    checkpoint_a_reason_codes: list[PolicyReasonCode]
    checkpoint_a_snapshot_id: str | None = None
    allows_execution: bool
    cancelled_at: datetime | None = None
    cancellation_reason: str | None = None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_domain(cls, record: AssessmentRecord) -> AssessmentRead:
        return cls(
            id=record.id,
            engagement_id=record.engagement_id,
            target_id=record.target_id,
            name=record.name,
            description=record.description,
            status=record.status,
            checkpoint_a_outcome=record.checkpoint_a_outcome,
            checkpoint_a_reason_codes=list(record.checkpoint_a_reason_codes),
            checkpoint_a_snapshot_id=record.checkpoint_a_snapshot_id,
            allows_execution=record.allows_execution,
            cancelled_at=record.cancelled_at,
            cancellation_reason=record.cancellation_reason,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )


class AssessmentListResponse(BaseModel):
    """Paginated listing of assessments scoped to a single engagement."""

    model_config = ConfigDict(extra="forbid")

    items: list[AssessmentRead]
    total: int
    limit: int
    offset: int
