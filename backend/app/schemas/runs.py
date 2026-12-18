"""Pydantic v2 request/response schemas for multi-tool AssessmentRuns (Milestone 3)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.domain.runs import AssessmentRunRecord, RunExecutionMode, RunStatus
from app.schemas.executions import ExecutionRead, FindingRead
from app.services.run_service import AssessmentRunDetail


class ToolSlotCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_id: str = Field(min_length=1, max_length=128)
    tool_version: str = Field(min_length=1, max_length=64)
    tool_config: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: int = Field(default=60, ge=1, le=1800)
    tool_profile_id: UUID | None = None
    tool_environment_id: UUID | None = None
    tool_commit_sha: str | None = Field(default=None, max_length=64)
    llm_provider_id: UUID | None = None
    llm_model_id: str | None = Field(default=None, max_length=128)


class AssessmentRunCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_slots: list[ToolSlotCreateRequest] = Field(min_length=1, max_length=8)
    execution_mode: RunExecutionMode = RunExecutionMode.SEQUENTIAL
    max_concurrency: int = Field(default=1, ge=1, le=2)


class AssessmentRunCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=512)


class AssessmentRunRead(BaseModel):
    id: str
    assessment_id: str
    engagement_id: str
    target_id: str
    execution_mode: RunExecutionMode
    max_concurrency: int
    status: RunStatus
    selected_tools: list[dict[str, Any]]
    total_children: int
    completed_children: int
    failed_children: int
    cancelled_children: int
    blocked_children: int
    cancellation_requested_at: datetime | None
    cancellation_reason: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_domain(cls, record: AssessmentRunRecord) -> AssessmentRunRead:
        return cls(
            id=record.id,
            assessment_id=record.assessment_id,
            engagement_id=record.engagement_id,
            target_id=record.target_id,
            execution_mode=record.execution_mode,
            max_concurrency=record.max_concurrency,
            status=record.status,
            selected_tools=[dict(item) for item in record.selected_tools],
            total_children=record.total_children,
            completed_children=record.completed_children,
            failed_children=record.failed_children,
            cancelled_children=record.cancelled_children,
            blocked_children=record.blocked_children,
            cancellation_requested_at=record.cancellation_requested_at,
            cancellation_reason=record.cancellation_reason,
            started_at=record.started_at,
            finished_at=record.finished_at,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )


class AssessmentRunDetailRead(BaseModel):
    run: AssessmentRunRead
    children: list[ExecutionRead]

    @classmethod
    def from_domain(cls, detail: AssessmentRunDetail) -> AssessmentRunDetailRead:
        return cls(
            run=AssessmentRunRead.from_domain(detail.run),
            children=[ExecutionRead.from_domain(c) for c in detail.children],
        )


class AssessmentRunListResponse(BaseModel):
    items: list[AssessmentRunRead]
    total: int
    limit: int
    offset: int


class RunFindingsResponse(BaseModel):
    run_id: str
    items: list[FindingRead]
    total: int
    overlap_groups: dict[str, list[str]]
