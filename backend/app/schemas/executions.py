"""Pydantic request/response schemas for authenticated Execution API (Gate D)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.domain.execution_classification import (
    CLASS_BASIS_LEGACY_UNCLASSIFIED,
    CLASS_BASIS_RECORDED,
    ExecutionClass,
    RecordedNetworkMode,
)
from app.domain.execution_preparation import ExecutionPreparationResult
from app.domain.executions import (
    DEFAULT_TIMEOUT_SECONDS,
    MAX_CANCELLATION_REASON_LEN,
    MAX_TIMEOUT_SECONDS,
    MIN_TIMEOUT_SECONDS,
    AssessmentExecutionRecord,
    CleanupStatus,
    ExecutionStatus,
)
from app.domain.findings import EvidenceArtifactRecord, FindingRecord
from app.domain.policy import PolicyOutcome
from app.domain.runtime import RuntimeKind
from app.domain.scanners import FindingSeverity


class ExecutionCreateRequest(BaseModel):
    """Caller input for preparing an approved scanner execution."""

    model_config = ConfigDict(extra="forbid")

    tool_id: str = Field(..., min_length=1, max_length=128)
    tool_version: str = Field(..., min_length=1, max_length=64)
    tool_config: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: int = Field(
        default=DEFAULT_TIMEOUT_SECONDS,
        ge=MIN_TIMEOUT_SECONDS,
        le=MAX_TIMEOUT_SECONDS,
    )


class ExecutionCancelRequest(BaseModel):
    """Caller input for requesting execution cancellation."""

    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=MAX_CANCELLATION_REASON_LEN)


class ExecutionRead(BaseModel):
    """Serialized execution attempt record."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    assessment_id: str
    engagement_id: str
    target_id: str
    attempt_number: int
    checkpoint_a_snapshot_id: str
    checkpoint_b_snapshot_id: str
    checkpoint_b_outcome: PolicyOutcome
    checkpoint_b_reason_codes: list[str]
    allows_execution: bool
    tool_id: str
    tool_version: str
    tool_image_digest: str | None
    tool_config: dict[str, Any]
    status: ExecutionStatus
    worker_id: str | None
    container_id: str | None
    exit_code: int | None
    cleanup_status: CleanupStatus
    timeout_seconds: int
    cancellation_requested_at: datetime | None
    cancellation_reason: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    updated_at: datetime
    run_id: str | None = None
    tool_slot_index: int | None = None
    runtime_kind: RuntimeKind | None = None
    daemon_id: str | None = None
    # ADR-020: recorded, code-derived. `unclassified`/`unrecorded` marks a legacy row.
    execution_class: ExecutionClass = ExecutionClass.UNCLASSIFIED
    network_mode: RecordedNetworkMode = RecordedNetworkMode.UNRECORDED
    class_basis: str = CLASS_BASIS_LEGACY_UNCLASSIFIED

    @classmethod
    def from_domain(cls, record: AssessmentExecutionRecord) -> ExecutionRead:
        return cls(
            id=record.id,
            assessment_id=record.assessment_id,
            engagement_id=record.engagement_id,
            target_id=record.target_id,
            attempt_number=record.attempt_number,
            checkpoint_a_snapshot_id=record.checkpoint_a_snapshot_id,
            checkpoint_b_snapshot_id=record.checkpoint_b_snapshot_id,
            checkpoint_b_outcome=record.checkpoint_b_outcome,
            checkpoint_b_reason_codes=[c.value for c in record.checkpoint_b_reason_codes],
            allows_execution=record.allows_execution,
            tool_id=record.tool_id,
            tool_version=record.tool_version,
            tool_image_digest=record.tool_image_digest,
            tool_config=dict(record.tool_config),
            status=record.status,
            worker_id=record.worker_id,
            container_id=record.container_id,
            exit_code=record.exit_code,
            cleanup_status=record.cleanup_status,
            timeout_seconds=record.timeout_seconds,
            cancellation_requested_at=record.cancellation_requested_at,
            cancellation_reason=record.cancellation_reason,
            started_at=record.started_at,
            finished_at=record.finished_at,
            created_at=record.created_at,
            updated_at=record.updated_at,
            run_id=record.run_id,
            tool_slot_index=record.tool_slot_index,
            runtime_kind=None if record.runtime_kind is None else RuntimeKind(record.runtime_kind),
            daemon_id=record.daemon_id,
            execution_class=record.execution_class,
            network_mode=record.network_mode,
            class_basis=(
                CLASS_BASIS_LEGACY_UNCLASSIFIED
                if record.execution_class is ExecutionClass.UNCLASSIFIED
                else CLASS_BASIS_RECORDED
            ),
        )


class ExecutionPrepareResponse(BaseModel):
    """Response from preparing an execution via Checkpoint B."""

    checkpoint_outcome: PolicyOutcome
    checkpoint_snapshot_id: str | None
    reason_codes: list[str]
    explanation: str
    queued_for_future_worker: bool
    allows_runtime_launch: bool
    execution: ExecutionRead | None

    @classmethod
    def from_domain(cls, result: ExecutionPreparationResult) -> ExecutionPrepareResponse:
        return cls(
            checkpoint_outcome=result.checkpoint_result.outcome,
            checkpoint_snapshot_id=result.checkpoint_result.snapshot_id,
            reason_codes=[c.value for c in result.checkpoint_result.reason_codes],
            explanation=result.checkpoint_result.explanation,
            queued_for_future_worker=result.queued_for_future_worker,
            allows_runtime_launch=result.allows_runtime_launch,
            execution=(
                ExecutionRead.from_domain(result.execution)
                if result.execution is not None
                else None
            ),
        )


class FindingRead(BaseModel):
    """Serialized structured finding."""

    id: str
    stable_key: str
    execution_id: str
    assessment_id: str
    engagement_id: str
    target_id: str
    scanner_id: str
    scanner_version: str
    title: str
    description: str
    severity: FindingSeverity
    affected_asset: str
    is_simulated: bool
    evidence_id: str | None
    metadata: dict[str, Any]
    created_at: datetime

    @classmethod
    def from_domain(cls, record: FindingRecord) -> FindingRead:
        return cls(
            id=record.id,
            stable_key=record.stable_key,
            execution_id=record.execution_id,
            assessment_id=record.assessment_id,
            engagement_id=record.engagement_id,
            target_id=record.target_id,
            scanner_id=record.scanner_id,
            scanner_version=record.scanner_version,
            title=record.title,
            description=record.description,
            severity=record.severity,
            affected_asset=record.affected_asset,
            is_simulated=record.is_simulated,
            evidence_id=record.evidence_id,
            metadata=dict(record.metadata),
            created_at=record.created_at,
        )


class FindingListResponse(BaseModel):
    items: list[FindingRead]
    total: int
    limit: int
    offset: int


class EvidenceRead(BaseModel):
    """Serialized execution evidence metadata (never returns raw host paths)."""

    id: str
    execution_id: str
    assessment_id: str
    engagement_id: str
    artifact_kind: str
    content_type: str
    size_bytes: int
    hash_algorithm: str
    sha256_digest: str
    created_at: datetime

    @classmethod
    def from_domain(cls, record: EvidenceArtifactRecord) -> EvidenceRead:
        return cls(
            id=record.id,
            execution_id=record.execution_id,
            assessment_id=record.assessment_id,
            engagement_id=record.engagement_id,
            artifact_kind=record.artifact_kind,
            content_type=record.content_type,
            size_bytes=record.size_bytes,
            hash_algorithm=record.hash_algorithm,
            sha256_digest=record.sha256_digest,
            created_at=record.created_at,
        )


class EvidenceListResponse(BaseModel):
    items: list[EvidenceRead]
    total: int
    limit: int
    offset: int


class ExecutionAdapterReadinessRead(BaseModel):
    """Server-verified capability and readiness profile for a registered execution adapter."""

    model_config = ConfigDict(extra="forbid")

    tool_id: str
    tool_version: str
    display_name: str
    pinned_commit_sha: str | None
    supported_target_types: list[str]
    requires_llm_broker: bool
    requires_temporal_sidecar: bool
    requires_source_mount_ro: bool
    network_mode: str
    output_formats: list[str]
    is_simulated: bool
    default_timeout_seconds: int
    max_timeout_seconds: int
    ready: bool
    readiness_reason_code: str
    readiness_detail: str


class ExecutionAdapterListResponse(BaseModel):
    """List of registered execution adapters with live builder/image readiness."""

    model_config = ConfigDict(extra="forbid")

    items: list[ExecutionAdapterReadinessRead]
    builder_isolation_mode: str
    builder_isolation_note: str
