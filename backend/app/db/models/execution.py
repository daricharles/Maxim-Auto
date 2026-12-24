"""SQLAlchemy ORM model for policy-gated Assessment Executions (Phase 3D.1)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime

ACTIVE_STATUSES_SQL = "status IN ('queued', 'preparing', 'running', 'cancelling')"


class AssessmentExecutionModel(Base):
    """Persisted execution attempt belonging to one Assessment with Checkpoint A & B provenance."""

    __tablename__ = "assessment_executions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('policy_blocked', 'queued', 'preparing', 'running', "
            "'cancelling', 'completed', 'failed', 'cancelled', 'timed_out')",
            name="valid_execution_status",
        ),
        CheckConstraint(
            "checkpoint_b_outcome IN ('allow', 'deny', 'indeterminate')",
            name="valid_checkpoint_b_outcome",
        ),
        CheckConstraint(
            "cleanup_status IN ('not_started', 'pending', 'verified', 'failed')",
            name="valid_cleanup_status",
        ),
        CheckConstraint(
            "attempt_number >= 1",
            name="positive_attempt_number",
        ),
        CheckConstraint(
            "timeout_seconds >= 1 AND timeout_seconds <= 1800",
            name="bounded_timeout_seconds",
        ),
        CheckConstraint(
            "allows_execution = 0",
            name="execution_disabled_phase_3d1",
        ),
        CheckConstraint(
            "execution_class IN ('unclassified', 'simulation', 'real')",
            name="valid_execution_class",
        ),
        CheckConstraint(
            "network_mode IN ('unrecorded', 'none', 'internal_only', 'restricted_egress')",
            name="valid_execution_network_mode",
        ),
        CheckConstraint(
            "("
            "(status = 'policy_blocked' "
            "AND checkpoint_b_outcome IN ('deny', 'indeterminate') "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND cleanup_status = 'not_started' "
            "AND worker_id IS NULL AND container_id IS NULL AND network_id IS NULL "
            "AND exit_code IS NULL AND started_at IS NULL AND heartbeat_at IS NULL "
            "AND cancellation_requested_at IS NULL AND cancellation_reason IS NULL) "
            "OR (status = 'queued' "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND cleanup_status = 'not_started' "
            "AND container_id IS NULL AND network_id IS NULL AND exit_code IS NULL "
            "AND started_at IS NULL AND finished_at IS NULL "
            "AND cancellation_requested_at IS NULL AND cancellation_reason IS NULL) "
            "OR (status IN ('preparing', 'running') "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND exit_code IS NULL AND cleanup_status != 'verified' "
            "AND cancellation_requested_at IS NULL AND cancellation_reason IS NULL "
            "AND finished_at IS NULL) "
            "OR (status = 'cancelling' "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND exit_code IS NULL AND cleanup_status != 'verified' "
            "AND cancellation_requested_at IS NOT NULL AND finished_at IS NULL) "
            "OR (status = 'completed' "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND cancellation_requested_at IS NULL AND cancellation_reason IS NULL "
            "AND finished_at IS NOT NULL) "
            "OR (status IN ('failed', 'timed_out') "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND finished_at IS NOT NULL) "
            "OR (status = 'cancelled' "
            "AND checkpoint_b_outcome = 'allow' "
            "AND checkpoint_b_snapshot_id IS NOT NULL "
            "AND cancellation_requested_at IS NOT NULL AND finished_at IS NOT NULL)"
            ")",
            name="valid_execution_cross_field_invariants",
        ),
        UniqueConstraint(
            "assessment_id",
            "attempt_number",
            name="uq_assessment_executions_attempt",
        ),
        Index(
            "uq_assessment_executions_one_active_standalone",
            "assessment_id",
            unique=True,
            sqlite_where=text(f"run_id IS NULL AND {ACTIVE_STATUSES_SQL}"),
            postgresql_where=text(f"run_id IS NULL AND {ACTIVE_STATUSES_SQL}"),
        ),
        Index(
            "uq_assessment_executions_one_active_per_slot",
            "run_id",
            "tool_slot_index",
            unique=True,
            sqlite_where=text(f"run_id IS NOT NULL AND {ACTIVE_STATUSES_SQL}"),
            postgresql_where=text(f"run_id IS NOT NULL AND {ACTIVE_STATUSES_SQL}"),
        ),
        Index(
            "uq_assessment_executions_launch_decision",
            "launch_decision_id",
            unique=True,
            sqlite_where=text("launch_decision_id IS NOT NULL"),
            postgresql_where=text("launch_decision_id IS NOT NULL"),
        ),
        Index("ix_assessment_executions_run_slot", "run_id", "tool_slot_index"),
        Index("ix_assessment_executions_assessment_created", "assessment_id", "created_at"),
        Index("ix_assessment_executions_status", "status"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )
    assessment_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("assessments.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    engagement_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("engagements.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    target_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("targets.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False)
    checkpoint_a_snapshot_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("policy_snapshots.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    checkpoint_b_snapshot_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("policy_snapshots.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    checkpoint_b_outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    checkpoint_b_reason_codes_json: Mapped[list[str]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    allows_execution: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("0"),
    )
    tool_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_version: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_image_digest: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tool_config_json: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    worker_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    container_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    network_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cleanup_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="not_started",
        server_default=text("'not_started'"),
    )
    timeout_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=300,
        server_default=text("300"),
    )
    cancellation_requested_at: Mapped[datetime | None] = mapped_column(
        UTCDateTime(),
        nullable=True,
    )
    cancellation_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    run_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("assessment_runs.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    tool_slot_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tool_profile_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    tool_environment_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    tool_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    llm_provider_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    llm_model_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Daemon that owns this execution's resources; NULL is legacy rootful.
    runtime_kind: Mapped[str | None] = mapped_column(String(16), nullable=True)
    daemon_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # The fence decision that authorized RUNNING (migration 0023); set once, in the same
    # UPDATE as PREPARING -> RUNNING. Never a launch authority by itself.
    launch_decision_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    # ADR-020 (migration 0021). Written once at insert by the repository, derived from the closed
    # adapter registry (never caller-supplied) and immutable thereafter (DB triggers).
    execution_class: Mapped[str] = mapped_column(
        String(16), nullable=False, default="unclassified", server_default="unclassified"
    )
    network_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="unrecorded", server_default="unrecorded"
    )
