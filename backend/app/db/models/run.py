"""SQLAlchemy ORM model for multi-tool parent AssessmentRuns (ADR-013)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import JSON, CheckConstraint, ForeignKey, Index, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime

ACTIVE_RUN_STATUSES_SQL = "status IN ('queued', 'running', 'cancelling')"


class AssessmentRunModel(Base):
    """Persisted parent orchestration record linking multiple child executions to one Assessment."""

    __tablename__ = "assessment_runs"
    __table_args__ = (
        CheckConstraint(
            "execution_mode IN ('sequential', 'controlled_parallel')",
            name="valid_run_execution_mode",
        ),
        CheckConstraint(
            "max_concurrency >= 1 AND max_concurrency <= 2",
            name="bounded_run_concurrency",
        ),
        CheckConstraint(
            "execution_mode != 'sequential' OR max_concurrency = 1",
            name="sequential_run_concurrency_one",
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'cancelling', 'completed', "
            "'partial_success', 'failed', 'cancelled')",
            name="valid_run_status",
        ),
        CheckConstraint(
            "preparation_state IN ('preparing', 'ready', 'failed', 'cancelled')",
            name="valid_run_preparation_state",
        ),
        CheckConstraint(
            "execution_class IN ('unclassified', 'simulation', 'real')",
            name="valid_run_execution_class",
        ),
        CheckConstraint("total_children >= 1 AND total_children <= 8", name="bounded_run_children"),
        CheckConstraint("completed_children >= 0", name="nonneg_completed_children"),
        CheckConstraint("failed_children >= 0", name="nonneg_failed_children"),
        CheckConstraint("cancelled_children >= 0", name="nonneg_cancelled_children"),
        CheckConstraint("blocked_children >= 0", name="nonneg_blocked_children"),
        Index(
            "uq_assessment_runs_one_active",
            "assessment_id",
            unique=True,
            sqlite_where=text(ACTIVE_RUN_STATUSES_SQL),
            postgresql_where=text(ACTIVE_RUN_STATUSES_SQL),
        ),
        Index("ix_assessment_runs_assessment_created", "assessment_id", "created_at"),
        Index("ix_assessment_runs_status", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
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
    execution_mode: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="sequential",
        server_default=text("'sequential'"),
    )
    max_concurrency: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
        server_default=text("1"),
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    preparation_state: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="ready",
        server_default=text("'ready'"),
    )
    execution_class: Mapped[str] = mapped_column(
        String(16), nullable=False, default="unclassified", server_default="unclassified"
    )
    selected_tools_json: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    total_children: Mapped[int] = mapped_column(Integer, nullable=False)
    completed_children: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    failed_children: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    cancelled_children: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    blocked_children: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    cancellation_requested_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    cancellation_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
