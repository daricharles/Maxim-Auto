"""ORM model for durable, retryable execution cleanup state (migration 0016)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, Index, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime


class ExecutionCleanupTaskModel(Base):
    __tablename__ = "execution_cleanup_tasks"
    __table_args__ = (
        CheckConstraint("runtime_kind IN ('rootful', 'rootless')", name="valid_task_runtime"),
        CheckConstraint(
            "state IN ('pending', 'verified', 'failed', 'ownership_unknown')",
            name="valid_task_state",
        ),
        Index("ix_execution_cleanup_tasks_state", "state"),
    )

    execution_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("assessment_executions.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    runtime_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    last_error: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
