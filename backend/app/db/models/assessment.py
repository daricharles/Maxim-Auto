"""SQLAlchemy ORM model for policy-gated security assessments (Phase 3C.1)."""

from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    String,
    Text,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime


class AssessmentModel(Base):
    """Persisted policy-gated assessment request bound to one engagement and registered target."""

    __tablename__ = "assessments"
    __table_args__ = (
        CheckConstraint(
            "status IN ('policy_verified', 'policy_denied', 'policy_indeterminate', 'cancelled')",
            name="valid_assessment_status",
        ),
        CheckConstraint(
            "checkpoint_a_outcome IN ('allow', 'deny', 'indeterminate')",
            name="valid_checkpoint_a_outcome",
        ),
        CheckConstraint(
            "allows_execution = 0",
            name="execution_disabled_phase_3c",
        ),
        CheckConstraint(
            "("
            "(status = 'policy_verified' AND checkpoint_a_outcome = 'allow' "
            "AND checkpoint_a_snapshot_id IS NOT NULL "
            "AND cancelled_at IS NULL AND cancellation_reason IS NULL) "
            "OR (status = 'policy_denied' AND checkpoint_a_outcome = 'deny' "
            "AND cancelled_at IS NULL AND cancellation_reason IS NULL) "
            "OR (status = 'policy_indeterminate' AND checkpoint_a_outcome = 'indeterminate' "
            "AND cancelled_at IS NULL AND cancellation_reason IS NULL) "
            "OR (status = 'cancelled' AND checkpoint_a_outcome = 'allow' "
            "AND checkpoint_a_snapshot_id IS NOT NULL AND cancelled_at IS NOT NULL)"
            ")",
            name="valid_assessment_cross_field_invariants",
        ),
        Index("ix_assessments_engagement_created", "engagement_id", "created_at"),
        Index("ix_assessments_engagement_status", "engagement_id", "status"),
        Index(
            "ix_assessments_engagement_deleted_created",
            "engagement_id",
            "deleted_at",
            "created_at",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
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
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    checkpoint_a_outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    checkpoint_a_reason_codes_json: Mapped[list[str]] = mapped_column(
        JSON,
        nullable=False,
        default=list,
    )
    checkpoint_a_snapshot_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("policy_snapshots.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    allows_execution: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("0"),
    )
    cancelled_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    cancellation_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
