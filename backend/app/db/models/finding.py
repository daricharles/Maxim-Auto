"""SQLAlchemy ORM models for execution evidence artifacts and structured findings (Gate D)."""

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
    Text,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime


class ExecutionEvidenceModel(Base):
    """Persisted metadata and SHA-256 hash for a bounded raw execution evidence artifact."""

    __tablename__ = "execution_evidence"
    __table_args__ = (
        CheckConstraint(
            "artifact_kind IN ('stdout_raw', 'stderr_raw', 'structured_output')",
            name="valid_evidence_artifact_kind",
        ),
        CheckConstraint("size_bytes >= 0", name="valid_evidence_size_bytes"),
        CheckConstraint("hash_algorithm = 'sha256'", name="valid_evidence_hash_algorithm"),
        CheckConstraint("length(sha256_digest) = 64", name="valid_evidence_sha256_length"),
        Index("ix_execution_evidence_execution", "execution_id", "created_at"),
        Index("ix_execution_evidence_assessment", "assessment_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    execution_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("assessment_executions.id", ondelete="RESTRICT"),
        nullable=False,
    )
    assessment_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("assessments.id", ondelete="RESTRICT"),
        nullable=False,
    )
    engagement_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("engagements.id", ondelete="RESTRICT"),
        nullable=False,
    )
    artifact_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    hash_algorithm: Mapped[str] = mapped_column(
        String(16), nullable=False, default="sha256", server_default=text("'sha256'")
    )
    sha256_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_relpath: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class ExecutionFindingModel(Base):
    """Structured scanner finding bound to an execution, assessment, and target."""

    __tablename__ = "execution_findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="valid_finding_severity",
        ),
        Index("ix_execution_findings_execution", "execution_id", "created_at"),
        Index("ix_execution_findings_assessment", "assessment_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    stable_key: Mapped[str] = mapped_column(String(128), nullable=False)
    execution_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("assessment_executions.id", ondelete="RESTRICT"),
        nullable=False,
    )
    assessment_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("assessments.id", ondelete="RESTRICT"),
        nullable=False,
    )
    engagement_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("engagements.id", ondelete="RESTRICT"),
        nullable=False,
    )
    target_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("targets.id", ondelete="RESTRICT"),
        nullable=False,
    )
    scanner_id: Mapped[str] = mapped_column(String(128), nullable=False)
    scanner_version: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    affected_asset: Mapped[str] = mapped_column(String(512), nullable=False)
    is_simulated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )
    evidence_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("execution_evidence.id", ondelete="RESTRICT"),
        nullable=True,
    )
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
