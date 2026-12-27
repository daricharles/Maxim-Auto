"""SQLAlchemy ORM models for engagements, engagement-owned targets, and authorizations."""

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
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime


class EngagementModel(Base):
    """Persistent security assessment engagement."""

    __tablename__ = "engagements"
    __table_args__ = (
        CheckConstraint(
            "status IN ('draft', 'active', 'completed', 'archived')",
            name="valid_status",
        ),
        CheckConstraint(
            "redirect_policy IN ('deny', 'allow_in_scope')",
            name="valid_redirect_policy",
        ),
        Index("ix_engagements_status_created", "status", "created_at"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid4()),
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="draft",
        server_default="draft",
    )
    allow_private_targets: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("0"),
    )
    redirect_policy: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="deny",
        server_default="deny",
    )
    # Owner-set c0 lab flag (migration 0026): 0 denies. Locked by triggers once used or active.
    lab_host_attested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("0")
    )
    # ADR-020 (migration 0021). Stored only: nothing consults it yet and no API sets it.
    permitted_execution_classes_json: Mapped[list[str]] = mapped_column(
        JSON, nullable=False, default=lambda: ["simulation"], server_default='["simulation"]'
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class TargetModel(Base):
    """Persistent target asset strictly owned by a single engagement."""

    __tablename__ = "targets"
    __table_args__ = (
        CheckConstraint(
            "target_type IN ('hostname', 'ip', 'cidr', 'url')",
            name="valid_target_type",
        ),
        UniqueConstraint(
            "engagement_id",
            "target_type",
            "value",
            name="uq_targets_engagement_type_value",
        ),
        Index("ix_targets_engagement_created", "engagement_id", "created_at"),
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
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    target_type: Mapped[str] = mapped_column(String(16), nullable=False)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class AuthorizationRecordModel(Base):
    """Persistent authorization documentation record owned by a single engagement."""

    __tablename__ = "authorization_records"
    __table_args__ = (
        CheckConstraint(
            "valid_from IS NULL OR valid_until IS NULL OR valid_until > valid_from",
            name="valid_date_window",
        ),
        Index("ix_authorization_records_engagement_created", "engagement_id", "created_at"),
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
    authorization_reference: Mapped[str | None] = mapped_column(String(256), nullable=True)
    authorized_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    valid_from: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    valid_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
