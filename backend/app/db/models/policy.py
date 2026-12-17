"""SQLAlchemy ORM model for engagement-owned scope exclusions (Phase 3B.1)."""

from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from sqlalchemy import (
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


class ScopeExclusionModel(Base):
    """Persistent scope exclusion strictly owned by a single engagement."""

    __tablename__ = "scope_exclusions"
    __table_args__ = (
        CheckConstraint(
            "exclusion_type IN ('hostname', 'ip', 'cidr', 'url')",
            name="valid_exclusion_type",
        ),
        CheckConstraint(
            "exclusion_type = 'hostname' OR include_subdomains = 0",
            name="subdomains_hostname_only",
        ),
        UniqueConstraint(
            "engagement_id",
            "exclusion_type",
            "canonical_value",
            "include_subdomains",
            name="uq_scope_exclusions_engagement_type_value_subdomains",
        ),
        Index("ix_scope_exclusions_engagement_created", "engagement_id", "created_at"),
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
    exclusion_type: Mapped[str] = mapped_column(String(16), nullable=False)
    submitted_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    canonical_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    include_subdomains: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default=text("0"),
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
