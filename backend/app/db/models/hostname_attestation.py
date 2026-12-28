"""ORM model for HTTPS hostname-scope attestations (migration 0028, ADR-020 §26)."""

from __future__ import annotations

from datetime import datetime
from uuid import uuid4

from sqlalchemy import JSON, CheckConstraint, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime


class HostnameScopeAttestationModel(Base):
    __tablename__ = "hostname_scope_attestations"
    __table_args__ = (
        CheckConstraint("valid_until > valid_from", name="valid_attestation_window"),
        CheckConstraint("length(trim(evidence)) > 0", name="attestation_evidence_present"),
        CheckConstraint(
            "length(content_hash) = 64 AND content_hash NOT GLOB '*[^0-9a-f]*'",
            name="valid_attestation_hash",
        ),
        Index("ix_hostname_attestations_engagement_ip", "engagement_id", "pinned_ip"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    engagement_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("engagements.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    pinned_ip: Mapped[str] = mapped_column(String(15), nullable=False)
    hostnames_json: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    attested_by: Mapped[str] = mapped_column(String(256), nullable=False)
    valid_from: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    valid_until: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
