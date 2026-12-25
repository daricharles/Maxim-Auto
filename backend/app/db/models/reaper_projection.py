"""ORM model for append-only reaper attestation projections (migration 0025)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import JSON, CheckConstraint, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime

_STATES = "'registered', 'pending', 'failed', 'ownership_unknown', 'verified'"


class ReaperAttestationProjectionModel(Base):
    __tablename__ = "reaper_attestation_projections"
    __table_args__ = (
        UniqueConstraint(
            "execution_id",
            "installation_id",
            "ledger_epoch",
            "attestation_seq",
            name="uq_reaper_projection_seq",
        ),
        CheckConstraint(f"attested_state IN ({_STATES})", name="valid_attested_state"),
        CheckConstraint(f"projected_state IN ({_STATES})", name="valid_projected_state"),
        CheckConstraint("attestation_seq >= 1", name="valid_attestation_seq"),
        Index("ix_reaper_projections_execution", "execution_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    execution_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessment_executions.id", ondelete="RESTRICT"), nullable=False
    )
    installation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    ledger_epoch: Mapped[str] = mapped_column(String(128), nullable=False)
    attestation_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    attested_state: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(String(128), nullable=False)
    witnesses: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    ledger_head_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    issued_boot_id: Mapped[str] = mapped_column(String(64), nullable=False)
    record_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_state: Mapped[str] = mapped_column(String(32), nullable=False)
    projected_state: Mapped[str] = mapped_column(String(32), nullable=False)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
