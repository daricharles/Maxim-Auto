"""ORM model for the persisted reaper ledger checkpoint (migration 0027, ADR-020 §22.18)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import CheckConstraint, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime


class ReaperLedgerCheckpointModel(Base):
    __tablename__ = "reaper_ledger_checkpoints"
    __table_args__ = (
        CheckConstraint("seq >= 0", name="valid_checkpoint_seq"),
        CheckConstraint(
            "length(head_hash) = 64 AND head_hash NOT GLOB '*[^0-9a-f]*'",
            name="valid_checkpoint_head_hash",
        ),
        CheckConstraint("ledger_epoch = lower(ledger_epoch)", name="valid_checkpoint_epoch"),
    )

    installation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    ledger_epoch: Mapped[str] = mapped_column(String(128), primary_key=True)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    head_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    reaper_boot_id: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
