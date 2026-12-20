"""Emergency-stop latch, controlling session, request ledger and unverified work (0018)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, Integer, String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime


class ControlStateModel(Base):
    __tablename__ = "control_state"
    __table_args__ = (CheckConstraint("id = 1", name="single_control_state"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    stop_latched: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("0"))
    stop_requested_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    stop_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)


class ControlSessionModel(Base):
    __tablename__ = "control_session"
    __table_args__ = (
        CheckConstraint("id = 1", name="single_control_session"),
        CheckConstraint(
            "state IN ('active', 'recovering', 'expired', 'released')", name="valid_session_state"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    session_id: Mapped[str] = mapped_column(String(36), nullable=False)
    epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    secret_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class RequestLedgerModel(Base):
    """One row per state-changing request. Request bodies are never stored."""

    __tablename__ = "request_ledger"
    __table_args__ = (
        CheckConstraint(
            "state IN ('in_progress', 'completed', 'rejected', 'outcome_unknown')",
            name="valid_request_state",
        ),
    )

    key: Mapped[str] = mapped_column(String(36), primary_key=True)
    method: Mapped[str] = mapped_column(String(8), nullable=False)
    path: Mapped[str] = mapped_column(String(512), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class UnverifiedWorkModel(Base):
    """Work whose end could not be proven, such as a killed image build."""

    __tablename__ = "unverified_work"

    kind: Mapped[str] = mapped_column(String(32), primary_key=True)
    item_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    reason: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
