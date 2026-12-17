"""SQLAlchemy ORM model for durable local application preferences."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import CheckConstraint, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime

SINGLETON_PREFERENCES_ID = 1


class AppPreferencesModel(Base):
    """Single-row typed table for durable local desktop preferences.

    Intentionally modeled with explicit typed columns and CHECK constraints
    rather than an arbitrary key/value store. Never stores credentials or secrets.
    """

    __tablename__ = "app_preferences"
    __table_args__ = (
        CheckConstraint("id = 1", name="singleton_id"),
        CheckConstraint("theme IN ('system', 'light', 'dark')", name="valid_theme"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=SINGLETON_PREFERENCES_ID)
    theme: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="system",
        server_default="system",
    )
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
