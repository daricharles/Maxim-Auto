"""Durable report destination setting (a single row)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import CheckConstraint, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, UTCDateTime

SINGLETON_REPORT_SETTINGS_ID = 1


class ReportSettingsModel(Base):
    __tablename__ = "report_settings"
    __table_args__ = (
        CheckConstraint("id = 1", name="report_settings_singleton"),
        CheckConstraint(
            "report_directory IS NULL OR length(trim(report_directory)) > 0",
            name="report_directory_not_blank",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=SINGLETON_REPORT_SETTINGS_ID)
    report_directory: Mapped[str | None] = mapped_column(String(4096), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
