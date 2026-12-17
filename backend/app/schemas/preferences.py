"""Validated Pydantic schemas for narrowly scoped application preferences."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.domain.preferences import AppPreferencesRecord, ThemePreference


class PreferencesRead(BaseModel):
    """Typed preferences response returned by GET/PUT /api/v1/settings/preferences."""

    model_config = ConfigDict(extra="forbid")

    theme: ThemePreference
    updated_at: datetime | None = None

    @classmethod
    def from_domain(cls, record: AppPreferencesRecord) -> PreferencesRead:
        return cls(
            theme=record.theme,
            updated_at=record.updated_at,
        )


class PreferencesUpdate(BaseModel):
    """Strictly validated preferences update payload."""

    model_config = ConfigDict(extra="forbid")

    theme: ThemePreference
