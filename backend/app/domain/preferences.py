"""Domain models for narrowly scoped local application preferences."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class ThemePreference(StrEnum):
    """Supported desktop theme preferences."""

    SYSTEM = "system"
    LIGHT = "light"
    DARK = "dark"


@dataclass(frozen=True, slots=True)
class AppPreferencesRecord:
    """Domain representation of durable application preferences."""

    theme: ThemePreference = ThemePreference.SYSTEM
    updated_at: datetime | None = None
