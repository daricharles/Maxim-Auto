"""Application service for narrowly scoped local preferences."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from app.core.exceptions import ValidationAppError
from app.domain.audit import AuditOutcome
from app.domain.preferences import AppPreferencesRecord, ThemePreference
from app.repositories.preferences_repository import PreferencesRepository
from app.services.audit_service import AuditService

logger = logging.getLogger(__name__)


class PreferencesService:
    """Business logic and validation for durable application preferences."""

    def __init__(
        self,
        repository: PreferencesRepository,
        audit_service: AuditService | None = None,
    ) -> None:
        self._repository = repository
        self._audit_service = audit_service

    async def get_preferences(self) -> AppPreferencesRecord:
        """Return persisted preferences or safe defaults when none have been saved."""
        stored = await self._repository.get_preferences()
        if stored is None:
            return AppPreferencesRecord(theme=ThemePreference.SYSTEM, updated_at=None)
        return stored

    async def update_theme(
        self,
        theme: ThemePreference | str,
        *,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> AppPreferencesRecord:
        """Validate and persist the user's theme preference."""
        validated = _validate_theme(theme)
        previous = await self._repository.get_preferences()
        previous_theme = previous.theme.value if previous is not None else None

        try:
            saved = await self._repository.upsert_theme(
                validated,
                datetime.now(UTC),
                commit=False,
            )

            if self._audit_service is not None and previous_theme != saved.theme.value:
                await self._audit_service.record_event(
                    event_type="preferences.theme_updated",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="app_preferences",
                    resource_id="default",
                    metadata={
                        "previous_theme": previous_theme or ThemePreference.SYSTEM.value,
                        "theme": saved.theme.value,
                    },
                    commit=False,
                )

            await self._repository.commit()
        except Exception:
            await self._repository.rollback()
            raise

        logger.info(
            "Application theme preference updated",
            extra={
                "theme": saved.theme.value,
                "previous_theme": previous_theme,
            },
        )

        return saved


def _validate_theme(raw: ThemePreference | str) -> ThemePreference:
    if isinstance(raw, ThemePreference):
        return raw
    if not isinstance(raw, str):
        raise ValidationAppError("Theme preference must be one of: system, light, dark.")
    try:
        return ThemePreference(raw)
    except ValueError as exc:
        raise ValidationAppError("Theme preference must be one of: system, light, dark.") from exc
