"""Persistence repository for durable local application preferences."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.app_preferences import SINGLETON_PREFERENCES_ID, AppPreferencesModel
from app.domain.preferences import AppPreferencesRecord, ThemePreference


def _to_domain(model: AppPreferencesModel) -> AppPreferencesRecord:
    return AppPreferencesRecord(
        theme=ThemePreference(model.theme),
        updated_at=model.updated_at,
    )


def _normalize_utc(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


class PreferencesRepository(Protocol):
    """Narrowly scoped persistence contract for local application preferences."""

    async def get_preferences(self) -> AppPreferencesRecord | None:
        """Return persisted preferences if present, or None when using defaults."""
        ...

    async def upsert_theme(
        self,
        theme: ThemePreference,
        updated_at: datetime,
        *,
        commit: bool = True,
    ) -> AppPreferencesRecord:
        """Persist the selected theme preference on the singleton preferences row."""
        ...

    async def commit(self) -> None:
        """Commit the current transaction."""
        ...

    async def rollback(self) -> None:
        """Roll back the current transaction."""
        ...


class SQLAlchemyPreferencesRepository:
    """SQLAlchemy 2.x implementation of `PreferencesRepository`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_preferences(self) -> AppPreferencesRecord | None:
        stmt = select(AppPreferencesModel).where(AppPreferencesModel.id == SINGLETON_PREFERENCES_ID)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def upsert_theme(
        self,
        theme: ThemePreference,
        updated_at: datetime,
        *,
        commit: bool = True,
    ) -> AppPreferencesRecord:
        utc_now = _normalize_utc(updated_at)
        stmt = select(AppPreferencesModel).where(AppPreferencesModel.id == SINGLETON_PREFERENCES_ID)
        row = (await self._session.execute(stmt)).scalar_one_or_none()

        if row is None:
            row = AppPreferencesModel(
                id=SINGLETON_PREFERENCES_ID,
                theme=theme.value,
                updated_at=utc_now,
            )
            self._session.add(row)
            try:
                if commit:
                    await self._session.commit()
                    await self._session.refresh(row)
                else:
                    await self._session.flush()
            except IntegrityError:
                # Handle concurrent first-time initialization cleanly.
                await self._session.rollback()
                existing = (await self._session.execute(stmt)).scalar_one()
                existing.theme = theme.value
                existing.updated_at = utc_now
                if commit:
                    await self._session.commit()
                    await self._session.refresh(existing)
                else:
                    await self._session.flush()
                return _to_domain(existing)
            return _to_domain(row)

        row.theme = theme.value
        row.updated_at = utc_now
        if commit:
            await self._session.commit()
            await self._session.refresh(row)
        else:
            await self._session.flush()
        return _to_domain(row)

    async def commit(self) -> None:
        await self._session.commit()

    async def rollback(self) -> None:
        await self._session.rollback()
