"""Persistence repository for engagement-owned authorization records."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.db.models.engagement import AuthorizationRecordModel
from app.domain.engagements import AuthorizationRecord


def _to_domain(model: AuthorizationRecordModel) -> AuthorizationRecord:
    return AuthorizationRecord(
        id=model.id,
        engagement_id=model.engagement_id,
        authorization_reference=model.authorization_reference,
        authorized_by=model.authorized_by,
        valid_from=model.valid_from,
        valid_until=model.valid_until,
        notes=model.notes,
        created_at=model.created_at,
        updated_at=model.updated_at,
        revoked_at=model.revoked_at,
    )


def _normalize_utc(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


def _normalize_optional_utc(timestamp: datetime | None) -> datetime | None:
    return _normalize_utc(timestamp) if timestamp is not None else None


class AuthorizationRepository(Protocol):
    """Persistence contract for engagement-owned authorization documentation records."""

    async def create(
        self,
        *,
        engagement_id: str,
        authorization_reference: str | None,
        authorized_by: str | None,
        valid_from: datetime | None,
        valid_until: datetime | None,
        notes: str | None,
        now: datetime,
        commit: bool = True,
    ) -> AuthorizationRecord: ...

    async def get_by_id_for_engagement(
        self,
        engagement_id: str,
        authorization_id: str,
    ) -> AuthorizationRecord | None: ...

    async def list_by_engagement(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuthorizationRecord], int]: ...

    async def update_for_engagement(
        self,
        engagement_id: str,
        authorization_id: str,
        *,
        authorization_reference: str | None = None,
        authorization_reference_provided: bool = False,
        authorized_by: str | None = None,
        authorized_by_provided: bool = False,
        valid_from: datetime | None = None,
        valid_from_provided: bool = False,
        valid_until: datetime | None = None,
        valid_until_provided: bool = False,
        notes: str | None = None,
        notes_provided: bool = False,
        updated_at: datetime,
        commit: bool = True,
    ) -> AuthorizationRecord | None: ...

    async def list_all_for_engagement(
        self,
        engagement_id: str,
    ) -> list[AuthorizationRecord]: ...

    async def revoke_for_engagement(
        self,
        engagement_id: str,
        authorization_id: str,
        *,
        revoked_at: datetime,
        commit: bool = True,
    ) -> AuthorizationRecord | None: ...

    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...


class SQLAlchemyAuthorizationRepository:
    """SQLAlchemy 2.x implementation of `AuthorizationRepository`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        engagement_id: str,
        authorization_reference: str | None,
        authorized_by: str | None,
        valid_from: datetime | None,
        valid_until: datetime | None,
        notes: str | None,
        now: datetime,
        commit: bool = True,
    ) -> AuthorizationRecord:
        utc_now = _normalize_utc(now)
        row = AuthorizationRecordModel(
            id=str(uuid4()),
            engagement_id=engagement_id,
            authorization_reference=authorization_reference,
            authorized_by=authorized_by,
            valid_from=_normalize_optional_utc(valid_from),
            valid_until=_normalize_optional_utc(valid_until),
            notes=notes,
            created_at=utc_now,
            updated_at=utc_now,
        )
        self._session.add(row)
        if commit:
            await self._session.commit()
            await self._session.refresh(row)
        else:
            await self._session.flush()
        return _to_domain(row)

    async def get_by_id_for_engagement(
        self,
        engagement_id: str,
        authorization_id: str,
    ) -> AuthorizationRecord | None:
        stmt = select(AuthorizationRecordModel).where(
            AuthorizationRecordModel.id == authorization_id,
            AuthorizationRecordModel.engagement_id == engagement_id,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def list_by_engagement(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuthorizationRecord], int]:
        count_stmt = (
            select(func.count())
            .select_from(AuthorizationRecordModel)
            .where(AuthorizationRecordModel.engagement_id == engagement_id)
        )
        total = int((await self._session.execute(count_stmt)).scalar_one())

        rows_stmt = (
            select(AuthorizationRecordModel)
            .where(AuthorizationRecordModel.engagement_id == engagement_id)
            .order_by(
                AuthorizationRecordModel.created_at.desc(),
                AuthorizationRecordModel.id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([_to_domain(row) for row in rows], total)

    async def update_for_engagement(
        self,
        engagement_id: str,
        authorization_id: str,
        *,
        authorization_reference: str | None = None,
        authorization_reference_provided: bool = False,
        authorized_by: str | None = None,
        authorized_by_provided: bool = False,
        valid_from: datetime | None = None,
        valid_from_provided: bool = False,
        valid_until: datetime | None = None,
        valid_until_provided: bool = False,
        notes: str | None = None,
        notes_provided: bool = False,
        updated_at: datetime,
        commit: bool = True,
    ) -> AuthorizationRecord | None:
        stmt = select(AuthorizationRecordModel).where(
            AuthorizationRecordModel.id == authorization_id,
            AuthorizationRecordModel.engagement_id == engagement_id,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        if row.revoked_at is not None:
            raise ConflictError(
                "Revoked authorization records are immutable and cannot be updated or reactivated."
            )

        if authorization_reference_provided:
            row.authorization_reference = authorization_reference
        if authorized_by_provided:
            row.authorized_by = authorized_by
        if valid_from_provided:
            row.valid_from = _normalize_optional_utc(valid_from)
        if valid_until_provided:
            row.valid_until = _normalize_optional_utc(valid_until)
        if notes_provided:
            row.notes = notes
        row.updated_at = _normalize_utc(updated_at)

        if commit:
            await self._session.commit()
            await self._session.refresh(row)
        else:
            await self._session.flush()
        return _to_domain(row)

    async def list_all_for_engagement(
        self,
        engagement_id: str,
    ) -> list[AuthorizationRecord]:
        stmt = (
            select(AuthorizationRecordModel)
            .where(AuthorizationRecordModel.engagement_id == engagement_id)
            .order_by(
                AuthorizationRecordModel.created_at.asc(),
                AuthorizationRecordModel.id.asc(),
            )
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_to_domain(row) for row in rows]

    async def revoke_for_engagement(
        self,
        engagement_id: str,
        authorization_id: str,
        *,
        revoked_at: datetime,
        commit: bool = True,
    ) -> AuthorizationRecord | None:
        stmt = select(AuthorizationRecordModel).where(
            AuthorizationRecordModel.id == authorization_id,
            AuthorizationRecordModel.engagement_id == engagement_id,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        if row.revoked_at is not None:
            raise ConflictError("Authorization record is already revoked.")

        utc_revoked = _normalize_utc(revoked_at)
        row.revoked_at = utc_revoked
        row.updated_at = utc_revoked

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
