"""Persistence repository for engagement-owned targets."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.db.models.engagement import TargetModel
from app.domain.engagements import TargetRecord, TargetType


def _to_domain(model: TargetModel) -> TargetRecord:
    return TargetRecord(
        id=model.id,
        engagement_id=model.engagement_id,
        name=model.name,
        target_type=TargetType(model.target_type),
        value=model.value,
        description=model.description,
        created_at=model.created_at,
        updated_at=model.updated_at,
    )


def _normalize_utc(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


class TargetRepository(Protocol):
    """Persistence contract for targets strictly scoped to an engagement."""

    async def create(
        self,
        *,
        engagement_id: str,
        name: str,
        target_type: TargetType,
        value: str,
        description: str | None,
        now: datetime,
        commit: bool = True,
    ) -> TargetRecord: ...

    async def get_by_id_for_engagement(
        self,
        engagement_id: str,
        target_id: str,
    ) -> TargetRecord | None: ...

    async def list_by_engagement(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[TargetRecord], int]: ...

    async def list_all_for_engagement(
        self,
        engagement_id: str,
    ) -> list[TargetRecord]: ...

    async def update_for_engagement(
        self,
        engagement_id: str,
        target_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        description_provided: bool = False,
        updated_at: datetime,
        commit: bool = True,
    ) -> TargetRecord | None: ...

    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...


class SQLAlchemyTargetRepository:
    """SQLAlchemy 2.x implementation of `TargetRepository`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        engagement_id: str,
        name: str,
        target_type: TargetType,
        value: str,
        description: str | None,
        now: datetime,
        commit: bool = True,
    ) -> TargetRecord:
        utc_now = _normalize_utc(now)
        row = TargetModel(
            id=str(uuid4()),
            engagement_id=engagement_id,
            name=name,
            target_type=target_type.value,
            value=value,
            description=description,
            created_at=utc_now,
            updated_at=utc_now,
        )
        self._session.add(row)
        try:
            if commit:
                await self._session.commit()
                await self._session.refresh(row)
            else:
                await self._session.flush()
        except IntegrityError as exc:
            await self._session.rollback()
            raise ConflictError(
                "A target with the same type and canonical value already exists in this engagement."
            ) from exc
        return _to_domain(row)

    async def get_by_id_for_engagement(
        self,
        engagement_id: str,
        target_id: str,
    ) -> TargetRecord | None:
        stmt = select(TargetModel).where(
            TargetModel.id == target_id,
            TargetModel.engagement_id == engagement_id,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def list_by_engagement(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[TargetRecord], int]:
        count_stmt = (
            select(func.count())
            .select_from(TargetModel)
            .where(TargetModel.engagement_id == engagement_id)
        )
        total = int((await self._session.execute(count_stmt)).scalar_one())

        rows_stmt = (
            select(TargetModel)
            .where(TargetModel.engagement_id == engagement_id)
            .order_by(TargetModel.created_at.desc(), TargetModel.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([_to_domain(row) for row in rows], total)

    async def list_all_for_engagement(
        self,
        engagement_id: str,
    ) -> list[TargetRecord]:
        stmt = (
            select(TargetModel)
            .where(TargetModel.engagement_id == engagement_id)
            .order_by(TargetModel.created_at.asc(), TargetModel.id.asc())
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_to_domain(row) for row in rows]

    async def update_for_engagement(
        self,
        engagement_id: str,
        target_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        description_provided: bool = False,
        updated_at: datetime,
        commit: bool = True,
    ) -> TargetRecord | None:
        stmt = select(TargetModel).where(
            TargetModel.id == target_id,
            TargetModel.engagement_id == engagement_id,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None

        if name is not None:
            row.name = name
        if description_provided:
            row.description = description
        row.updated_at = _normalize_utc(updated_at)

        if commit:
            await self._session.commit()
            await self._session.refresh(row)
        else:
            await self._session.flush()
        return _to_domain(row)

    async def commit(self) -> None:
        try:
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise ConflictError(
                "A target with the same type and canonical value already exists in this engagement."
            ) from exc

    async def rollback(self) -> None:
        await self._session.rollback()
