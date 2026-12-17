"""Persistence repository for engagement-owned scope exclusions (Phase 3B.1)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.db.models.policy import ScopeExclusionModel
from app.domain.engagements import TargetType
from app.domain.policy import ScopeExclusionRecord


def _to_domain(model: ScopeExclusionModel) -> ScopeExclusionRecord:
    return ScopeExclusionRecord(
        id=model.id,
        engagement_id=model.engagement_id,
        exclusion_type=TargetType(model.exclusion_type),
        submitted_value=model.submitted_value,
        canonical_value=model.canonical_value,
        include_subdomains=bool(model.include_subdomains),
        description=model.description,
        created_at=model.created_at,
        updated_at=model.updated_at,
    )


def _normalize_utc(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


class ScopeExclusionRepository(Protocol):
    """Persistence contract for scope exclusions strictly owned by an engagement."""

    async def create(
        self,
        *,
        engagement_id: str,
        exclusion_type: TargetType,
        submitted_value: str,
        canonical_value: str,
        include_subdomains: bool,
        description: str | None,
        now: datetime,
        commit: bool = True,
    ) -> ScopeExclusionRecord: ...

    async def get_by_id_for_engagement(
        self,
        engagement_id: str,
        exclusion_id: str,
    ) -> ScopeExclusionRecord | None: ...

    async def list_by_engagement(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[ScopeExclusionRecord], int]: ...

    async def list_all_for_engagement(
        self,
        engagement_id: str,
    ) -> list[ScopeExclusionRecord]: ...

    async def update_description_for_engagement(
        self,
        engagement_id: str,
        exclusion_id: str,
        *,
        description: str | None,
        updated_at: datetime,
        commit: bool = True,
    ) -> ScopeExclusionRecord | None: ...

    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...


class SQLAlchemyScopeExclusionRepository:
    """SQLAlchemy 2.x implementation of `ScopeExclusionRepository`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        engagement_id: str,
        exclusion_type: TargetType,
        submitted_value: str,
        canonical_value: str,
        include_subdomains: bool,
        description: str | None,
        now: datetime,
        commit: bool = True,
    ) -> ScopeExclusionRecord:
        utc_now = _normalize_utc(now)
        row = ScopeExclusionModel(
            id=str(uuid4()),
            engagement_id=engagement_id,
            exclusion_type=exclusion_type.value,
            submitted_value=submitted_value,
            canonical_value=canonical_value,
            include_subdomains=include_subdomains,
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
                "An identical canonical exclusion already exists in this engagement."
            ) from exc
        return _to_domain(row)

    async def get_by_id_for_engagement(
        self,
        engagement_id: str,
        exclusion_id: str,
    ) -> ScopeExclusionRecord | None:
        stmt = select(ScopeExclusionModel).where(
            ScopeExclusionModel.id == exclusion_id,
            ScopeExclusionModel.engagement_id == engagement_id,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def list_by_engagement(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[ScopeExclusionRecord], int]:
        count_stmt = (
            select(func.count())
            .select_from(ScopeExclusionModel)
            .where(ScopeExclusionModel.engagement_id == engagement_id)
        )
        total = int((await self._session.execute(count_stmt)).scalar_one())

        rows_stmt = (
            select(ScopeExclusionModel)
            .where(ScopeExclusionModel.engagement_id == engagement_id)
            .order_by(ScopeExclusionModel.created_at.desc(), ScopeExclusionModel.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([_to_domain(row) for row in rows], total)

    async def list_all_for_engagement(
        self,
        engagement_id: str,
    ) -> list[ScopeExclusionRecord]:
        stmt = (
            select(ScopeExclusionModel)
            .where(ScopeExclusionModel.engagement_id == engagement_id)
            .order_by(ScopeExclusionModel.created_at.asc(), ScopeExclusionModel.id.asc())
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_to_domain(row) for row in rows]

    async def update_description_for_engagement(
        self,
        engagement_id: str,
        exclusion_id: str,
        *,
        description: str | None,
        updated_at: datetime,
        commit: bool = True,
    ) -> ScopeExclusionRecord | None:
        stmt = select(ScopeExclusionModel).where(
            ScopeExclusionModel.id == exclusion_id,
            ScopeExclusionModel.engagement_id == engagement_id,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None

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
                "An identical canonical exclusion already exists in this engagement."
            ) from exc

    async def rollback(self) -> None:
        await self._session.rollback()
