"""Persistence repository for security assessment engagements."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.engagement import EngagementModel
from app.domain.engagements import EngagementRecord, EngagementStatus, RedirectPolicy


def _to_domain(model: EngagementModel) -> EngagementRecord:
    return EngagementRecord(
        id=model.id,
        name=model.name,
        description=model.description,
        status=EngagementStatus(model.status),
        created_at=model.created_at,
        updated_at=model.updated_at,
        allow_private_targets=bool(model.allow_private_targets),
        redirect_policy=RedirectPolicy(model.redirect_policy),
        lab_host_attested=bool(model.lab_host_attested),
    )


def _normalize_utc(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


class EngagementRepository(Protocol):
    """Persistence contract for engagements."""

    async def create(
        self,
        *,
        name: str,
        description: str | None,
        status: EngagementStatus,
        now: datetime,
        commit: bool = True,
    ) -> EngagementRecord: ...

    async def get_by_id(self, engagement_id: str) -> EngagementRecord | None: ...

    async def list_engagements(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: EngagementStatus | None = None,
    ) -> tuple[list[EngagementRecord], int]: ...

    async def update(
        self,
        engagement_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        description_provided: bool = False,
        status: EngagementStatus | None = None,
        updated_at: datetime,
        commit: bool = True,
    ) -> EngagementRecord | None: ...

    async def update_policy_settings(
        self,
        engagement_id: str,
        *,
        allow_private_targets: bool | None = None,
        redirect_policy: RedirectPolicy | None = None,
        updated_at: datetime,
        commit: bool = True,
    ) -> EngagementRecord | None: ...

    async def set_lab_host_attested(
        self,
        engagement_id: str,
        *,
        value: bool,
        updated_at: datetime,
        commit: bool = True,
    ) -> EngagementRecord | None: ...

    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...


class SQLAlchemyEngagementRepository:
    """SQLAlchemy 2.x implementation of `EngagementRepository`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        name: str,
        description: str | None,
        status: EngagementStatus,
        now: datetime,
        commit: bool = True,
    ) -> EngagementRecord:
        utc_now = _normalize_utc(now)
        row = EngagementModel(
            id=str(uuid4()),
            name=name,
            description=description,
            status=status.value,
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

    async def get_by_id(self, engagement_id: str) -> EngagementRecord | None:
        stmt = select(EngagementModel).where(EngagementModel.id == engagement_id)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def list_engagements(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: EngagementStatus | None = None,
    ) -> tuple[list[EngagementRecord], int]:
        base_stmt = select(EngagementModel)
        count_stmt = select(func.count()).select_from(EngagementModel)

        if status is not None:
            base_stmt = base_stmt.where(EngagementModel.status == status.value)
            count_stmt = count_stmt.where(EngagementModel.status == status.value)

        total = int((await self._session.execute(count_stmt)).scalar_one())
        rows_stmt = (
            base_stmt.order_by(EngagementModel.created_at.desc(), EngagementModel.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([_to_domain(row) for row in rows], total)

    async def update(
        self,
        engagement_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        description_provided: bool = False,
        status: EngagementStatus | None = None,
        updated_at: datetime,
        commit: bool = True,
    ) -> EngagementRecord | None:
        stmt = select(EngagementModel).where(EngagementModel.id == engagement_id)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None

        if name is not None:
            row.name = name
        if description_provided:
            row.description = description
        if status is not None:
            row.status = status.value
        row.updated_at = _normalize_utc(updated_at)

        if commit:
            await self._session.commit()
            await self._session.refresh(row)
        else:
            await self._session.flush()
        return _to_domain(row)

    async def update_policy_settings(
        self,
        engagement_id: str,
        *,
        allow_private_targets: bool | None = None,
        redirect_policy: RedirectPolicy | None = None,
        updated_at: datetime,
        commit: bool = True,
    ) -> EngagementRecord | None:
        stmt = select(EngagementModel).where(EngagementModel.id == engagement_id)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None

        if allow_private_targets is not None:
            row.allow_private_targets = allow_private_targets
        if redirect_policy is not None:
            row.redirect_policy = redirect_policy.value
        row.updated_at = _normalize_utc(updated_at)

        if commit:
            await self._session.commit()
            await self._session.refresh(row)
        else:
            await self._session.flush()
        return _to_domain(row)

    async def set_lab_host_attested(
        self,
        engagement_id: str,
        *,
        value: bool,
        updated_at: datetime,
        commit: bool = True,
    ) -> EngagementRecord | None:
        stmt = select(EngagementModel).where(EngagementModel.id == engagement_id)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        row.lab_host_attested = value
        row.updated_at = _normalize_utc(updated_at)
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
