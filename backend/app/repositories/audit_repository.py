"""Append-only persistence repository for audit events."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.audit_event import AuditEventModel
from app.domain.audit import AuditEventRecord, AuditOutcome, NewAuditEvent


def _to_domain(model: AuditEventModel) -> AuditEventRecord:
    return AuditEventRecord(
        id=model.id,
        schema_version=model.schema_version,
        event_type=model.event_type,
        actor=model.actor,
        source=model.source,
        outcome=AuditOutcome(model.outcome),
        resource_type=model.resource_type,
        resource_id=model.resource_id,
        metadata=dict(model.metadata_json),
        occurred_at=model.occurred_at,
        previous_event_hash=model.previous_event_hash,
        event_hash=model.event_hash,
    )


class AuditRepository(Protocol):
    """Append-only repository contract for audit events.

    Intentionally exposes no update or delete methods.
    """

    async def append(self, event: NewAuditEvent, *, commit: bool = True) -> AuditEventRecord:
        """Persist a new audit event and return the stored immutable record."""
        ...

    async def get_by_id(self, event_id: str) -> AuditEventRecord | None:
        """Fetch a single audit event by identifier."""
        ...

    async def list_events(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        event_type: str | None = None,
    ) -> tuple[list[AuditEventRecord], int]:
        """Return paginated audit events ordered newest-first alongside total count."""
        ...


class SQLAlchemyAuditRepository:
    """SQLAlchemy 2.x append-only implementation of `AuditRepository`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def append(self, event: NewAuditEvent, *, commit: bool = True) -> AuditEventRecord:
        occurred_at = event.occurred_at or datetime.now(UTC)
        if occurred_at.tzinfo is None:
            occurred_at = occurred_at.replace(tzinfo=UTC)
        else:
            occurred_at = occurred_at.astimezone(UTC)

        row = AuditEventModel(
            id=str(uuid4()),
            schema_version=1,
            event_type=event.event_type,
            actor=event.actor,
            source=event.source,
            resource_type=event.resource_type,
            resource_id=event.resource_id,
            outcome=event.outcome.value,
            metadata_json=dict(event.metadata),
            occurred_at=occurred_at,
        )
        self._session.add(row)
        if commit:
            await self._session.commit()
            await self._session.refresh(row)
        else:
            await self._session.flush()
        return _to_domain(row)

    async def get_by_id(self, event_id: str) -> AuditEventRecord | None:
        stmt = select(AuditEventModel).where(AuditEventModel.id == event_id)
        result = await self._session.execute(stmt)
        row = result.scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def list_events(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        event_type: str | None = None,
    ) -> tuple[list[AuditEventRecord], int]:
        base_stmt = select(AuditEventModel)
        count_stmt = select(func.count()).select_from(AuditEventModel)

        if event_type is not None:
            base_stmt = base_stmt.where(AuditEventModel.event_type == event_type)
            count_stmt = count_stmt.where(AuditEventModel.event_type == event_type)

        total = int((await self._session.execute(count_stmt)).scalar_one())
        rows_stmt = (
            base_stmt.order_by(AuditEventModel.occurred_at.desc(), AuditEventModel.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([_to_domain(row) for row in rows], total)
