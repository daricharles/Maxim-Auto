"""Persistence for HTTPS hostname-scope attestations (ADR-020 §26). No updates but revocation."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.hostname_attestation import HostnameScopeAttestationModel as Model
from app.domain.hostname_attestation import AttestationFact


def to_fact(row: Model) -> AttestationFact:
    return AttestationFact(
        attestation_id=row.id,
        engagement_id=row.engagement_id,
        pinned_ip=row.pinned_ip,
        hostnames=tuple(row.hostnames_json),
        evidence_present=bool(row.evidence and row.evidence.strip()),
        valid_from=row.valid_from,
        valid_until=row.valid_until,
        revoked=row.revoked_at is not None,
        content_hash=row.content_hash,
    )


class SQLAlchemyHostnameAttestationRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, row: Model, *, commit: bool = True) -> Model:
        self._session.add(row)
        await self._session.flush()
        if commit:
            await self._session.commit()
        return row

    async def get(self, engagement_id: str, attestation_id: str) -> Model | None:
        return (
            await self._session.execute(
                select(Model).where(
                    Model.engagement_id == engagement_id, Model.id == attestation_id
                )
            )
        ).scalar_one_or_none()

    async def list_for_engagement(
        self, engagement_id: str, *, limit: int, offset: int
    ) -> tuple[list[Model], int]:
        total = (
            await self._session.execute(
                select(func.count()).select_from(Model).where(Model.engagement_id == engagement_id)
            )
        ).scalar_one()
        rows = (
            await self._session.execute(
                select(Model)
                .where(Model.engagement_id == engagement_id)
                .order_by(Model.created_at.desc(), Model.id)
                .limit(limit)
                .offset(offset)
            )
        ).scalars()
        return list(rows), int(total)

    async def current_for(self, engagement_id: str, pinned_ip: str) -> Model | None:
        """The newest attestation for this engagement and IP (revoked or expired included).

        The evaluator decides whether it still holds; returning the newest means a replacement
        or a revocation is always what the launch sees, never an older permissive row.
        """
        return (
            await self._session.execute(
                select(Model)
                .where(Model.engagement_id == engagement_id, Model.pinned_ip == pinned_ip)
                .order_by(Model.created_at.desc(), Model.id.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

    async def revoke(
        self, engagement_id: str, attestation_id: str, *, at: datetime, commit: bool = True
    ) -> bool:
        result = await self._session.execute(
            update(Model)
            .where(
                Model.engagement_id == engagement_id,
                Model.id == attestation_id,
                Model.revoked_at.is_(None),
            )
            .values(revoked_at=at)
        )
        if commit:
            await self._session.commit()
        return bool(result.rowcount)  # type: ignore[attr-defined]

    async def commit(self) -> None:
        await self._session.commit()

    async def rollback(self) -> None:
        await self._session.rollback()


async def read_attestation(
    session: AsyncSession, engagement_id: str, pinned_ip: str
) -> AttestationFact | None:
    """The newest attestation for the engagement and IP as a fact, or None. Read-only."""
    row = await SQLAlchemyHostnameAttestationRepository(session).current_for(
        engagement_id, pinned_ip
    )
    return None if row is None else to_fact(row)
