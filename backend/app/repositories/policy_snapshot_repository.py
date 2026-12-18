"""Append-only persistence repository for immutable policy snapshots (Phase 3B.4)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.db.models.policy import PolicySnapshotModel
from app.domain.policy import PolicyCheckpoint, PolicyOutcome
from app.domain.policy_snapshot import StoredPolicySnapshot


def _to_domain(model: PolicySnapshotModel) -> StoredPolicySnapshot:
    return StoredPolicySnapshot(
        id=model.id,
        engagement_id=model.engagement_id,
        target_id=model.target_id,
        checkpoint=PolicyCheckpoint(model.checkpoint),
        schema_version=model.schema_version,
        policy_engine_version=model.policy_engine_version,
        scope_matcher_version=model.scope_matcher_version,
        address_classifier_version=model.address_classifier_version,
        dns_policy_version=model.dns_policy_version,
        resolver_version=model.resolver_version,
        decision_outcome=PolicyOutcome(model.decision_outcome),
        allows_execution=bool(model.allows_execution),
        canonical_json=model.canonical_json,
        sha256_digest=model.sha256_digest,
        captured_at=model.captured_at,
    )


def _normalize_utc(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


class PolicySnapshotRepository(Protocol):
    """Append-only persistence contract for immutable policy snapshots.

    Intentionally exposes no update or delete operations.
    """

    async def create(
        self,
        *,
        snapshot_id: str,
        engagement_id: str,
        target_id: str,
        checkpoint: PolicyCheckpoint,
        schema_version: str,
        policy_engine_version: str,
        scope_matcher_version: str,
        address_classifier_version: str,
        dns_policy_version: str | None,
        resolver_version: str | None,
        decision_outcome: PolicyOutcome,
        allows_execution: bool,
        canonical_json: str,
        sha256_digest: str,
        captured_at: datetime,
        commit: bool = True,
    ) -> StoredPolicySnapshot: ...

    async def get_by_id_for_engagement(
        self,
        engagement_id: str,
        snapshot_id: str,
    ) -> StoredPolicySnapshot | None: ...

    async def list_by_engagement(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[StoredPolicySnapshot], int]: ...

    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...


class SQLAlchemyPolicySnapshotRepository:
    """SQLAlchemy 2.x append-only implementation of `PolicySnapshotRepository`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        snapshot_id: str,
        engagement_id: str,
        target_id: str,
        checkpoint: PolicyCheckpoint,
        schema_version: str,
        policy_engine_version: str,
        scope_matcher_version: str,
        address_classifier_version: str,
        dns_policy_version: str | None,
        resolver_version: str | None,
        decision_outcome: PolicyOutcome,
        allows_execution: bool,
        canonical_json: str,
        sha256_digest: str,
        captured_at: datetime,
        commit: bool = True,
    ) -> StoredPolicySnapshot:
        row = PolicySnapshotModel(
            id=snapshot_id,
            engagement_id=engagement_id,
            target_id=target_id,
            checkpoint=checkpoint.value,
            schema_version=schema_version,
            policy_engine_version=policy_engine_version,
            scope_matcher_version=scope_matcher_version,
            address_classifier_version=address_classifier_version,
            dns_policy_version=dns_policy_version,
            resolver_version=resolver_version,
            decision_outcome=decision_outcome.value,
            allows_execution=allows_execution,
            canonical_json=canonical_json,
            sha256_digest=sha256_digest,
            captured_at=_normalize_utc(captured_at),
        )
        self._session.add(row)
        try:
            if commit:
                await self._session.commit()
                await self._session.refresh(row)
            else:
                await self._session.flush()
        except IntegrityError as exc:
            if commit:
                await self._session.rollback()
            raise ConflictError(
                "Policy snapshot with this ID already exists or violates referential integrity."
            ) from exc
        return _to_domain(row)

    async def get_by_id_for_engagement(
        self,
        engagement_id: str,
        snapshot_id: str,
    ) -> StoredPolicySnapshot | None:
        stmt = select(PolicySnapshotModel).where(
            PolicySnapshotModel.id == snapshot_id,
            PolicySnapshotModel.engagement_id == engagement_id,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def list_by_engagement(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[StoredPolicySnapshot], int]:
        count_stmt = (
            select(func.count())
            .select_from(PolicySnapshotModel)
            .where(PolicySnapshotModel.engagement_id == engagement_id)
        )
        total = int((await self._session.execute(count_stmt)).scalar_one())

        rows_stmt = (
            select(PolicySnapshotModel)
            .where(PolicySnapshotModel.engagement_id == engagement_id)
            .order_by(PolicySnapshotModel.captured_at.desc(), PolicySnapshotModel.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([_to_domain(row) for row in rows], total)

    async def commit(self) -> None:
        try:
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise ConflictError(
                "Policy snapshot commit failed due to uniqueness or integrity conflict."
            ) from exc

    async def rollback(self) -> None:
        await self._session.rollback()
