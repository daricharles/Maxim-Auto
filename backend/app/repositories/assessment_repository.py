"""Append-oriented persistence repository for policy-gated assessments (Phase 3C.1).

Intentionally exposes NO physical delete operation and NO arbitrary status-update operation.
Soft deletion sets `deleted_at` while preserving all linked execution, finding, evidence,
and audit records. Caller-owned `commit=False` operations never commit or roll back implicitly.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.db.models.assessment import AssessmentModel
from app.domain.assessments import AssessmentRecord, AssessmentStatus
from app.domain.policy import PolicyOutcome, PolicyReasonCode


def _normalize_utc(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=UTC)
    return timestamp.astimezone(UTC)


def _to_domain(model: AssessmentModel) -> AssessmentRecord:
    return AssessmentRecord(
        id=model.id,
        engagement_id=model.engagement_id,
        target_id=model.target_id,
        name=model.name,
        description=model.description,
        status=AssessmentStatus(model.status),
        checkpoint_a_outcome=PolicyOutcome(model.checkpoint_a_outcome),
        checkpoint_a_reason_codes=tuple(
            PolicyReasonCode(code) for code in model.checkpoint_a_reason_codes_json
        ),
        checkpoint_a_snapshot_id=model.checkpoint_a_snapshot_id,
        allows_execution=bool(model.allows_execution),
        created_at=model.created_at,
        updated_at=model.updated_at,
        cancelled_at=model.cancelled_at,
        cancellation_reason=model.cancellation_reason,
        deleted_at=model.deleted_at,
    )


class AssessmentRepository(Protocol):
    """Persistence contract for Phase 3C.1 assessments (no delete, no generic mutation)."""

    async def create(
        self,
        *,
        assessment_id: str,
        engagement_id: str,
        target_id: str,
        name: str,
        description: str | None,
        status: AssessmentStatus,
        checkpoint_a_outcome: PolicyOutcome,
        checkpoint_a_reason_codes: Sequence[PolicyReasonCode],
        checkpoint_a_snapshot_id: str | None,
        allows_execution: bool,
        now: datetime,
        commit: bool = True,
    ) -> AssessmentRecord: ...

    async def get_by_id(
        self,
        assessment_id: str,
        *,
        include_deleted: bool = False,
    ) -> AssessmentRecord | None: ...

    async def get_by_id_for_engagement(
        self,
        engagement_id: str,
        assessment_id: str,
        *,
        include_deleted: bool = False,
    ) -> AssessmentRecord | None: ...

    async def list_by_engagement(
        self,
        engagement_id: str,
        *,
        status: AssessmentStatus | None = None,
        limit: int = 50,
        offset: int = 0,
        include_deleted: bool = False,
    ) -> tuple[list[AssessmentRecord], int]: ...

    async def soft_delete(
        self,
        assessment_id: str,
        *,
        deleted_at: datetime,
        updated_at: datetime,
        commit: bool = True,
    ) -> AssessmentRecord | None: ...

    async def cancel_for_engagement(
        self,
        engagement_id: str,
        assessment_id: str,
        *,
        cancelled_at: datetime,
        cancellation_reason: str | None,
        updated_at: datetime,
        commit: bool = True,
    ) -> AssessmentRecord | None: ...

    async def reconcile_post_commit_expiry(
        self,
        engagement_id: str,
        assessment_id: str,
        *,
        reason_codes: Sequence[PolicyReasonCode],
        updated_at: datetime,
        commit: bool = True,
    ) -> AssessmentRecord | None: ...

    async def commit(self) -> None: ...

    async def rollback(self) -> None: ...


class SQLAlchemyAssessmentRepository:
    """SQLAlchemy 2.x implementation of `AssessmentRepository`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        assessment_id: str,
        engagement_id: str,
        target_id: str,
        name: str,
        description: str | None,
        status: AssessmentStatus,
        checkpoint_a_outcome: PolicyOutcome,
        checkpoint_a_reason_codes: Sequence[PolicyReasonCode],
        checkpoint_a_snapshot_id: str | None,
        allows_execution: bool,
        now: datetime,
        commit: bool = True,
    ) -> AssessmentRecord:
        utc_now = _normalize_utc(now)
        row = AssessmentModel(
            id=assessment_id,
            engagement_id=engagement_id,
            target_id=target_id,
            name=name,
            description=description,
            status=status.value,
            checkpoint_a_outcome=checkpoint_a_outcome.value,
            checkpoint_a_reason_codes_json=[code.value for code in checkpoint_a_reason_codes],
            checkpoint_a_snapshot_id=checkpoint_a_snapshot_id,
            allows_execution=allows_execution,
            cancelled_at=None,
            cancellation_reason=None,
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
            if commit:
                await self._session.rollback()
            raise ConflictError(
                "Assessment could not be created due to an ID or referential integrity conflict."
            ) from exc
        return _to_domain(row)

    async def get_by_id(
        self,
        assessment_id: str,
        *,
        include_deleted: bool = False,
    ) -> AssessmentRecord | None:
        stmt = select(AssessmentModel).where(AssessmentModel.id == assessment_id)
        if not include_deleted:
            stmt = stmt.where(AssessmentModel.deleted_at.is_(None))
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def get_by_id_for_engagement(
        self,
        engagement_id: str,
        assessment_id: str,
        *,
        include_deleted: bool = False,
    ) -> AssessmentRecord | None:
        stmt = select(AssessmentModel).where(
            AssessmentModel.id == assessment_id,
            AssessmentModel.engagement_id == engagement_id,
        )
        if not include_deleted:
            stmt = stmt.where(AssessmentModel.deleted_at.is_(None))
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _to_domain(row) if row is not None else None

    async def list_by_engagement(
        self,
        engagement_id: str,
        *,
        status: AssessmentStatus | None = None,
        limit: int = 50,
        offset: int = 0,
        include_deleted: bool = False,
    ) -> tuple[list[AssessmentRecord], int]:
        base_filter = [AssessmentModel.engagement_id == engagement_id]
        if not include_deleted:
            base_filter.append(AssessmentModel.deleted_at.is_(None))
        if status is not None:
            base_filter.append(AssessmentModel.status == status.value)

        count_stmt = select(func.count()).select_from(AssessmentModel).where(*base_filter)
        total = int((await self._session.execute(count_stmt)).scalar_one())

        rows_stmt = (
            select(AssessmentModel)
            .where(*base_filter)
            .order_by(AssessmentModel.created_at.desc(), AssessmentModel.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([_to_domain(row) for row in rows], total)

    async def soft_delete(
        self,
        assessment_id: str,
        *,
        deleted_at: datetime,
        updated_at: datetime,
        commit: bool = True,
    ) -> AssessmentRecord | None:
        """Atomically mark a non-deleted assessment as soft-deleted.

        Returns `None` if no matching non-deleted row was updated.
        Raises `ConflictError` if database triggers reject deletion (e.g., active execution).
        """
        utc_deleted = _normalize_utc(deleted_at)
        utc_updated = _normalize_utc(updated_at)
        stmt = (
            update(AssessmentModel)
            .where(
                AssessmentModel.id == assessment_id,
                AssessmentModel.deleted_at.is_(None),
            )
            .values(
                deleted_at=utc_deleted,
                updated_at=utc_updated,
            )
        )
        try:
            result = await self._session.execute(stmt)
        except IntegrityError as exc:
            if commit:
                await self._session.rollback()
            raise ConflictError(
                "Assessment cannot be deleted while an execution, multi-tool run, "
                "or cleanup task is active or unresolved, or concurrently modified."
            ) from exc

        rowcount = getattr(result, "rowcount", 0) or 0
        if rowcount != 1:
            return None

        if commit:
            await self._session.commit()
        else:
            await self._session.flush()

        self._session.expire_all()
        return await self.get_by_id(assessment_id, include_deleted=True)

    async def cancel_for_engagement(
        self,
        engagement_id: str,
        assessment_id: str,
        *,
        cancelled_at: datetime,
        cancellation_reason: str | None,
        updated_at: datetime,
        commit: bool = True,
    ) -> AssessmentRecord | None:
        """Atomically transition a `policy_verified` assessment to `cancelled`.

        Returns `None` if no matching `policy_verified` row was updated (e.g., already
        cancelled, terminal, or concurrently transitioned).
        """
        utc_cancelled = _normalize_utc(cancelled_at)
        utc_updated = _normalize_utc(updated_at)
        stmt = (
            update(AssessmentModel)
            .where(
                AssessmentModel.id == assessment_id,
                AssessmentModel.engagement_id == engagement_id,
                AssessmentModel.status == AssessmentStatus.POLICY_VERIFIED.value,
                AssessmentModel.deleted_at.is_(None),
            )
            .values(
                status=AssessmentStatus.CANCELLED.value,
                cancelled_at=utc_cancelled,
                cancellation_reason=cancellation_reason,
                updated_at=utc_updated,
            )
        )
        result = await self._session.execute(stmt)
        rowcount = getattr(result, "rowcount", 0) or 0
        if rowcount != 1:
            return None

        if commit:
            await self._session.commit()
        else:
            await self._session.flush()

        # Re-read the updated row on the same session
        self._session.expire_all()
        return await self.get_by_id_for_engagement(engagement_id, assessment_id)

    async def reconcile_post_commit_expiry(
        self,
        engagement_id: str,
        assessment_id: str,
        *,
        reason_codes: Sequence[PolicyReasonCode],
        updated_at: datetime,
        commit: bool = True,
    ) -> AssessmentRecord | None:
        """Atomically reconcile a `policy_verified` assessment to `policy_indeterminate`
        when Checkpoint A detects post-commit DNS pin expiry.
        """
        utc_updated = _normalize_utc(updated_at)
        stmt = (
            update(AssessmentModel)
            .where(
                AssessmentModel.id == assessment_id,
                AssessmentModel.engagement_id == engagement_id,
                AssessmentModel.status == AssessmentStatus.POLICY_VERIFIED.value,
                AssessmentModel.deleted_at.is_(None),
            )
            .values(
                status=AssessmentStatus.POLICY_INDETERMINATE.value,
                checkpoint_a_outcome=PolicyOutcome.INDETERMINATE.value,
                checkpoint_a_reason_codes_json=[code.value for code in reason_codes],
                updated_at=utc_updated,
            )
        )
        result = await self._session.execute(stmt)
        rowcount = getattr(result, "rowcount", 0) or 0
        if rowcount != 1:
            return None

        if commit:
            await self._session.commit()
        else:
            await self._session.flush()

        self._session.expire_all()
        return await self.get_by_id_for_engagement(engagement_id, assessment_id)

    async def commit(self) -> None:
        try:
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise ConflictError(
                "Assessment commit failed due to uniqueness or integrity conflict."
            ) from exc

    async def rollback(self) -> None:
        await self._session.rollback()
