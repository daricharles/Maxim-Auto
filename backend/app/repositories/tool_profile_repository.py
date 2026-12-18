"""SQLAlchemy repository for Tool Library profiles (Milestone 1)."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.db.models.tool_profile import ToolProfileModel
from app.domain.tools import (
    ToolManualOverrides,
    ToolProfileRecord,
    ToolReadinessStatus,
)


def _to_domain(row: ToolProfileModel) -> ToolProfileRecord:
    return ToolProfileRecord(
        id=row.id,
        name=row.name,
        description=row.description,
        canonical_repo_url=row.canonical_repo_url,
        original_repo_url=row.original_repo_url,
        repo_host=row.repo_host,
        repo_owner=row.repo_owner,
        repo_name=row.repo_name,
        requested_ref=row.requested_ref,
        pinned_commit_sha=row.pinned_commit_sha,
        detected_version=row.detected_version,
        license_spdx=row.license_spdx,
        status=ToolReadinessStatus(row.status),
        previous_status_before_disable=(
            ToolReadinessStatus(row.previous_status_before_disable)
            if row.previous_status_before_disable is not None
            else None
        ),
        workspace_relpath=row.workspace_relpath,
        analysis=MappingProxyType(dict(row.analysis_json or {})),
        manual_overrides=ToolManualOverrides.from_dict(row.manual_overrides_json),
        error_message=row.error_message,
        is_executable=bool(row.is_executable),
        imported_at=row.imported_at,
        analyzed_at=row.analyzed_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
        disabled_at=row.disabled_at,
        removed_at=row.removed_at,
    )


class SQLAlchemyToolProfileRepository:
    """Async SQLAlchemy repository for `tool_profiles`."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        record: ToolProfileRecord,
        *,
        commit: bool = True,
    ) -> ToolProfileRecord:
        model = ToolProfileModel(
            id=record.id,
            name=record.name,
            description=record.description,
            canonical_repo_url=record.canonical_repo_url,
            original_repo_url=record.original_repo_url,
            repo_host=record.repo_host,
            repo_owner=record.repo_owner,
            repo_name=record.repo_name,
            requested_ref=record.requested_ref,
            pinned_commit_sha=record.pinned_commit_sha,
            detected_version=record.detected_version,
            license_spdx=record.license_spdx,
            status=record.status.value,
            previous_status_before_disable=(
                record.previous_status_before_disable.value
                if record.previous_status_before_disable is not None
                else None
            ),
            workspace_relpath=record.workspace_relpath,
            analysis_json=dict(record.analysis),
            manual_overrides_json=record.manual_overrides.to_dict(),
            error_message=record.error_message,
            is_executable=False,
            imported_at=record.imported_at,
            analyzed_at=record.analyzed_at,
            created_at=record.created_at,
            updated_at=record.updated_at,
            disabled_at=record.disabled_at,
            removed_at=record.removed_at,
        )
        self._session.add(model)
        try:
            await self._session.flush()
            if commit:
                await self._session.commit()
        except IntegrityError as exc:
            if commit:
                await self._session.rollback()
            raise ConflictError(
                "A non-removed tool profile with this repository URL and commit already exists."
            ) from exc
        return _to_domain(model)

    async def get_by_id(self, tool_id: str) -> ToolProfileRecord | None:
        row = await self._session.get(ToolProfileModel, tool_id)
        return _to_domain(row) if row is not None else None

    async def list_active_by_canonical_url(
        self, canonical_repo_url: str
    ) -> list[ToolProfileRecord]:
        stmt = (
            select(ToolProfileModel)
            .where(
                ToolProfileModel.canonical_repo_url == canonical_repo_url,
                ToolProfileModel.status != ToolReadinessStatus.REMOVED.value,
            )
            .order_by(ToolProfileModel.created_at.desc(), ToolProfileModel.id.desc())
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_to_domain(r) for r in rows]

    async def list_profiles(
        self,
        *,
        status: ToolReadinessStatus | None = None,
        include_removed: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[ToolProfileRecord], int]:
        conditions = []
        if status is not None:
            conditions.append(ToolProfileModel.status == status.value)
        elif not include_removed:
            conditions.append(ToolProfileModel.status != ToolReadinessStatus.REMOVED.value)

        count_stmt = select(func.count(ToolProfileModel.id)).where(*conditions)
        total = int((await self._session.execute(count_stmt)).scalar_one())

        stmt = (
            select(ToolProfileModel)
            .where(*conditions)
            .order_by(ToolProfileModel.updated_at.desc(), ToolProfileModel.id.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_to_domain(r) for r in rows], total

    async def update_fields(
        self,
        tool_id: str,
        *,
        updates: Mapping[str, Any],
        commit: bool = True,
    ) -> ToolProfileRecord | None:
        row = await self._session.get(ToolProfileModel, tool_id)
        if row is None:
            return None
        for key, value in updates.items():
            if key == "is_executable":
                continue  # Milestone 1 invariant: never mutable to True
            setattr(row, key, value)
        row.updated_at = updates.get("updated_at", datetime.now(UTC))
        try:
            await self._session.flush()
            if commit:
                await self._session.commit()
        except IntegrityError as exc:
            if commit:
                await self._session.rollback()
            raise ConflictError(
                "Tool profile update conflicted with an existing repository/commit record."
            ) from exc
        return _to_domain(row)
