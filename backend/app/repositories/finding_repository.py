"""Append-only SQLAlchemy repositories for execution evidence and findings (Gate D)."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.db.models.finding import ExecutionEvidenceModel, ExecutionFindingModel
from app.domain.findings import EvidenceArtifactRecord, FindingRecord
from app.domain.scanners import FindingSeverity


def _normalize_utc(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC)


def _evidence_to_domain(row: ExecutionEvidenceModel) -> EvidenceArtifactRecord:
    return EvidenceArtifactRecord(
        id=row.id,
        execution_id=row.execution_id,
        assessment_id=row.assessment_id,
        engagement_id=row.engagement_id,
        artifact_kind=row.artifact_kind,
        content_type=row.content_type,
        size_bytes=row.size_bytes,
        hash_algorithm=row.hash_algorithm,
        sha256_digest=row.sha256_digest,
        storage_relpath=row.storage_relpath,
        created_at=row.created_at,
    )


def _finding_to_domain(row: ExecutionFindingModel) -> FindingRecord:
    return FindingRecord(
        id=row.id,
        stable_key=row.stable_key,
        execution_id=row.execution_id,
        assessment_id=row.assessment_id,
        engagement_id=row.engagement_id,
        target_id=row.target_id,
        scanner_id=row.scanner_id,
        scanner_version=row.scanner_version,
        title=row.title,
        description=row.description,
        severity=FindingSeverity(row.severity),
        affected_asset=row.affected_asset,
        is_simulated=bool(row.is_simulated),
        evidence_id=row.evidence_id,
        metadata=MappingProxyType(dict(row.metadata_json)),
        created_at=row.created_at,
    )


class SQLAlchemyEvidenceRepository:
    """Append-only persistence for execution evidence metadata."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        evidence_id: str,
        execution_id: str,
        assessment_id: str,
        engagement_id: str,
        artifact_kind: str,
        content_type: str,
        size_bytes: int,
        sha256_digest: str,
        storage_relpath: str,
        created_at: datetime,
        commit: bool = True,
    ) -> EvidenceArtifactRecord:
        utc_now = _normalize_utc(created_at)
        validated = EvidenceArtifactRecord(
            id=evidence_id,
            execution_id=execution_id,
            assessment_id=assessment_id,
            engagement_id=engagement_id,
            artifact_kind=artifact_kind,
            content_type=content_type,
            size_bytes=size_bytes,
            hash_algorithm="sha256",
            sha256_digest=sha256_digest,
            storage_relpath=storage_relpath,
            created_at=utc_now,
        )
        row = ExecutionEvidenceModel(
            id=validated.id,
            execution_id=validated.execution_id,
            assessment_id=validated.assessment_id,
            engagement_id=validated.engagement_id,
            artifact_kind=validated.artifact_kind,
            content_type=validated.content_type,
            size_bytes=validated.size_bytes,
            hash_algorithm=validated.hash_algorithm,
            sha256_digest=validated.sha256_digest,
            storage_relpath=validated.storage_relpath,
            created_at=utc_now,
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
                "Evidence metadata violated a database integrity constraint."
            ) from exc
        return _evidence_to_domain(row)

    async def list_by_execution(
        self,
        execution_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[EvidenceArtifactRecord], int]:
        count_stmt = (
            select(func.count())
            .select_from(ExecutionEvidenceModel)
            .where(ExecutionEvidenceModel.execution_id == execution_id)
        )
        total = int((await self._session.execute(count_stmt)).scalar_one())
        rows_stmt = (
            select(ExecutionEvidenceModel)
            .where(ExecutionEvidenceModel.execution_id == execution_id)
            .order_by(ExecutionEvidenceModel.created_at.asc(), ExecutionEvidenceModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([_evidence_to_domain(r) for r in rows], total)

    async def get_by_id(self, evidence_id: str) -> EvidenceArtifactRecord | None:
        row = await self._session.get(ExecutionEvidenceModel, evidence_id)
        return _evidence_to_domain(row) if row is not None else None


class SQLAlchemyFindingRepository:
    """Append-only persistence for structured scanner findings."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        *,
        finding_id: str,
        stable_key: str,
        execution_id: str,
        assessment_id: str,
        engagement_id: str,
        target_id: str,
        scanner_id: str,
        scanner_version: str,
        title: str,
        description: str,
        severity: FindingSeverity,
        affected_asset: str,
        is_simulated: bool,
        evidence_id: str | None,
        metadata: Mapping[str, Any],
        created_at: datetime,
        commit: bool = True,
    ) -> FindingRecord:
        utc_now = _normalize_utc(created_at)
        validated = FindingRecord(
            id=finding_id,
            stable_key=stable_key,
            execution_id=execution_id,
            assessment_id=assessment_id,
            engagement_id=engagement_id,
            target_id=target_id,
            scanner_id=scanner_id,
            scanner_version=scanner_version,
            title=title,
            description=description,
            severity=severity,
            affected_asset=affected_asset,
            is_simulated=is_simulated,
            evidence_id=evidence_id,
            metadata=MappingProxyType(dict(metadata)),
            created_at=utc_now,
        )
        row = ExecutionFindingModel(
            id=validated.id,
            stable_key=validated.stable_key,
            execution_id=validated.execution_id,
            assessment_id=validated.assessment_id,
            engagement_id=validated.engagement_id,
            target_id=validated.target_id,
            scanner_id=validated.scanner_id,
            scanner_version=validated.scanner_version,
            title=validated.title,
            description=validated.description,
            severity=validated.severity.value,
            affected_asset=validated.affected_asset,
            is_simulated=validated.is_simulated,
            evidence_id=validated.evidence_id,
            metadata_json=dict(validated.metadata),
            created_at=utc_now,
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
            raise ConflictError("Finding violated a database integrity constraint.") from exc
        return _finding_to_domain(row)

    async def list_by_execution(
        self,
        execution_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[FindingRecord], int]:
        count_stmt = (
            select(func.count())
            .select_from(ExecutionFindingModel)
            .where(ExecutionFindingModel.execution_id == execution_id)
        )
        total = int((await self._session.execute(count_stmt)).scalar_one())
        rows_stmt = (
            select(ExecutionFindingModel)
            .where(ExecutionFindingModel.execution_id == execution_id)
            .order_by(ExecutionFindingModel.created_at.asc(), ExecutionFindingModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([_finding_to_domain(r) for r in rows], total)

    async def list_by_assessment(
        self,
        assessment_id: str,
        *,
        limit: int = 200,
        offset: int = 0,
    ) -> tuple[list[FindingRecord], int]:
        count_stmt = (
            select(func.count())
            .select_from(ExecutionFindingModel)
            .where(ExecutionFindingModel.assessment_id == assessment_id)
        )
        total = int((await self._session.execute(count_stmt)).scalar_one())
        rows_stmt = (
            select(ExecutionFindingModel)
            .where(ExecutionFindingModel.assessment_id == assessment_id)
            .order_by(ExecutionFindingModel.created_at.asc(), ExecutionFindingModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(rows_stmt)).scalars().all()
        return ([_finding_to_domain(r) for r in rows], total)
