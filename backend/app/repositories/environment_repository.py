"""SQLAlchemy repositories for LLM Providers, Tool Configurations & Environments (Milestone 2)."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.db.models.environment import (
    LLMProviderModel,
    ToolConfigurationModel,
    ToolEnvironmentModel,
)
from app.domain.environments import (
    BuilderIsolationMode,
    EnvironmentBuildStatus,
    ToolConfigurationRecord,
    ToolEnvironmentRecord,
)
from app.domain.llm import (
    LLMHealthStatus,
    LLMProviderKind,
    LLMProviderLocality,
    LLMProviderRecord,
)


def _provider_to_domain(row: LLMProviderModel) -> LLMProviderRecord:
    return LLMProviderRecord(
        id=row.id,
        name=row.name,
        provider_kind=LLMProviderKind(row.provider_kind),
        locality=LLMProviderLocality(row.locality),
        base_url=row.base_url,
        default_model=row.default_model,
        credential_ref=row.credential_ref,
        credential_configured=bool(row.credential_configured),
        is_enabled=bool(row.is_enabled),
        last_health_status=LLMHealthStatus(row.last_health_status),
        last_health_error=row.last_health_error,
        last_checked_at=row.last_checked_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _config_to_domain(row: ToolConfigurationModel) -> ToolConfigurationRecord:
    return ToolConfigurationRecord(
        id=row.id,
        tool_profile_id=row.tool_profile_id,
        non_secret_values=MappingProxyType(dict(row.non_secret_values_json or {})),
        secret_field_refs=MappingProxyType(dict(row.secret_field_refs_json or {})),
        llm_provider_id=row.llm_provider_id,
        llm_model=row.llm_model,
        operator_approved=bool(row.operator_approved),
        approved_at=row.approved_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _env_to_domain(row: ToolEnvironmentModel) -> ToolEnvironmentRecord:
    return ToolEnvironmentRecord(
        id=row.id,
        tool_profile_id=row.tool_profile_id,
        pinned_commit_sha=row.pinned_commit_sha,
        build_method=row.build_method,
        builder_isolation_mode=BuilderIsolationMode(row.builder_isolation_mode),
        status=EnvironmentBuildStatus(row.status),
        operator_approved=bool(row.operator_approved),
        base_images=tuple(row.base_images_json or ()),
        mutable_dependency_risks=tuple(row.mutable_dependency_risks_json or ()),
        image_ref=row.image_ref,
        image_digest=row.image_digest,
        health_check_passed=bool(row.health_check_passed),
        health_check_detail=row.health_check_detail,
        cleanup_verified=bool(row.cleanup_verified),
        build_logs_excerpt=row.build_logs_excerpt,
        troubleshooting_advice=row.troubleshooting_advice,
        error_message=row.error_message,
        metadata=MappingProxyType(dict(row.metadata_json or {})),
        started_at=row.started_at,
        finished_at=row.finished_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


class SQLAlchemyLLMProviderRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(self, record: LLMProviderRecord, *, commit: bool = True) -> LLMProviderRecord:
        model = LLMProviderModel(
            id=record.id,
            name=record.name,
            provider_kind=record.provider_kind.value,
            locality=record.locality.value,
            base_url=record.base_url,
            default_model=record.default_model,
            credential_ref=record.credential_ref,
            credential_configured=record.credential_configured,
            is_enabled=record.is_enabled,
            last_health_status=record.last_health_status.value,
            last_health_error=record.last_health_error,
            last_checked_at=record.last_checked_at,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )
        self._session.add(model)
        try:
            await self._session.flush()
            if commit:
                await self._session.commit()
        except IntegrityError as exc:
            if commit:
                await self._session.rollback()
            raise ConflictError(f"An LLM provider named '{record.name}' already exists.") from exc
        return _provider_to_domain(model)

    async def get_by_id(self, provider_id: str) -> LLMProviderRecord | None:
        row = await self._session.get(LLMProviderModel, provider_id)
        return _provider_to_domain(row) if row is not None else None

    async def list_all(self) -> list[LLMProviderRecord]:
        stmt = select(LLMProviderModel).order_by(LLMProviderModel.name.asc())
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_provider_to_domain(r) for r in rows]

    async def update_fields(
        self, provider_id: str, *, updates: Mapping[str, Any], commit: bool = True
    ) -> LLMProviderRecord | None:
        row = await self._session.get(LLMProviderModel, provider_id)
        if row is None:
            return None
        for k, v in updates.items():
            setattr(row, k, v)
        row.updated_at = updates.get("updated_at", datetime.now(UTC))
        await self._session.flush()
        if commit:
            await self._session.commit()
        return _provider_to_domain(row)

    async def delete(self, provider_id: str, *, commit: bool = True) -> bool:
        row = await self._session.get(LLMProviderModel, provider_id)
        if row is None:
            return False
        await self._session.delete(row)
        await self._session.flush()
        if commit:
            await self._session.commit()
        return True


class SQLAlchemyToolConfigurationRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_tool_id(self, tool_profile_id: str) -> ToolConfigurationRecord | None:
        stmt = select(ToolConfigurationModel).where(
            ToolConfigurationModel.tool_profile_id == tool_profile_id
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _config_to_domain(row) if row is not None else None

    async def upsert(
        self, record: ToolConfigurationRecord, *, commit: bool = True
    ) -> ToolConfigurationRecord:
        stmt = select(ToolConfigurationModel).where(
            ToolConfigurationModel.tool_profile_id == record.tool_profile_id
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            row = ToolConfigurationModel(
                id=record.id,
                tool_profile_id=record.tool_profile_id,
                non_secret_values_json=dict(record.non_secret_values),
                secret_field_refs_json=dict(record.secret_field_refs),
                llm_provider_id=record.llm_provider_id,
                llm_model=record.llm_model,
                operator_approved=record.operator_approved,
                approved_at=record.approved_at,
                created_at=record.created_at,
                updated_at=record.updated_at,
            )
            self._session.add(row)
        else:
            row.non_secret_values_json = dict(record.non_secret_values)
            row.secret_field_refs_json = dict(record.secret_field_refs)
            row.llm_provider_id = record.llm_provider_id
            row.llm_model = record.llm_model
            row.operator_approved = record.operator_approved
            row.approved_at = record.approved_at
            row.updated_at = record.updated_at
        await self._session.flush()
        if commit:
            await self._session.commit()
        return _config_to_domain(row)


class SQLAlchemyToolEnvironmentRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self, record: ToolEnvironmentRecord, *, commit: bool = True
    ) -> ToolEnvironmentRecord:
        model = ToolEnvironmentModel(
            id=record.id,
            tool_profile_id=record.tool_profile_id,
            pinned_commit_sha=record.pinned_commit_sha,
            build_method=record.build_method,
            builder_isolation_mode=record.builder_isolation_mode.value,
            status=record.status.value,
            operator_approved=record.operator_approved,
            base_images_json=list(record.base_images),
            mutable_dependency_risks_json=list(record.mutable_dependency_risks),
            image_ref=record.image_ref,
            image_digest=record.image_digest,
            health_check_passed=record.health_check_passed,
            health_check_detail=record.health_check_detail,
            cleanup_verified=record.cleanup_verified,
            build_logs_excerpt=record.build_logs_excerpt,
            troubleshooting_advice=record.troubleshooting_advice,
            error_message=record.error_message,
            metadata_json=dict(record.metadata),
            started_at=record.started_at,
            finished_at=record.finished_at,
            created_at=record.created_at,
            updated_at=record.updated_at,
        )
        self._session.add(model)
        await self._session.flush()
        if commit:
            await self._session.commit()
        return _env_to_domain(model)

    async def get_by_id(self, env_id: str) -> ToolEnvironmentRecord | None:
        row = await self._session.get(ToolEnvironmentModel, env_id)
        return _env_to_domain(row) if row is not None else None

    async def list_by_tool(
        self, tool_profile_id: str, *, limit: int = 20
    ) -> list[ToolEnvironmentRecord]:
        stmt = (
            select(ToolEnvironmentModel)
            .where(ToolEnvironmentModel.tool_profile_id == tool_profile_id)
            .order_by(ToolEnvironmentModel.created_at.desc(), ToolEnvironmentModel.id.desc())
            .limit(limit)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_env_to_domain(r) for r in rows]

    async def update_fields(
        self, env_id: str, *, updates: Mapping[str, Any], commit: bool = True
    ) -> ToolEnvironmentRecord | None:
        row = await self._session.get(ToolEnvironmentModel, env_id)
        if row is None:
            return None
        for k, v in updates.items():
            setattr(row, k, v)
        row.updated_at = updates.get("updated_at", datetime.now(UTC))
        await self._session.flush()
        if commit:
            await self._session.commit()
        return _env_to_domain(row)
