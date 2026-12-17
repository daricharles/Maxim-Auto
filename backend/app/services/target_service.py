"""Application service for engagement-owned targets and canonicalization."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from app.core.exceptions import NotFoundError, ValidationAppError
from app.domain.audit import AuditOutcome
from app.domain.engagements import TargetRecord, TargetType
from app.domain.target_canonicalizer import canonicalize_target_value
from app.repositories.engagement_repository import EngagementRepository
from app.repositories.target_repository import TargetRepository
from app.services.audit_service import AuditService

logger = logging.getLogger(__name__)

MAX_TARGET_NAME_LEN = 128
MAX_TARGET_DESCRIPTION_LEN = 2000
MAX_LIST_LIMIT = 100


def _clean_target_name(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise ValidationAppError("Target name must not be empty.")
    if len(cleaned) > MAX_TARGET_NAME_LEN:
        raise ValidationAppError(f"Target name must not exceed {MAX_TARGET_NAME_LEN} characters.")
    return cleaned


def _clean_optional_description(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_TARGET_DESCRIPTION_LEN:
        raise ValidationAppError(
            f"Target description must not exceed {MAX_TARGET_DESCRIPTION_LEN} characters."
        )
    return cleaned


class TargetService:
    """Business rules, canonicalization, ownership checks, and audit logging for targets."""

    def __init__(
        self,
        target_repository: TargetRepository,
        engagement_repository: EngagementRepository,
        audit_service: AuditService | None = None,
    ) -> None:
        self._target_repository = target_repository
        self._engagement_repository = engagement_repository
        self._audit_service = audit_service

    async def _require_engagement(self, engagement_id: str) -> None:
        engagement = await self._engagement_repository.get_by_id(engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")

    async def create_target(
        self,
        *,
        engagement_id: str,
        name: str,
        target_type: TargetType,
        value: str,
        description: str | None = None,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> TargetRecord:
        await self._require_engagement(engagement_id)

        cleaned_name = _clean_target_name(name)
        cleaned_desc = _clean_optional_description(description)
        canonical_value = canonicalize_target_value(target_type, value)

        try:
            record = await self._target_repository.create(
                engagement_id=engagement_id,
                name=cleaned_name,
                target_type=target_type,
                value=canonical_value,
                description=cleaned_desc,
                now=datetime.now(UTC),
                commit=False,
            )

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="target.created",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="target",
                    resource_id=record.id,
                    metadata={
                        "engagement_id": record.engagement_id,
                        "target_type": record.target_type.value,
                        "value": record.value,
                    },
                    commit=False,
                )

            await self._target_repository.commit()
        except Exception:
            await self._target_repository.rollback()
            raise
        logger.info(
            "Target created",
            extra={
                "target_id": record.id,
                "engagement_id": record.engagement_id,
                "target_type": record.target_type.value,
            },
        )
        return record

    async def get_target(self, engagement_id: str, target_id: str) -> TargetRecord:
        await self._require_engagement(engagement_id)
        record = await self._target_repository.get_by_id_for_engagement(engagement_id, target_id)
        if record is None:
            raise NotFoundError("Target not found.")
        return record

    async def list_targets(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[TargetRecord], int]:
        await self._require_engagement(engagement_id)
        bounded_limit = max(1, min(limit, MAX_LIST_LIMIT))
        bounded_offset = max(0, offset)
        return await self._target_repository.list_by_engagement(
            engagement_id,
            limit=bounded_limit,
            offset=bounded_offset,
        )

    async def update_target(
        self,
        engagement_id: str,
        target_id: str,
        *,
        name: str | None = None,
        name_provided: bool = False,
        description: str | None = None,
        description_provided: bool = False,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> TargetRecord:
        if not (name_provided or description_provided):
            raise ValidationAppError("At least one updatable target field must be provided.")

        await self._require_engagement(engagement_id)
        existing = await self._target_repository.get_by_id_for_engagement(engagement_id, target_id)
        if existing is None:
            raise NotFoundError("Target not found.")

        cleaned_name: str | None = None
        if name_provided:
            if name is None:
                raise ValidationAppError("Target name must not be null.")
            cleaned_name = _clean_target_name(name)

        cleaned_desc = _clean_optional_description(description) if description_provided else None

        changed_fields: list[str] = []
        if name_provided and cleaned_name != existing.name:
            changed_fields.append("name")
        if description_provided and cleaned_desc != existing.description:
            changed_fields.append("description")

        try:
            updated = await self._target_repository.update_for_engagement(
                engagement_id,
                target_id,
                name=cleaned_name,
                description=cleaned_desc,
                description_provided=description_provided,
                updated_at=datetime.now(UTC),
                commit=False,
            )
            if updated is None:
                raise NotFoundError("Target not found.")

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="target.updated",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="target",
                    resource_id=updated.id,
                    metadata={
                        "engagement_id": updated.engagement_id,
                        "target_type": updated.target_type.value,
                        "changed_fields": changed_fields,
                    },
                    commit=False,
                )

            await self._target_repository.commit()
        except Exception:
            await self._target_repository.rollback()
            raise
        logger.info(
            "Target updated",
            extra={
                "target_id": updated.id,
                "engagement_id": updated.engagement_id,
                "changed_fields": changed_fields,
            },
        )
        return updated
