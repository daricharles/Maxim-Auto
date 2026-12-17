"""Application service for engagement-owned scope exclusions (Phase 3B.1)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from app.core.exceptions import NotFoundError, ValidationAppError
from app.domain.audit import AuditOutcome
from app.domain.engagements import TargetType
from app.domain.policy import ScopeExclusionRecord
from app.domain.target_canonicalizer import canonicalize_target_value
from app.repositories.engagement_repository import EngagementRepository
from app.repositories.scope_exclusion_repository import ScopeExclusionRepository
from app.services.audit_service import AuditService

logger = logging.getLogger(__name__)

MAX_EXCLUSION_DESCRIPTION_LEN = 2000
MAX_LIST_LIMIT = 100


def _clean_optional_description(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_EXCLUSION_DESCRIPTION_LEN:
        raise ValidationAppError(
            f"Exclusion description must not exceed {MAX_EXCLUSION_DESCRIPTION_LEN} characters."
        )
    return cleaned


class ScopeExclusionService:
    """Validation, canonicalization, ownership, and atomic audit logging for exclusions."""

    def __init__(
        self,
        exclusion_repository: ScopeExclusionRepository,
        engagement_repository: EngagementRepository,
        audit_service: AuditService | None = None,
    ) -> None:
        self._exclusion_repository = exclusion_repository
        self._engagement_repository = engagement_repository
        self._audit_service = audit_service

    async def _require_engagement(self, engagement_id: str) -> None:
        engagement = await self._engagement_repository.get_by_id(engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")

    async def create_exclusion(
        self,
        *,
        engagement_id: str,
        exclusion_type: TargetType,
        value: str,
        include_subdomains: bool = False,
        description: str | None = None,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> ScopeExclusionRecord:
        await self._require_engagement(engagement_id)

        if include_subdomains and exclusion_type is not TargetType.HOSTNAME:
            raise ValidationAppError("include_subdomains is only valid for hostname exclusions.")

        canonical_value = canonicalize_target_value(exclusion_type, value)
        submitted_value = value.strip()
        cleaned_desc = _clean_optional_description(description)

        try:
            record = await self._exclusion_repository.create(
                engagement_id=engagement_id,
                exclusion_type=exclusion_type,
                submitted_value=submitted_value,
                canonical_value=canonical_value,
                include_subdomains=include_subdomains,
                description=cleaned_desc,
                now=datetime.now(UTC),
                commit=False,
            )

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="policy.exclusion_created",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="scope_exclusion",
                    resource_id=record.id,
                    metadata={
                        "engagement_id": record.engagement_id,
                        "exclusion_type": record.exclusion_type.value,
                        "canonical_value": record.canonical_value,
                        "include_subdomains": record.include_subdomains,
                    },
                    commit=False,
                )

            await self._exclusion_repository.commit()
        except Exception:
            await self._exclusion_repository.rollback()
            raise

        logger.info(
            "Scope exclusion created",
            extra={
                "exclusion_id": record.id,
                "engagement_id": record.engagement_id,
                "exclusion_type": record.exclusion_type.value,
            },
        )
        return record

    async def get_exclusion(
        self,
        engagement_id: str,
        exclusion_id: str,
    ) -> ScopeExclusionRecord:
        await self._require_engagement(engagement_id)
        record = await self._exclusion_repository.get_by_id_for_engagement(
            engagement_id,
            exclusion_id,
        )
        if record is None:
            raise NotFoundError("Scope exclusion not found.")
        return record

    async def list_exclusions(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[ScopeExclusionRecord], int]:
        await self._require_engagement(engagement_id)
        bounded_limit = max(1, min(limit, MAX_LIST_LIMIT))
        bounded_offset = max(0, offset)
        return await self._exclusion_repository.list_by_engagement(
            engagement_id,
            limit=bounded_limit,
            offset=bounded_offset,
        )

    async def update_exclusion(
        self,
        engagement_id: str,
        exclusion_id: str,
        *,
        description: str | None = None,
        description_provided: bool = False,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> ScopeExclusionRecord:
        """Update permitted metadata (description only); canonical value & type are immutable."""
        if not description_provided:
            raise ValidationAppError("At least one updatable exclusion field must be provided.")

        await self._require_engagement(engagement_id)
        existing = await self._exclusion_repository.get_by_id_for_engagement(
            engagement_id,
            exclusion_id,
        )
        if existing is None:
            raise NotFoundError("Scope exclusion not found.")

        cleaned_desc = _clean_optional_description(description)

        try:
            updated = await self._exclusion_repository.update_description_for_engagement(
                engagement_id,
                exclusion_id,
                description=cleaned_desc,
                updated_at=datetime.now(UTC),
                commit=False,
            )
            if updated is None:
                raise NotFoundError("Scope exclusion not found.")

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="policy.exclusion_updated",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="scope_exclusion",
                    resource_id=updated.id,
                    metadata={
                        "engagement_id": updated.engagement_id,
                        "exclusion_type": updated.exclusion_type.value,
                        "changed_fields": (
                            ["description"] if cleaned_desc != existing.description else []
                        ),
                    },
                    commit=False,
                )

            await self._exclusion_repository.commit()
        except Exception:
            await self._exclusion_repository.rollback()
            raise

        logger.info(
            "Scope exclusion updated",
            extra={
                "exclusion_id": updated.id,
                "engagement_id": updated.engagement_id,
            },
        )
        return updated
