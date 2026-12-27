"""Application service for managing security assessment engagements."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from sqlalchemy.exc import DBAPIError

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.domain.audit import AuditOutcome
from app.domain.engagements import EngagementRecord, EngagementStatus, RedirectPolicy
from app.repositories.engagement_repository import EngagementRepository
from app.services.audit_service import AuditService

logger = logging.getLogger(__name__)

MAX_ENGAGEMENT_NAME_LEN = 128
MAX_ENGAGEMENT_DESCRIPTION_LEN = 2000
MAX_LIST_LIMIT = 100


def _clean_name(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise ValidationAppError("Engagement name must not be empty.")
    if len(cleaned) > MAX_ENGAGEMENT_NAME_LEN:
        raise ValidationAppError(
            f"Engagement name must not exceed {MAX_ENGAGEMENT_NAME_LEN} characters."
        )
    return cleaned


def _clean_optional_description(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) > MAX_ENGAGEMENT_DESCRIPTION_LEN:
        raise ValidationAppError(
            f"Engagement description must not exceed {MAX_ENGAGEMENT_DESCRIPTION_LEN} characters."
        )
    return cleaned


class EngagementService:
    """Business rules, validation, and atomic audit logging for engagements."""

    def __init__(
        self,
        repository: EngagementRepository,
        audit_service: AuditService | None = None,
    ) -> None:
        self._repository = repository
        self._audit_service = audit_service

    async def create_engagement(
        self,
        *,
        name: str,
        description: str | None = None,
        status: EngagementStatus = EngagementStatus.DRAFT,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> EngagementRecord:
        cleaned_name = _clean_name(name)
        cleaned_desc = _clean_optional_description(description)

        try:
            record = await self._repository.create(
                name=cleaned_name,
                description=cleaned_desc,
                status=status,
                now=datetime.now(UTC),
                commit=False,
            )

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="engagement.created",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="engagement",
                    resource_id=record.id,
                    metadata={"status": record.status.value},
                    commit=False,
                )

            await self._repository.commit()
        except Exception:
            await self._repository.rollback()
            raise
        logger.info(
            "Engagement created",
            extra={"engagement_id": record.id, "status": record.status.value},
        )
        return record

    async def get_engagement(self, engagement_id: str) -> EngagementRecord:
        record = await self._repository.get_by_id(engagement_id)
        if record is None:
            raise NotFoundError("Engagement not found.")
        return record

    async def list_engagements(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: EngagementStatus | None = None,
    ) -> tuple[list[EngagementRecord], int]:
        bounded_limit = max(1, min(limit, MAX_LIST_LIMIT))
        bounded_offset = max(0, offset)
        return await self._repository.list_engagements(
            limit=bounded_limit,
            offset=bounded_offset,
            status=status,
        )

    async def update_engagement(
        self,
        engagement_id: str,
        *,
        name: str | None = None,
        name_provided: bool = False,
        description: str | None = None,
        description_provided: bool = False,
        status: EngagementStatus | None = None,
        status_provided: bool = False,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> EngagementRecord:
        if not (name_provided or description_provided or status_provided):
            raise ValidationAppError("At least one updatable engagement field must be provided.")

        existing = await self._repository.get_by_id(engagement_id)
        if existing is None:
            raise NotFoundError("Engagement not found.")

        cleaned_name: str | None = None
        if name_provided:
            if name is None:
                raise ValidationAppError("Engagement name must not be null.")
            cleaned_name = _clean_name(name)

        cleaned_desc = _clean_optional_description(description) if description_provided else None

        next_status: EngagementStatus | None = None
        if status_provided:
            if status is None:
                raise ValidationAppError("Engagement status must not be null.")
            next_status = status

        changed_fields: list[str] = []
        if name_provided and cleaned_name != existing.name:
            changed_fields.append("name")
        if description_provided and cleaned_desc != existing.description:
            changed_fields.append("description")
        if status_provided and next_status != existing.status:
            changed_fields.append("status")

        try:
            updated = await self._repository.update(
                engagement_id,
                name=cleaned_name,
                description=cleaned_desc,
                description_provided=description_provided,
                status=next_status,
                updated_at=datetime.now(UTC),
                commit=False,
            )
            if updated is None:
                raise NotFoundError("Engagement not found.")

            if self._audit_service is not None:
                metadata: dict[str, object] = {
                    "changed_fields": changed_fields,
                    "status": updated.status.value,
                }
                if existing.status != updated.status:
                    metadata["previous_status"] = existing.status.value
                await self._audit_service.record_event(
                    event_type="engagement.updated",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="engagement",
                    resource_id=updated.id,
                    metadata=metadata,
                    commit=False,
                )

            await self._repository.commit()
        except Exception:
            await self._repository.rollback()
            raise
        logger.info(
            "Engagement updated",
            extra={
                "engagement_id": updated.id,
                "changed_fields": changed_fields,
                "status": updated.status.value,
            },
        )
        return updated

    async def set_lab_host_attested(
        self,
        engagement_id: str,
        *,
        value: bool,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> EngagementRecord:
        """Owner-set c0 lab flag (ADR-020 §20). Only while the engagement is a draft.

        This is the only writer. It is not part of generic engagement or policy updates, and
        nothing derived from tool output or an LLM reaches it. The database triggers also lock
        the flag once any launch decision exists, whatever this check says.
        """
        if not isinstance(value, bool):
            raise ValidationAppError("lab_host_attested must be a boolean.")
        existing = await self._repository.get_by_id(engagement_id)
        if existing is None:
            raise NotFoundError("Engagement not found.")
        if existing.status is not EngagementStatus.DRAFT:
            raise ConflictError("The lab flag can be changed only while the engagement is a draft.")
        if existing.lab_host_attested == value:
            return existing
        try:
            updated = await self._repository.set_lab_host_attested(
                engagement_id, value=value, updated_at=datetime.now(UTC), commit=False
            )
            if updated is None:
                raise NotFoundError("Engagement not found.")
            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="policy.engagement_lab_flag_updated",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="engagement",
                    resource_id=updated.id,
                    metadata={
                        "previous_lab_host_attested": existing.lab_host_attested,
                        "lab_host_attested": updated.lab_host_attested,
                        "host_boundary": "operator_attested_lab (unverified)",
                    },
                    commit=False,
                )
            await self._repository.commit()
        except DBAPIError as exc:  # a trigger refused (locked, or not a draft)
            await self._repository.rollback()
            raise ConflictError("The lab flag is locked for this engagement.") from exc
        except Exception:
            await self._repository.rollback()
            raise
        logger.info(
            "Engagement lab flag updated",
            extra={"engagement_id": updated.id, "lab_host_attested": updated.lab_host_attested},
        )
        return updated

    async def update_policy_settings(
        self,
        engagement_id: str,
        *,
        allow_private_targets: bool | None = None,
        allow_private_targets_provided: bool = False,
        redirect_policy: RedirectPolicy | None = None,
        redirect_policy_provided: bool = False,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> EngagementRecord:
        if not (allow_private_targets_provided or redirect_policy_provided):
            raise ValidationAppError(
                "At least one policy setting (allow_private_targets or redirect_policy) "
                "must be provided."
            )

        existing = await self._repository.get_by_id(engagement_id)
        if existing is None:
            raise NotFoundError("Engagement not found.")

        next_private: bool | None = None
        if allow_private_targets_provided:
            if not isinstance(allow_private_targets, bool):
                raise ValidationAppError("allow_private_targets must be a boolean.")
            next_private = allow_private_targets

        next_redirect: RedirectPolicy | None = None
        if redirect_policy_provided:
            if redirect_policy is None:
                raise ValidationAppError("redirect_policy must not be null.")
            next_redirect = redirect_policy

        try:
            updated = await self._repository.update_policy_settings(
                engagement_id,
                allow_private_targets=next_private,
                redirect_policy=next_redirect,
                updated_at=datetime.now(UTC),
                commit=False,
            )
            if updated is None:
                raise NotFoundError("Engagement not found.")

            if self._audit_service is not None:
                if (
                    allow_private_targets_provided
                    and updated.allow_private_targets != existing.allow_private_targets
                ):
                    await self._audit_service.record_event(
                        event_type="policy.engagement_private_targets_updated",
                        actor=actor,
                        source=source,
                        outcome=AuditOutcome.SUCCESS,
                        resource_type="engagement",
                        resource_id=updated.id,
                        metadata={
                            "previous_allow_private_targets": existing.allow_private_targets,
                            "allow_private_targets": updated.allow_private_targets,
                        },
                        commit=False,
                    )

                if (
                    redirect_policy_provided
                    and updated.redirect_policy is not existing.redirect_policy
                ):
                    await self._audit_service.record_event(
                        event_type="policy.engagement_redirect_policy_updated",
                        actor=actor,
                        source=source,
                        outcome=AuditOutcome.SUCCESS,
                        resource_type="engagement",
                        resource_id=updated.id,
                        metadata={
                            "previous_redirect_policy": existing.redirect_policy.value,
                            "redirect_policy": updated.redirect_policy.value,
                        },
                        commit=False,
                    )

            await self._repository.commit()
        except Exception:
            await self._repository.rollback()
            raise

        logger.info(
            "Engagement policy settings updated",
            extra={
                "engagement_id": updated.id,
                "allow_private_targets": updated.allow_private_targets,
                "redirect_policy": updated.redirect_policy.value,
            },
        )
        return updated
