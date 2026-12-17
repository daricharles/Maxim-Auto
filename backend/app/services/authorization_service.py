"""Application service for engagement-owned authorization documentation records."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.domain.audit import AuditOutcome
from app.domain.engagements import AuthorizationRecord
from app.repositories.authorization_repository import AuthorizationRepository
from app.repositories.engagement_repository import EngagementRepository
from app.services.audit_service import AuditService

logger = logging.getLogger(__name__)

MAX_REFERENCE_LEN = 256
MAX_AUTHORIZED_BY_LEN = 256
MAX_NOTES_LEN = 4000
MAX_LIST_LIMIT = 100


def _clean_optional_text(raw: str | None, *, field_name: str, max_length: int) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if len(cleaned) > max_length:
        raise ValidationAppError(f"{field_name} must not exceed {max_length} characters.")
    return cleaned


def _normalize_optional_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _validate_window(valid_from: datetime | None, valid_until: datetime | None) -> None:
    if valid_from is not None and valid_until is not None and valid_until <= valid_from:
        raise ValidationAppError("valid_until must be strictly later than valid_from.")


class AuthorizationService:
    """Business rules, validation, ownership checks, and audit logging for authorizations."""

    def __init__(
        self,
        authorization_repository: AuthorizationRepository,
        engagement_repository: EngagementRepository,
        audit_service: AuditService | None = None,
    ) -> None:
        self._authorization_repository = authorization_repository
        self._engagement_repository = engagement_repository
        self._audit_service = audit_service

    async def _require_engagement(self, engagement_id: str) -> None:
        engagement = await self._engagement_repository.get_by_id(engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")

    async def create_authorization(
        self,
        *,
        engagement_id: str,
        authorization_reference: str | None = None,
        authorized_by: str | None = None,
        valid_from: datetime | None = None,
        valid_until: datetime | None = None,
        notes: str | None = None,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> AuthorizationRecord:
        await self._require_engagement(engagement_id)

        cleaned_ref = _clean_optional_text(
            authorization_reference,
            field_name="authorization_reference",
            max_length=MAX_REFERENCE_LEN,
        )
        cleaned_by = _clean_optional_text(
            authorized_by,
            field_name="authorized_by",
            max_length=MAX_AUTHORIZED_BY_LEN,
        )
        cleaned_notes = _clean_optional_text(
            notes,
            field_name="notes",
            max_length=MAX_NOTES_LEN,
        )
        utc_from = _normalize_optional_utc(valid_from)
        utc_until = _normalize_optional_utc(valid_until)
        _validate_window(utc_from, utc_until)

        try:
            record = await self._authorization_repository.create(
                engagement_id=engagement_id,
                authorization_reference=cleaned_ref,
                authorized_by=cleaned_by,
                valid_from=utc_from,
                valid_until=utc_until,
                notes=cleaned_notes,
                now=datetime.now(UTC),
                commit=False,
            )

            if self._audit_service is not None:
                # Record minimal non-sensitive metadata (never log notes or document contents).
                await self._audit_service.record_event(
                    event_type="authorization.created",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="authorization_record",
                    resource_id=record.id,
                    metadata={
                        "engagement_id": record.engagement_id,
                        "has_reference": record.authorization_reference is not None,
                        "has_approver": record.authorized_by is not None,
                        "has_valid_from": record.valid_from is not None,
                        "has_valid_until": record.valid_until is not None,
                    },
                    commit=False,
                )

            await self._authorization_repository.commit()
        except Exception:
            await self._authorization_repository.rollback()
            raise
        logger.info(
            "Authorization record created",
            extra={
                "record_id": record.id,
                "engagement_id": record.engagement_id,
            },
        )
        return record

    async def list_authorizations(
        self,
        engagement_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuthorizationRecord], int]:
        await self._require_engagement(engagement_id)
        bounded_limit = max(1, min(limit, MAX_LIST_LIMIT))
        bounded_offset = max(0, offset)
        return await self._authorization_repository.list_by_engagement(
            engagement_id,
            limit=bounded_limit,
            offset=bounded_offset,
        )

    async def update_authorization(
        self,
        engagement_id: str,
        authorization_id: str,
        *,
        authorization_reference: str | None = None,
        authorization_reference_provided: bool = False,
        authorized_by: str | None = None,
        authorized_by_provided: bool = False,
        valid_from: datetime | None = None,
        valid_from_provided: bool = False,
        valid_until: datetime | None = None,
        valid_until_provided: bool = False,
        notes: str | None = None,
        notes_provided: bool = False,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> AuthorizationRecord:
        if not (
            authorization_reference_provided
            or authorized_by_provided
            or valid_from_provided
            or valid_until_provided
            or notes_provided
        ):
            raise ValidationAppError("At least one updatable authorization field must be provided.")

        await self._require_engagement(engagement_id)
        existing = await self._authorization_repository.get_by_id_for_engagement(
            engagement_id,
            authorization_id,
        )
        if existing is None:
            raise NotFoundError("Authorization record not found.")
        if existing.revoked_at is not None:
            raise ConflictError(
                "Revoked authorization records are immutable and cannot be updated or reactivated."
            )

        cleaned_ref = (
            _clean_optional_text(
                authorization_reference,
                field_name="authorization_reference",
                max_length=MAX_REFERENCE_LEN,
            )
            if authorization_reference_provided
            else existing.authorization_reference
        )
        cleaned_by = (
            _clean_optional_text(
                authorized_by,
                field_name="authorized_by",
                max_length=MAX_AUTHORIZED_BY_LEN,
            )
            if authorized_by_provided
            else existing.authorized_by
        )
        cleaned_notes = (
            _clean_optional_text(
                notes,
                field_name="notes",
                max_length=MAX_NOTES_LEN,
            )
            if notes_provided
            else existing.notes
        )
        effective_from = (
            _normalize_optional_utc(valid_from) if valid_from_provided else existing.valid_from
        )
        effective_until = (
            _normalize_optional_utc(valid_until) if valid_until_provided else existing.valid_until
        )
        _validate_window(effective_from, effective_until)

        changed_fields: list[str] = []
        if authorization_reference_provided and cleaned_ref != existing.authorization_reference:
            changed_fields.append("reference")
        if authorized_by_provided and cleaned_by != existing.authorized_by:
            changed_fields.append("approver")
        if valid_from_provided and effective_from != existing.valid_from:
            changed_fields.append("valid_from")
        if valid_until_provided and effective_until != existing.valid_until:
            changed_fields.append("valid_until")
        if notes_provided and cleaned_notes != existing.notes:
            changed_fields.append("notes")

        try:
            updated = await self._authorization_repository.update_for_engagement(
                engagement_id,
                authorization_id,
                authorization_reference=cleaned_ref,
                authorization_reference_provided=authorization_reference_provided,
                authorized_by=cleaned_by,
                authorized_by_provided=authorized_by_provided,
                valid_from=effective_from,
                valid_from_provided=valid_from_provided,
                valid_until=effective_until,
                valid_until_provided=valid_until_provided,
                notes=cleaned_notes,
                notes_provided=notes_provided,
                updated_at=datetime.now(UTC),
                commit=False,
            )
            if updated is None:
                raise NotFoundError("Authorization record not found.")

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="authorization.updated",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="authorization_record",
                    resource_id=updated.id,
                    metadata={
                        "engagement_id": updated.engagement_id,
                        "changed_fields": changed_fields,
                        "has_valid_from": updated.valid_from is not None,
                        "has_valid_until": updated.valid_until is not None,
                    },
                    commit=False,
                )

            await self._authorization_repository.commit()
        except Exception:
            await self._authorization_repository.rollback()
            raise
        logger.info(
            "Authorization record updated",
            extra={
                "record_id": updated.id,
                "engagement_id": updated.engagement_id,
                "changed_fields": changed_fields,
            },
        )
        return updated

    async def revoke_authorization(
        self,
        engagement_id: str,
        authorization_id: str,
        *,
        now: datetime | None = None,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> AuthorizationRecord:
        """Explicitly and permanently revoke an engagement-owned authorization record."""
        await self._require_engagement(engagement_id)
        existing = await self._authorization_repository.get_by_id_for_engagement(
            engagement_id,
            authorization_id,
        )
        if existing is None:
            raise NotFoundError("Authorization record not found.")
        if existing.revoked_at is not None:
            raise ConflictError("Authorization record is already revoked.")

        revoked_ts = _normalize_optional_utc(now) or datetime.now(UTC)

        try:
            revoked = await self._authorization_repository.revoke_for_engagement(
                engagement_id,
                authorization_id,
                revoked_at=revoked_ts,
                commit=False,
            )
            if revoked is None:
                raise NotFoundError("Authorization record not found.")

            if self._audit_service is not None:
                await self._audit_service.record_event(
                    event_type="policy.authorization_revoked",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="authorization_record",
                    resource_id=revoked.id,
                    metadata={
                        "engagement_id": revoked.engagement_id,
                        "revoked_at": revoked.revoked_at.isoformat()
                        if revoked.revoked_at is not None
                        else None,
                    },
                    commit=False,
                )

            await self._authorization_repository.commit()
        except Exception:
            await self._authorization_repository.rollback()
            raise

        logger.info(
            "Authorization record revoked",
            extra={
                "record_id": revoked.id,
                "engagement_id": revoked.engagement_id,
            },
        )
        return revoked
