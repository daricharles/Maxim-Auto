"""Append-only audit-event service.

Validates event fields, enforces UTC timestamps, scrubs potential secrets from
event metadata before persistence, and exposes no update or delete operations.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from app.core.exceptions import ValidationAppError
from app.core.logging import redact_sensitive_data
from app.domain.audit import AuditEventRecord, AuditOutcome, NewAuditEvent
from app.repositories.audit_repository import AuditRepository

logger = logging.getLogger(__name__)

MAX_LIST_LIMIT = 200


class AuditService:
    """Application-level append-only audit service."""

    def __init__(self, repository: AuditRepository) -> None:
        self._repository = repository

    async def record_event(
        self,
        *,
        event_type: str,
        actor: str = "system",
        source: str = "backend",
        outcome: AuditOutcome = AuditOutcome.SUCCESS,
        resource_type: str | None = None,
        resource_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        occurred_at: datetime | None = None,
        commit: bool = True,
    ) -> AuditEventRecord:
        """Validate, sanitize, and append an immutable audit event."""
        cleaned_type = event_type.strip()
        cleaned_actor = actor.strip()
        cleaned_source = source.strip()

        if not cleaned_type:
            raise ValidationAppError("Audit event_type must not be empty.")
        if not cleaned_actor:
            raise ValidationAppError("Audit actor must not be empty.")
        if not cleaned_source:
            raise ValidationAppError("Audit source must not be empty.")

        timestamp = occurred_at or datetime.now(UTC)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        else:
            timestamp = timestamp.astimezone(UTC)

        raw_metadata = metadata if metadata is not None else {}
        sanitized_metadata = redact_sensitive_data(raw_metadata)
        if not isinstance(sanitized_metadata, dict):
            raise ValidationAppError("Audit metadata must be a JSON object.")

        new_event = NewAuditEvent(
            event_type=cleaned_type,
            actor=cleaned_actor,
            source=cleaned_source,
            outcome=outcome,
            resource_type=resource_type.strip() if resource_type else None,
            resource_id=resource_id.strip() if resource_id else None,
            metadata=sanitized_metadata,
            occurred_at=timestamp,
        )
        record = await self._repository.append(new_event, commit=commit)
        logger.info(
            "Audit event recorded",
            extra={
                "audit_event_id": record.id,
                "event_type": record.event_type,
                "actor": record.actor,
                "source": record.source,
                "outcome": record.outcome.value,
            },
        )
        return record

    async def get_event(self, event_id: str) -> AuditEventRecord | None:
        """Fetch a persisted audit event by ID."""
        return await self._repository.get_by_id(event_id)

    async def list_events(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        event_type: str | None = None,
    ) -> tuple[list[AuditEventRecord], int]:
        """List audit events newest-first with bounded pagination."""
        bounded_limit = max(1, min(limit, MAX_LIST_LIMIT))
        bounded_offset = max(0, offset)
        cleaned_type = event_type.strip() if event_type and event_type.strip() else None
        return await self._repository.list_events(
            limit=bounded_limit,
            offset=bounded_offset,
            event_type=cleaned_type,
        )
