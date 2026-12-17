"""Read-only API schemas for audit events."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.domain.audit import AuditEventRecord, AuditOutcome


class AuditEventRead(BaseModel):
    """Serialized read-only representation of an audit event."""

    model_config = ConfigDict(extra="forbid")

    id: str
    schema_version: int
    event_type: str
    actor: str
    source: str
    outcome: AuditOutcome
    resource_type: str | None = None
    resource_id: str | None = None
    metadata: dict[str, Any]
    occurred_at: datetime

    @classmethod
    def from_domain(cls, record: AuditEventRecord) -> AuditEventRead:
        return cls(
            id=record.id,
            schema_version=record.schema_version,
            event_type=record.event_type,
            actor=record.actor,
            source=record.source,
            outcome=record.outcome,
            resource_type=record.resource_type,
            resource_id=record.resource_id,
            metadata=record.metadata,
            occurred_at=record.occurred_at,
        )


class AuditEventListResponse(BaseModel):
    """Paginated read-only list of audit events."""

    model_config = ConfigDict(extra="forbid")

    items: list[AuditEventRead]
    total: int
    limit: int
    offset: int
