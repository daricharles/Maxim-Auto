"""Domain types for append-only security and lifecycle audit events."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class AuditOutcome(StrEnum):
    """Normalized outcome of an audited security or lifecycle action."""

    SUCCESS = "success"
    DENIED = "denied"
    FAILURE = "failure"
    INFO = "info"


@dataclass(frozen=True, slots=True)
class NewAuditEvent:
    """Immutable input for recording a new append-only audit event."""

    event_type: str
    actor: str
    source: str
    outcome: AuditOutcome = AuditOutcome.SUCCESS
    resource_type: str | None = None
    resource_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    occurred_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class AuditEventRecord:
    """Immutable persisted audit-event domain representation.

    `previous_event_hash` and `event_hash` are reserved for future hash-chaining
    integrity protections; Phase 1 establishes the append-only persistence
    foundation only.
    """

    id: str
    schema_version: int
    event_type: str
    actor: str
    source: str
    outcome: AuditOutcome
    resource_type: str | None
    resource_id: str | None
    metadata: dict[str, Any]
    occurred_at: datetime
    previous_event_hash: str | None = None
    event_hash: str | None = None
