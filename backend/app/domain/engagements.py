"""Domain models for engagements, engagement-owned targets, and authorization records."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class RedirectPolicy(StrEnum):
    """Closed engagement-level HTTP redirect handling policy."""

    DENY = "deny"
    ALLOW_IN_SCOPE = "allow_in_scope"


class EngagementStatus(StrEnum):
    """Controlled lifecycle status of a security engagement."""

    DRAFT = "draft"
    ACTIVE = "active"
    COMPLETED = "completed"
    ARCHIVED = "archived"


class TargetType(StrEnum):
    """Supported asset target types for Phase 3A.1."""

    HOSTNAME = "hostname"
    IP = "ip"
    CIDR = "cidr"
    URL = "url"


@dataclass(frozen=True, slots=True)
class EngagementRecord:
    """Persisted domain representation of a security assessment engagement."""

    id: str
    name: str
    description: str | None
    status: EngagementStatus
    created_at: datetime
    updated_at: datetime
    allow_private_targets: bool = False
    redirect_policy: RedirectPolicy = RedirectPolicy.DENY
    lab_host_attested: bool = False


@dataclass(frozen=True, slots=True)
class TargetRecord:
    """Persisted domain representation of an asset belonging to an engagement."""

    id: str
    engagement_id: str
    name: str
    target_type: TargetType
    value: str
    description: str | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class AuthorizationRecord:
    """Documented authorization metadata associated with an engagement.

    Presence of an authorization record documents operator-supplied authorization
    evidence only; deterministic scope and execution eligibility enforcement are
    handled separately by the policy engine (Phase 3B).
    """

    id: str
    engagement_id: str
    authorization_reference: str | None
    authorized_by: str | None
    valid_from: datetime | None
    valid_until: datetime | None
    notes: str | None
    created_at: datetime
    updated_at: datetime
    revoked_at: datetime | None = None
