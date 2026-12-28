"""API schemas for HTTPS hostname-scope attestations (ADR-020 §26)."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.db.models.hostname_attestation import HostnameScopeAttestationModel
from app.domain.hostname_attestation import NOTICE


class HostnameAttestationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pinned_ip: str = Field(min_length=7, max_length=15)
    hostnames: list[str] = Field(min_length=1, max_length=16)
    evidence: str = Field(min_length=1, max_length=4000)
    attested_by: str = Field(min_length=1, max_length=256)
    valid_from: datetime | None = None
    valid_until: datetime


class HostnameAttestationRead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    engagement_id: str
    pinned_ip: str
    hostnames: list[str]
    evidence: str
    attested_by: str
    valid_from: datetime
    valid_until: datetime
    content_hash: str
    revoked_at: datetime | None
    created_at: datetime
    notice: str = NOTICE

    @classmethod
    def from_model(cls, row: HostnameScopeAttestationModel) -> HostnameAttestationRead:
        return cls(
            id=row.id,
            engagement_id=row.engagement_id,
            pinned_ip=row.pinned_ip,
            hostnames=list(row.hostnames_json),
            evidence=row.evidence,
            attested_by=row.attested_by,
            valid_from=row.valid_from,
            valid_until=row.valid_until,
            content_hash=row.content_hash,
            revoked_at=row.revoked_at,
            created_at=row.created_at,
        )


class HostnameAttestationListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[HostnameAttestationRead]
    total: int
    limit: int
    offset: int
