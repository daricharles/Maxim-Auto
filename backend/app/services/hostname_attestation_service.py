"""Create, list and revoke HTTPS hostname-scope attestations (ADR-020 §7.7 Model B, §26).

The owner supplies the claim and its evidence; this service validates the form, bounds the
validity window, binds the claim to a content hash and writes an audit event. It never judges
whether the claim is true (``NOTICE`` says so) and it never grants anything: the launch evaluator
decides, deterministically, from the stored row.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.db.models.hostname_attestation import HostnameScopeAttestationModel
from app.domain.audit import AuditOutcome
from app.domain.hostname_attestation import (
    MAX_EVIDENCE_LEN,
    MAX_HOSTNAMES,
    MAX_VALIDITY_DAYS,
    AttestationInvalid,
    content_hash,
    normalize_hostname,
    normalize_pinned_ip,
)
from app.repositories.engagement_repository import EngagementRepository
from app.repositories.hostname_attestation_repository import (
    SQLAlchemyHostnameAttestationRepository,
)
from app.services.audit_service import AuditService

logger = logging.getLogger(__name__)

MAX_ATTESTED_BY_LEN = 256
MAX_LIST_LIMIT = 100


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


class HostnameAttestationService:
    def __init__(
        self,
        repository: SQLAlchemyHostnameAttestationRepository,
        engagements: EngagementRepository,
        audit: AuditService | None = None,
    ) -> None:
        self._repo, self._engagements, self._audit = repository, engagements, audit

    async def _require_engagement(self, engagement_id: str) -> None:
        if await self._engagements.get_by_id(engagement_id) is None:
            raise NotFoundError("Engagement not found.")

    async def create(
        self,
        *,
        engagement_id: str,
        pinned_ip: str,
        hostnames: list[str],
        evidence: str,
        attested_by: str,
        valid_from: datetime | None = None,
        valid_until: datetime,
        now: datetime | None = None,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> HostnameScopeAttestationModel:
        await self._require_engagement(engagement_id)
        clock = _utc(now or datetime.now(UTC))
        try:
            ip = normalize_pinned_ip(pinned_ip)
            names = tuple(sorted({normalize_hostname(h) for h in hostnames}))
        except AttestationInvalid as exc:
            raise ValidationAppError(f"Invalid attestation: {exc.reason}.") from exc
        if not names or len(names) > MAX_HOSTNAMES:
            raise ValidationAppError(f"Provide 1 to {MAX_HOSTNAMES} distinct hostnames.")
        text = evidence.strip()
        who = attested_by.strip()
        if not text or len(text) > MAX_EVIDENCE_LEN:
            raise ValidationAppError(f"evidence is required (at most {MAX_EVIDENCE_LEN} chars).")
        if not who or len(who) > MAX_ATTESTED_BY_LEN:
            raise ValidationAppError("attested_by is required.")
        start = _utc(valid_from) if valid_from is not None else clock
        end = _utc(valid_until)
        if end <= start:
            raise ValidationAppError("valid_until must be strictly later than valid_from.")
        if end <= clock:
            raise ValidationAppError("valid_until must be in the future.")
        if end - start > timedelta(days=MAX_VALIDITY_DAYS):
            raise ValidationAppError(f"An attestation may last at most {MAX_VALIDITY_DAYS} days.")
        row = HostnameScopeAttestationModel(
            id=str(uuid4()),
            engagement_id=engagement_id,
            pinned_ip=ip,
            hostnames_json=list(names),
            evidence=text,
            attested_by=who,
            valid_from=start,
            valid_until=end,
            content_hash=content_hash(
                engagement_id=engagement_id,
                pinned_ip=ip,
                hostnames=names,
                evidence=text,
                attested_by=who,
                valid_from=start,
                valid_until=end,
            ),
            created_at=clock,
        )
        try:
            await self._repo.add(row, commit=False)
            if self._audit is not None:  # never the evidence text itself
                await self._audit.record_event(
                    event_type="hostname_attestation.created",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="hostname_scope_attestation",
                    resource_id=row.id,
                    metadata={
                        "engagement_id": engagement_id,
                        "pinned_ip": ip,
                        "hostname_count": len(names),
                        "content_hash": row.content_hash,
                        "valid_until": end.isoformat(),
                        "basis": "attested_dedicated_ip",
                    },
                    commit=False,
                )
            await self._repo.commit()
        except Exception:
            await self._repo.rollback()
            raise
        logger.info("Hostname attestation created", extra={"attestation_id": row.id})
        return row

    async def list(
        self, engagement_id: str, *, limit: int = 50, offset: int = 0
    ) -> tuple[list[HostnameScopeAttestationModel], int]:
        await self._require_engagement(engagement_id)
        return await self._repo.list_for_engagement(
            engagement_id, limit=min(max(limit, 1), MAX_LIST_LIMIT), offset=max(offset, 0)
        )

    async def revoke(
        self,
        engagement_id: str,
        attestation_id: str,
        *,
        actor: str = "local_user",
        source: str = "desktop_api",
    ) -> HostnameScopeAttestationModel:
        await self._require_engagement(engagement_id)
        row = await self._repo.get(engagement_id, attestation_id)
        if row is None:
            raise NotFoundError("Attestation not found.")
        if row.revoked_at is not None:
            raise ConflictError("The attestation is already revoked.")
        try:
            if not await self._repo.revoke(
                engagement_id, attestation_id, at=datetime.now(UTC), commit=False
            ):
                raise ConflictError("The attestation is already revoked.")
            if self._audit is not None:
                await self._audit.record_event(
                    event_type="hostname_attestation.revoked",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.SUCCESS,
                    resource_type="hostname_scope_attestation",
                    resource_id=attestation_id,
                    metadata={"engagement_id": engagement_id, "content_hash": row.content_hash},
                    commit=False,
                )
            await self._repo.commit()
        except Exception:
            await self._repo.rollback()
            raise
        refreshed = await self._repo.get(engagement_id, attestation_id)
        assert refreshed is not None  # noqa: S101
        return refreshed
