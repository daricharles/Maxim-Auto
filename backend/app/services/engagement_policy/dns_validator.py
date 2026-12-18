"""Explicit internal DNS validation orchestration service (Phase 3B.3 Stage 4).

Responsibilities:
- Load persisted engagement, engagement-owned target, and scope exclusions.
- Verify the target is a canonical hostname or hostname-based URL eligible for DNS
  validation, and reject any caller-supplied hostname that conflicts with the persisted target.
- Invoke an injected `AsyncDNSClient` explicitly (never triggered automatically or by
  ordinary offline `/policy/evaluate`).
- Delegate all DNS policy, CNAME, TTL, address-tier, and exclusion checks to the pure
  `evaluate_dns_resolution()` and `verify_dns_result_for_context()` domain functions.
- Record minimal, non-sensitive audit metadata atomically with transaction rollback on failure.

Important security boundary:
- A `VALID` `DNSValidationResult` NEVER authorizes execution (`allows_execution` is always
  `False`) and never expands registered target scope.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime

from app.core.exceptions import NotFoundError, ValidationAppError
from app.domain.address_policy import ADDRESS_CLASSIFIER_VERSION
from app.domain.audit import AuditOutcome
from app.domain.dns_policy import (
    DNS_POLICY_VERSION,
    DNSValidationResult,
    DNSValidationStatus,
    evaluate_dns_resolution,
    verify_dns_result_for_context,
)
from app.domain.engagements import TargetRecord, TargetType
from app.domain.policy import PolicyReasonCode
from app.domain.scope_matcher import parse_and_validate_url_for_scope
from app.domain.target_canonicalizer import canonicalize_hostname
from app.repositories.engagement_repository import EngagementRepository
from app.repositories.scope_exclusion_repository import ScopeExclusionRepository
from app.repositories.target_repository import TargetRepository
from app.services.audit_service import AuditService
from app.services.engagement_policy.dns_resolver import AsyncDNSClient

logger = logging.getLogger(__name__)


def _extract_authorized_hostname(target: TargetRecord) -> str:
    """Validate persisted target eligibility and return its canonical authorized hostname."""
    if target.target_type is TargetType.HOSTNAME:
        canonical = canonicalize_hostname(target.value)
        if canonical != target.value:
            raise ValidationAppError("Persisted hostname target is not in canonical form.")
        return canonical

    if target.target_type is TargetType.URL:
        parsed = parse_and_validate_url_for_scope(target.value)
        if parsed.canonical_url != target.value:
            raise ValidationAppError("Persisted URL target is not in canonical form.")
        if parsed.host_ip is not None:
            raise ValidationAppError("DNS validation is not supported for IP-literal URL targets.")
        canonical = canonicalize_hostname(parsed.host)
        return canonical

    raise ValidationAppError(
        "DNS validation is only supported for hostname and hostname-based URL targets."
    )


class DNSValidator:
    """Controlled internal service orchestrating async DNS resolution and pure DNS policy."""

    def __init__(
        self,
        engagement_repository: EngagementRepository,
        target_repository: TargetRepository,
        exclusion_repository: ScopeExclusionRepository,
        dns_client: AsyncDNSClient,
        audit_service: AuditService | None = None,
        *,
        now_fn: Callable[[], datetime] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
    ) -> None:
        """Initialize `DNSValidator`.

        Shared-session invariant: when `audit_service` is supplied alongside SQLAlchemy
        repositories, `engagement_repository` and `audit_service`'s underlying repository
        MUST share the same `AsyncSession` so audit persistence commits and rolls back
        atomically on one transaction.
        """
        if audit_service is not None:
            eng_session = getattr(engagement_repository, "_session", None)
            audit_repo = getattr(audit_service, "_repository", None)
            audit_session = getattr(audit_repo, "_session", None)
            if (
                eng_session is not None
                and audit_session is not None
                and eng_session is not audit_session
            ):
                raise ValidationAppError(
                    "DNSValidator requires engagement_repository and audit_service to share "
                    "the same AsyncSession."
                )

        self._engagement_repository = engagement_repository
        self._target_repository = target_repository
        self._exclusion_repository = exclusion_repository
        self._dns_client = dns_client
        self._audit_service = audit_service
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._monotonic_fn = monotonic_fn or time.monotonic

    async def validate_target_dns(
        self,
        *,
        engagement_id: str,
        target_id: str,
        expected_hostname: str | None = None,
        actor: str = "local_user",
        source: str = "policy_service",
    ) -> DNSValidationResult:
        """Explicitly resolve and validate DNS for a registered engagement target.

        Never trusts a caller-supplied hostname over the persisted target, never
        authorizes execution (`allows_execution=False`), and records a minimal atomic
        audit event.
        """
        # 1. Load engagement
        engagement = await self._engagement_repository.get_by_id(engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")

        # 2. Load target strictly within engagement (rejects cross-engagement targets)
        target = await self._target_repository.get_by_id_for_engagement(
            engagement.id,
            target_id,
        )
        if target is None or target.engagement_id != engagement.id:
            raise NotFoundError("Target not found.")

        # 3. Verify target eligibility and extract canonical authorized hostname
        authorized_hostname = _extract_authorized_hostname(target)

        # 4. Reject any caller-supplied expected_hostname that conflicts with persisted target
        if expected_hostname is not None:
            canonical_expected = canonicalize_hostname(expected_hostname)
            if canonical_expected != authorized_hostname:
                raise ValidationAppError(
                    "Supplied hostname does not match the registered target's authorized hostname."
                )

        # 5. Load engagement-owned scope exclusions
        exclusions = await self._exclusion_repository.list_all_for_engagement(engagement.id)

        # 6. Invoke async DNS resolver explicitly (fail closed on unexpected resolver error)
        resolver_error_code: str | None = None
        try:
            raw_resolution = await self._dns_client.resolve(authorized_hostname)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning(
                "DNS validation failed closed due to unexpected resolver exception",
                extra={"engagement_id": engagement.id, "target_id": target.id},
            )
            resolver_error_code = "resolver_exception"
            result = DNSValidationResult(
                engagement_id=engagement.id,
                target_id=target.id,
                authorized_hostname=authorized_hostname,
                status=DNSValidationStatus.FAILED_CLOSED,
                cname_chain=(),
                resolved_addresses=(),
                pinned_destinations=(),
                effective_ttl_seconds=None,
                resolved_at=self._now_fn(),
                expires_at=None,
                monotonic_expires_at=None,
                resolver_version=self._dns_client.resolver_version,
                classifier_version=ADDRESS_CLASSIFIER_VERSION,
                dns_policy_version=DNS_POLICY_VERSION,
                reason_codes=(PolicyReasonCode.DNS_RESOLUTION_FAILED,),
                explanation="DNS resolution failed closed due to an internal resolver error.",
            )
        else:
            resolver_error_code = raw_resolution.error_code
            if raw_resolution.requested_hostname != authorized_hostname:
                result = DNSValidationResult(
                    engagement_id=engagement.id,
                    target_id=target.id,
                    authorized_hostname=authorized_hostname,
                    status=DNSValidationStatus.INVALID,
                    cname_chain=(),
                    resolved_addresses=(),
                    pinned_destinations=(),
                    effective_ttl_seconds=None,
                    resolved_at=self._now_fn(),
                    expires_at=None,
                    monotonic_expires_at=None,
                    resolver_version=raw_resolution.resolver_version,
                    classifier_version=ADDRESS_CLASSIFIER_VERSION,
                    dns_policy_version=DNS_POLICY_VERSION,
                    reason_codes=(PolicyReasonCode.DNS_CONTEXT_MISMATCH,),
                    explanation="Resolver response hostname did not match the authorized target.",
                )
            else:
                # 7. Evaluate raw DNS answers through pure domain policy + context/expiry check
                evaluated = evaluate_dns_resolution(
                    engagement_id=engagement.id,
                    target_id=target.id,
                    authorized_hostname=authorized_hostname,
                    cname_hops=raw_resolution.cname_hops,
                    a_status=raw_resolution.a_status,
                    aaaa_status=raw_resolution.aaaa_status,
                    answers=raw_resolution.answers,
                    exclusions=exclusions,
                    allow_private_targets=engagement.allow_private_targets,
                    hostname_is_registered=True,
                    resolved_at=raw_resolution.resolved_at,
                    monotonic_resolved_at=raw_resolution.monotonic_resolved_at,
                    resolver_version=raw_resolution.resolver_version,
                )
                result = verify_dns_result_for_context(
                    evaluated,
                    engagement_id=engagement.id,
                    target_id=target.id,
                    authorized_hostname=authorized_hostname,
                    monotonic_now=self._monotonic_fn(),
                    expected_dns_policy_version=DNS_POLICY_VERSION,
                    expected_classifier_version=ADDRESS_CLASSIFIER_VERSION,
                    expected_resolver_version=self._dns_client.resolver_version,
                )

        # 8. Record minimal, non-sensitive audit event atomically
        if self._audit_service is not None:
            await self._record_validation_audit(
                result,
                resolver_error_code=resolver_error_code,
                actor=actor,
                source=source,
            )

        # 9. Re-verify monotonic expiry & versions immediately before returning so a pin
        # that expired while awaiting audit persistence is never returned as VALID.
        if result.status is DNSValidationStatus.VALID:
            result = verify_dns_result_for_context(
                result,
                engagement_id=engagement.id,
                target_id=target.id,
                authorized_hostname=authorized_hostname,
                monotonic_now=self._monotonic_fn(),
                expected_dns_policy_version=DNS_POLICY_VERSION,
                expected_classifier_version=ADDRESS_CLASSIFIER_VERSION,
                expected_resolver_version=self._dns_client.resolver_version,
            )

        return result

    async def _record_validation_audit(
        self,
        result: DNSValidationResult,
        *,
        resolver_error_code: str | None,
        actor: str,
        source: str,
    ) -> None:
        if self._audit_service is None:
            return

        audit_outcome = (
            AuditOutcome.SUCCESS
            if result.status is DNSValidationStatus.VALID
            else AuditOutcome.DENIED
        )
        metadata: dict[str, object] = {
            "engagement_id": result.engagement_id,
            "target_id": result.target_id,
            "dns_policy_version": result.dns_policy_version,
            "classifier_version": result.classifier_version,
            "resolver_version": result.resolver_version,
            "status": result.status.value,
            "reason_codes": [code.value for code in result.reason_codes],
            "resolver_error_code": resolver_error_code,
        }

        try:
            await self._audit_service.record_event(
                event_type="policy.dns_validated",
                actor=actor,
                source=source,
                outcome=audit_outcome,
                resource_type="target",
                resource_id=result.target_id,
                metadata=metadata,
                commit=False,
            )
            await self._engagement_repository.commit()
        except Exception:
            await self._engagement_repository.rollback()
            raise
