"""Internal Policy Checkpoint Orchestration Service for Checkpoints A & B (Phase 3B.5.2).

Responsibilities:
- Checkpoint A (`ASSESSMENT_CREATE`): 3-phase Read -> Bounded Async DNS (outside write
  lock) -> Authoritative Re-Read, Re-Evaluation, and Atomic Snapshot + Audit Persistence.
- Checkpoint B (`PRE_EXECUTION`): Verifies Checkpoint A snapshot provenance -> Fresh Read
  + Fresh Bounded Async DNS (never reusing Checkpoint A pins or monotonic deadlines) ->
  Authoritative Re-Read, Re-Evaluation, and Atomic Snapshot + Audit Persistence.
- Uses `BEGIN IMMEDIATE` on SQLite and `SELECT ... FOR UPDATE` on PostgreSQL for write
  serialization without holding write locks across DNS network I/O.
- Always enforces `allows_execution=False` throughout Phase 3B.5.2.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from sqlalchemy import text

from app.core.exceptions import NotFoundError
from app.db.session import _extract_sqlalchemy_session, assert_shared_sqlalchemy_session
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
from app.domain.policy import (
    POLICY_ENGINE_VERSION,
    PolicyCheckpoint,
    PolicyDecision,
    PolicyOutcome,
    PolicyReasonCode,
    ScopeExclusionRecord,
)
from app.domain.policy_checkpoint import PolicyCheckpointResult, compose_checkpoint_outcome
from app.domain.policy_snapshot import (
    SnapshotVerificationResult,
    SnapshotVerificationStatus,
    verify_policy_snapshot,
)
from app.domain.scope_matcher import SCOPE_MATCHER_VERSION, parse_and_validate_url_for_scope
from app.repositories.authorization_repository import AuthorizationRepository
from app.repositories.engagement_repository import EngagementRepository
from app.repositories.policy_snapshot_repository import PolicySnapshotRepository
from app.repositories.scope_exclusion_repository import ScopeExclusionRepository
from app.repositories.target_repository import TargetRepository
from app.services.audit_service import AuditService
from app.services.engagement_policy.dns_resolver import AsyncDNSClient, RawDNSResolution
from app.services.engagement_policy.dns_validator import _extract_authorized_hostname
from app.services.engagement_policy.evaluator import EngagementPolicyEvaluator
from app.services.engagement_policy.snapshot_service import PolicySnapshotService

logger = logging.getLogger(__name__)


def _target_requires_dns(target: TargetRecord) -> tuple[bool, str | None]:
    """Return `(True, canonical_hostname)` when DNS is required, else `(False, None)`."""
    if target.target_type is TargetType.HOSTNAME:
        return True, _extract_authorized_hostname(target)
    if target.target_type is TargetType.URL:
        parsed = parse_and_validate_url_for_scope(target.value)
        if parsed.host_ip is not None:
            return False, None
        return True, _extract_authorized_hostname(target)
    return False, None


class PolicyCheckpointService:
    """Orchestrates Checkpoint A (`ASSESSMENT_CREATE`) and Checkpoint B (`PRE_EXECUTION`)."""

    def __init__(
        self,
        engagement_repository: EngagementRepository,
        target_repository: TargetRepository,
        authorization_repository: AuthorizationRepository,
        exclusion_repository: ScopeExclusionRepository,
        snapshot_repository: PolicySnapshotRepository,
        dns_client: AsyncDNSClient,
        audit_service: AuditService | None = None,
        *,
        evaluator: EngagementPolicyEvaluator | None = None,
        now_fn: Callable[[], datetime] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
    ) -> None:
        assert_shared_sqlalchemy_session(
            engagement_repository,
            target_repository,
            authorization_repository,
            exclusion_repository,
            snapshot_repository,
            audit_service,
            owner="PolicyCheckpointService",
        )

        self._engagement_repository = engagement_repository
        self._target_repository = target_repository
        self._authorization_repository = authorization_repository
        self._exclusion_repository = exclusion_repository
        self._snapshot_repository = snapshot_repository
        self._dns_client = dns_client
        self._audit_service = audit_service
        self._evaluator = evaluator or EngagementPolicyEvaluator()
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._monotonic_fn = monotonic_fn or time.monotonic
        self._pinned_eval_now: datetime | None = None

        self._snapshot_service = PolicySnapshotService(
            snapshot_repository=snapshot_repository,
            engagement_repository=engagement_repository,
            target_repository=target_repository,
            authorization_repository=authorization_repository,
            exclusion_repository=exclusion_repository,
            audit_service=audit_service,
            evaluator=self._evaluator,
            now_fn=self._current_eval_now,
            monotonic_fn=self._monotonic_fn,
        )

    def _current_eval_now(self) -> datetime:
        if self._pinned_eval_now is not None:
            return self._pinned_eval_now
        return self._now_fn()

    async def _end_read_transaction(self) -> None:
        """Release any open SQLAlchemy read transaction before awaiting network DNS I/O."""
        session = _extract_sqlalchemy_session(self._snapshot_repository)
        if session is not None and session.in_transaction():
            await session.rollback()

    async def _begin_write_transaction(self, engagement_id: str) -> None:
        """Start a write-serialized transaction (SQLite BEGIN IMMEDIATE / Postgres FOR UPDATE)."""
        session = _extract_sqlalchemy_session(self._snapshot_repository)
        if session is None:
            return
        if session.in_transaction():
            await session.rollback()
        bind = session.get_bind()
        dialect_name = bind.dialect.name
        if dialect_name == "sqlite":
            await session.execute(text("BEGIN IMMEDIATE"))
        elif dialect_name == "postgresql":
            await session.execute(
                text("SELECT id FROM engagements WHERE id = :engagement_id FOR UPDATE"),
                {"engagement_id": engagement_id},
            )

    async def _resolve_dns_outside_write_tx(
        self,
        *,
        engagement_id: str,
        target_id: str,
        authorized_hostname: str,
    ) -> tuple[RawDNSResolution | None, DNSValidationResult | None]:
        """Execute bounded async DNS resolution outside any DB write transaction."""
        try:
            raw_resolution = await self._dns_client.resolve(authorized_hostname)
            return raw_resolution, None
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning(
                "Checkpoint DNS resolution failed closed due to unexpected resolver error",
                extra={"engagement_id": engagement_id, "target_id": target_id},
            )
            failed = DNSValidationResult(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=authorized_hostname,
                status=DNSValidationStatus.FAILED_CLOSED,
                cname_chain=(),
                resolved_addresses=(),
                pinned_destinations=(),
                effective_ttl_seconds=None,
                resolved_at=self._now_fn().astimezone(UTC),
                expires_at=None,
                monotonic_expires_at=None,
                resolver_version=self._dns_client.resolver_version,
                classifier_version=ADDRESS_CLASSIFIER_VERSION,
                dns_policy_version=DNS_POLICY_VERSION,
                reason_codes=(PolicyReasonCode.DNS_RESOLUTION_FAILED,),
                explanation="DNS resolution failed closed due to an internal resolver error.",
            )
            return None, failed

    def _evaluate_and_verify_raw_dns(
        self,
        *,
        raw_resolution: RawDNSResolution,
        engagement_id: str,
        target_id: str,
        authorized_hostname: str,
        exclusions: Sequence[ScopeExclusionRecord],
        allow_private_targets: bool,
        monotonic_now: float,
    ) -> DNSValidationResult:
        """Evaluate raw DNS output against fresh DB exclusions/policy and verify binding/expiry."""
        if raw_resolution.requested_hostname != authorized_hostname:
            return DNSValidationResult(
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=authorized_hostname,
                status=DNSValidationStatus.INVALID,
                cname_chain=(),
                resolved_addresses=(),
                pinned_destinations=(),
                effective_ttl_seconds=None,
                resolved_at=raw_resolution.resolved_at,
                expires_at=None,
                monotonic_expires_at=None,
                resolver_version=raw_resolution.resolver_version,
                classifier_version=ADDRESS_CLASSIFIER_VERSION,
                dns_policy_version=DNS_POLICY_VERSION,
                reason_codes=(PolicyReasonCode.DNS_CONTEXT_MISMATCH,),
                explanation="Resolver response hostname did not match the authorized target.",
            )

        evaluated = evaluate_dns_resolution(
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=authorized_hostname,
            cname_hops=raw_resolution.cname_hops,
            a_status=raw_resolution.a_status,
            aaaa_status=raw_resolution.aaaa_status,
            answers=raw_resolution.answers,
            exclusions=exclusions,
            allow_private_targets=allow_private_targets,
            hostname_is_registered=True,
            resolved_at=raw_resolution.resolved_at,
            monotonic_resolved_at=raw_resolution.monotonic_resolved_at,
            resolver_version=raw_resolution.resolver_version,
        )
        return verify_dns_result_for_context(
            evaluated,
            engagement_id=engagement_id,
            target_id=target_id,
            authorized_hostname=authorized_hostname,
            monotonic_now=monotonic_now,
            expected_dns_policy_version=DNS_POLICY_VERSION,
            expected_classifier_version=ADDRESS_CLASSIFIER_VERSION,
            expected_resolver_version=self._dns_client.resolver_version,
        )

    async def evaluate_checkpoint_a(
        self,
        *,
        engagement_id: str,
        target_id: str,
        assessment_id: str | None = None,
        snapshot_id: str | None = None,
        actor: str = "local_user",
        source: str = "policy_checkpoint_service",
    ) -> PolicyCheckpointResult:
        """Execute Checkpoint A (`ASSESSMENT_CREATE`): Read -> Async DNS -> Atomic Re-Read/Save."""
        # A1: Short read + offline pre-check
        engagement = await self._engagement_repository.get_by_id(engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")

        targets = await self._target_repository.list_all_for_engagement(engagement.id)
        target = next((t for t in targets if t.id == target_id), None)
        if target is None or target.engagement_id != engagement.id:
            raise NotFoundError("Target not found.")

        authorizations = await self._authorization_repository.list_all_for_engagement(engagement.id)
        exclusions = await self._exclusion_repository.list_all_for_engagement(engagement.id)

        precheck_now = self._now_fn().astimezone(UTC)
        initial_decision = self._evaluator.evaluate(
            engagement_id=engagement.id,
            engagement=engagement,
            authorizations=authorizations,
            target=target,
            targets=targets,
            exclusions=exclusions,
            checkpoint=PolicyCheckpoint.ASSESSMENT_CREATE,
            now=precheck_now,
            registered_target_ids={t.id for t in targets},
            assessment_id=assessment_id,
        )
        requires_dns, initial_hostname = _target_requires_dns(target)
        await self._end_read_transaction()

        # A2: Bounded async DNS outside write transaction (skipped on definitive offline DENY)
        raw_resolution: RawDNSResolution | None = None
        resolver_failed: DNSValidationResult | None = None
        if (
            requires_dns
            and initial_hostname is not None
            and initial_decision.outcome is not PolicyOutcome.DENY
        ):
            raw_resolution, resolver_failed = await self._resolve_dns_outside_write_tx(
                engagement_id=engagement.id,
                target_id=target.id,
                authorized_hostname=initial_hostname,
            )

        # A3: Authoritative re-read, re-evaluation, and atomic snapshot + audit persistence
        return await self._finalize_checkpoint(
            checkpoint=PolicyCheckpoint.ASSESSMENT_CREATE,
            engagement_id=engagement.id,
            target_id=target.id,
            assessment_id=assessment_id,
            snapshot_id=snapshot_id,
            parent_snapshot_id=None,
            checkpoint_a_verification=None,
            checkpoint_a_target_type=None,
            checkpoint_a_target_value=None,
            raw_resolution=raw_resolution,
            resolver_failed=resolver_failed,
            actor=actor,
            source=source,
        )

    async def evaluate_checkpoint_b(
        self,
        *,
        engagement_id: str,
        target_id: str,
        checkpoint_a_snapshot_id: str,
        assessment_id: str | None = None,
        snapshot_id: str | None = None,
        actor: str = "local_user",
        source: str = "policy_checkpoint_service",
    ) -> PolicyCheckpointResult:
        """Execute Checkpoint B (`PRE_EXECUTION`): Verify A -> Fresh Read/DNS -> Atomic Save."""
        # B1: Load & verify Checkpoint A snapshot provenance
        snap_a = await self._snapshot_repository.get_by_id_for_engagement(
            engagement_id,
            checkpoint_a_snapshot_id,
        )
        if snap_a is None:
            return await self._record_checkpoint_b_provenance_denial(
                engagement_id=engagement_id,
                target_id=target_id,
                assessment_id=assessment_id,
                parent_snapshot_id=checkpoint_a_snapshot_id,
                reason_code=PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_MISSING,
                explanation="Checkpoint A snapshot was not found for this engagement.",
                verification_status=None,
                actor=actor,
                source=source,
            )

        verification = verify_policy_snapshot(snap_a.canonical_json, snap_a.sha256_digest)
        provenance_ok = (
            verification.status is SnapshotVerificationStatus.VALID
            and verification.is_current_policy_version
            and verification.parsed_payload is not None
            and snap_a.engagement_id == engagement_id
            and snap_a.target_id == target_id
            and snap_a.checkpoint is PolicyCheckpoint.ASSESSMENT_CREATE
            and verification.parsed_payload.get("engagement", {}).get("id") == engagement_id
            and verification.parsed_payload.get("target", {}).get("id") == target_id
            and verification.parsed_payload.get("checkpoint")
            == PolicyCheckpoint.ASSESSMENT_CREATE.value
        )
        if not provenance_ok:
            reason_code = (
                PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_STALE
                if verification.status is SnapshotVerificationStatus.STALE_POLICY_VERSION
                else PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_INVALID
            )
            return await self._record_checkpoint_b_provenance_denial(
                engagement_id=engagement_id,
                target_id=target_id,
                assessment_id=assessment_id,
                parent_snapshot_id=checkpoint_a_snapshot_id,
                reason_code=reason_code,
                explanation=(
                    "Checkpoint A snapshot failed integrity, version, or engagement/target "
                    "provenance verification."
                ),
                verification_status=verification.status,
                actor=actor,
                source=source,
            )

        parsed_a = verification.parsed_payload
        if parsed_a is None:
            return await self._record_checkpoint_b_provenance_denial(
                engagement_id=engagement_id,
                target_id=target_id,
                assessment_id=assessment_id,
                parent_snapshot_id=checkpoint_a_snapshot_id,
                reason_code=PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_INVALID,
                explanation="Checkpoint A snapshot payload was unavailable after verification.",
                verification_status=verification.status,
                actor=actor,
                source=source,
            )
        snap_a_target_type = str(parsed_a["target"]["target_type"])
        snap_a_target_value = str(parsed_a["target"]["canonical_value"])

        # B2: Fresh read + offline re-evaluation + fresh async DNS (never reusing A pins)
        engagement = await self._engagement_repository.get_by_id(engagement_id)
        if engagement is None:
            raise NotFoundError("Engagement not found.")

        targets = await self._target_repository.list_all_for_engagement(engagement.id)
        target = next((t for t in targets if t.id == target_id), None)
        if target is None or target.engagement_id != engagement.id:
            raise NotFoundError("Target not found.")

        authorizations = await self._authorization_repository.list_all_for_engagement(engagement.id)
        exclusions = await self._exclusion_repository.list_all_for_engagement(engagement.id)

        target_drift = (
            target.target_type.value != snap_a_target_type or target.value != snap_a_target_value
        )
        precheck_now = self._now_fn().astimezone(UTC)
        initial_decision = self._evaluator.evaluate(
            engagement_id=engagement.id,
            engagement=engagement,
            authorizations=authorizations,
            target=target,
            targets=targets,
            exclusions=exclusions,
            checkpoint=PolicyCheckpoint.PRE_EXECUTION,
            now=precheck_now,
            registered_target_ids={t.id for t in targets},
            assessment_id=assessment_id,
        )
        requires_dns, initial_hostname = _target_requires_dns(target)
        await self._end_read_transaction()

        raw_resolution: RawDNSResolution | None = None
        resolver_failed: DNSValidationResult | None = None
        if (
            requires_dns
            and initial_hostname is not None
            and not target_drift
            and initial_decision.outcome is not PolicyOutcome.DENY
        ):
            raw_resolution, resolver_failed = await self._resolve_dns_outside_write_tx(
                engagement_id=engagement.id,
                target_id=target.id,
                authorized_hostname=initial_hostname,
            )

        # B3: Authoritative re-read, re-evaluation, and atomic Checkpoint B snapshot + audit
        return await self._finalize_checkpoint(
            checkpoint=PolicyCheckpoint.PRE_EXECUTION,
            engagement_id=engagement.id,
            target_id=target.id,
            assessment_id=assessment_id,
            snapshot_id=snapshot_id,
            parent_snapshot_id=checkpoint_a_snapshot_id,
            checkpoint_a_verification=verification,
            checkpoint_a_target_type=snap_a_target_type,
            checkpoint_a_target_value=snap_a_target_value,
            raw_resolution=raw_resolution,
            resolver_failed=resolver_failed,
            actor=actor,
            source=source,
        )

    async def _record_checkpoint_b_provenance_denial(
        self,
        *,
        engagement_id: str,
        target_id: str,
        assessment_id: str | None,
        parent_snapshot_id: str,
        reason_code: PolicyReasonCode,
        explanation: str,
        verification_status: SnapshotVerificationStatus | None,
        actor: str,
        source: str,
    ) -> PolicyCheckpointResult:
        eval_now = self._now_fn().astimezone(UTC)
        result = PolicyCheckpointResult(
            checkpoint=PolicyCheckpoint.PRE_EXECUTION,
            outcome=PolicyOutcome.DENY,
            engagement_id=engagement_id,
            target_id=target_id,
            assessment_id=assessment_id,
            snapshot_id=None,
            parent_snapshot_id=parent_snapshot_id,
            reason_codes=(reason_code,),
            explanation=explanation,
            evaluated_at=eval_now,
            policy_engine_version=POLICY_ENGINE_VERSION,
            scope_matcher_version=SCOPE_MATCHER_VERSION,
            address_classifier_version=ADDRESS_CLASSIFIER_VERSION,
            dns_policy_version=None,
            resolver_version=None,
            dns_status=None,
            dns_verified=False,
            allows_execution=False,
            checkpoint_a_verification_status=verification_status,
        )
        if self._audit_service is not None:
            try:
                await self._begin_write_transaction(engagement_id)
                await self._record_checkpoint_audit(result, actor=actor, source=source)
                await self._snapshot_repository.commit()
            except Exception:
                await self._snapshot_repository.rollback()
                raise
        return result

    async def _finalize_checkpoint(
        self,
        *,
        checkpoint: PolicyCheckpoint,
        engagement_id: str,
        target_id: str,
        assessment_id: str | None,
        snapshot_id: str | None,
        parent_snapshot_id: str | None,
        checkpoint_a_verification: SnapshotVerificationResult | None,
        checkpoint_a_target_type: str | None,
        checkpoint_a_target_value: str | None,
        raw_resolution: RawDNSResolution | None,
        resolver_failed: DNSValidationResult | None,
        actor: str,
        source: str,
    ) -> PolicyCheckpointResult:
        """Phase A3 / B3: Write-locked authoritative re-read, re-evaluation, snapshot + audit."""
        eval_now = self._now_fn().astimezone(UTC)
        self._pinned_eval_now = eval_now
        verified_dns: DNSValidationResult | None = None
        current_hostname: str | None = None

        try:
            await self._begin_write_transaction(engagement_id)

            # Authoritative re-read inside write transaction
            engagement = await self._engagement_repository.get_by_id(engagement_id)
            if engagement is None:
                raise NotFoundError("Engagement not found.")

            targets = await self._target_repository.list_all_for_engagement(engagement.id)
            target = next((t for t in targets if t.id == target_id), None)
            if target is None or target.engagement_id != engagement.id:
                raise NotFoundError("Target not found.")

            authorizations = await self._authorization_repository.list_all_for_engagement(
                engagement.id
            )
            exclusions = await self._exclusion_repository.list_all_for_engagement(engagement.id)

            target_drift = False
            if checkpoint is PolicyCheckpoint.PRE_EXECUTION:
                target_drift = (
                    target.target_type.value != checkpoint_a_target_type
                    or target.value != checkpoint_a_target_value
                )

            final_offline: PolicyDecision = self._evaluator.evaluate(
                engagement_id=engagement.id,
                engagement=engagement,
                authorizations=authorizations,
                target=target,
                targets=targets,
                exclusions=exclusions,
                checkpoint=checkpoint,
                now=eval_now,
                registered_target_ids={t.id for t in targets},
                assessment_id=assessment_id,
            )

            requires_dns, current_hostname = _target_requires_dns(target)
            mono_now = self._monotonic_fn()

            if (
                requires_dns
                and final_offline.outcome is not PolicyOutcome.DENY
                and not target_drift
            ):
                if resolver_failed is not None:
                    verified_dns = resolver_failed
                elif raw_resolution is not None and current_hostname is not None:
                    verified_dns = self._evaluate_and_verify_raw_dns(
                        raw_resolution=raw_resolution,
                        engagement_id=engagement.id,
                        target_id=target.id,
                        authorized_hostname=current_hostname,
                        exclusions=exclusions,
                        allow_private_targets=engagement.allow_private_targets,
                        monotonic_now=mono_now,
                    )

            outcome, reason_codes, explanation, dns_verified = compose_checkpoint_outcome(
                checkpoint=checkpoint,
                offline_decision=final_offline,
                requires_dns=requires_dns,
                dns_result=verified_dns,
                checkpoint_a_verification=checkpoint_a_verification,
                target_drift_detected=target_drift,
            )

            # Never pass expired or context-mismatched DNS results into the persisted snapshot
            snapshot_dns: DNSValidationResult | None = verified_dns
            if snapshot_dns is not None and (
                snapshot_dns.status is DNSValidationStatus.EXPIRED
                or PolicyReasonCode.DNS_CONTEXT_MISMATCH in snapshot_dns.reason_codes
            ):
                snapshot_dns = None

            stored = await self._snapshot_service.create_snapshot(
                engagement_id=engagement.id,
                target_id=target.id,
                decision=final_offline,
                dns_validation=snapshot_dns,
                expected_resolver_version=(
                    self._dns_client.resolver_version if snapshot_dns is not None else None
                ),
                checkpoint=checkpoint,
                snapshot_id=snapshot_id,
                actor=actor,
                source=source,
                commit=False,
            )

            result = PolicyCheckpointResult(
                checkpoint=checkpoint,
                outcome=outcome,
                engagement_id=engagement.id,
                target_id=target.id,
                assessment_id=assessment_id,
                snapshot_id=stored.id,
                parent_snapshot_id=parent_snapshot_id,
                reason_codes=reason_codes,
                explanation=explanation,
                evaluated_at=eval_now,
                policy_engine_version=final_offline.policy_version,
                scope_matcher_version=final_offline.matcher_version or SCOPE_MATCHER_VERSION,
                address_classifier_version=(
                    final_offline.classifier_version or ADDRESS_CLASSIFIER_VERSION
                ),
                dns_policy_version=(
                    verified_dns.dns_policy_version if verified_dns is not None else None
                ),
                resolver_version=(
                    verified_dns.resolver_version if verified_dns is not None else None
                ),
                dns_status=verified_dns.status if verified_dns is not None else None,
                dns_verified=dns_verified,
                allows_execution=False,
                checkpoint_a_verification_status=(
                    checkpoint_a_verification.status
                    if checkpoint_a_verification is not None
                    else None
                ),
            )

            if self._audit_service is not None:
                await self._record_checkpoint_audit(result, actor=actor, source=source)

            await self._snapshot_repository.commit()
        except Exception:
            await self._snapshot_repository.rollback()
            raise
        finally:
            self._pinned_eval_now = None

        # Post-commit monotonic expiry re-check: never return ALLOW on a pin that expired
        # while awaiting persistence.
        if (
            result.outcome is PolicyOutcome.ALLOW
            and verified_dns is not None
            and current_hostname is not None
        ):
            post_dns = verify_dns_result_for_context(
                verified_dns,
                engagement_id=engagement_id,
                target_id=target_id,
                authorized_hostname=current_hostname,
                monotonic_now=self._monotonic_fn(),
                expected_dns_policy_version=DNS_POLICY_VERSION,
                expected_classifier_version=ADDRESS_CLASSIFIER_VERSION,
                expected_resolver_version=self._dns_client.resolver_version,
            )
            if post_dns.status is not DNSValidationStatus.VALID:
                return PolicyCheckpointResult(
                    checkpoint=result.checkpoint,
                    outcome=PolicyOutcome.INDETERMINATE,
                    engagement_id=result.engagement_id,
                    target_id=result.target_id,
                    assessment_id=result.assessment_id,
                    snapshot_id=result.snapshot_id,
                    parent_snapshot_id=result.parent_snapshot_id,
                    reason_codes=post_dns.reason_codes or (PolicyReasonCode.DNS_PIN_EXPIRED,),
                    explanation="Validated DNS pin expired before checkpoint completion.",
                    evaluated_at=result.evaluated_at,
                    policy_engine_version=result.policy_engine_version,
                    scope_matcher_version=result.scope_matcher_version,
                    address_classifier_version=result.address_classifier_version,
                    dns_policy_version=result.dns_policy_version,
                    resolver_version=result.resolver_version,
                    dns_status=post_dns.status,
                    dns_verified=False,
                    allows_execution=False,
                    checkpoint_a_verification_status=result.checkpoint_a_verification_status,
                )

        return result

    async def _record_checkpoint_audit(
        self,
        result: PolicyCheckpointResult,
        *,
        actor: str,
        source: str,
    ) -> None:
        if self._audit_service is None:
            return
        event_type = (
            "policy.checkpoint_a_evaluated"
            if result.checkpoint is PolicyCheckpoint.ASSESSMENT_CREATE
            else "policy.checkpoint_b_evaluated"
        )
        audit_outcome = (
            AuditOutcome.SUCCESS if result.outcome is PolicyOutcome.ALLOW else AuditOutcome.DENIED
        )
        metadata: dict[str, object] = {
            "checkpoint": result.checkpoint.value,
            "engagement_id": result.engagement_id,
            "target_id": result.target_id,
            "assessment_id": result.assessment_id,
            "outcome": result.outcome.value,
            "allows_execution": False,
            "reason_codes": [code.value for code in result.reason_codes],
            "snapshot_id": result.snapshot_id,
            "parent_snapshot_id": result.parent_snapshot_id,
            "checkpoint_a_verification_status": (
                result.checkpoint_a_verification_status.value
                if result.checkpoint_a_verification_status is not None
                else None
            ),
            "policy_engine_version": result.policy_engine_version,
            "scope_matcher_version": result.scope_matcher_version,
            "address_classifier_version": result.address_classifier_version,
            "dns_policy_version": result.dns_policy_version,
            "resolver_version": result.resolver_version,
            "dns_status": result.dns_status.value if result.dns_status is not None else None,
            "dns_verified": result.dns_verified,
        }
        await self._audit_service.record_event(
            event_type=event_type,
            actor=actor,
            source=source,
            outcome=audit_outcome,
            resource_type="policy_snapshot" if result.snapshot_id is not None else "target",
            resource_id=result.snapshot_id or result.target_id,
            metadata=metadata,
            commit=False,
        )
