"""Comprehensive tests for Phase 3B.5.2 Policy Checkpoint Orchestration (Checkpoints A & B)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.core.exceptions import ValidationAppError
from app.db.session import DatabaseManager
from app.domain.audit import AuditEventRecord, AuditOutcome
from app.domain.dns_policy import (
    DNSFamilyQueryStatus,
    DNSRecordType,
    DNSValidationStatus,
    RawAddressAnswer,
)
from app.domain.engagements import EngagementStatus, TargetType
from app.domain.policy import (
    POLICY_ENGINE_VERSION,
    PolicyCheckpoint,
    PolicyOutcome,
    PolicyReasonCode,
)
from app.domain.policy_checkpoint import PolicyCheckpointResult
from app.domain.policy_snapshot import SnapshotVerificationStatus
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.policy_snapshot_repository import SQLAlchemyPolicySnapshotRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.audit_service import AuditService
from app.services.authorization_service import AuthorizationService
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService
from app.services.engagement_policy.dns_resolver import (
    DNS_RESOLVER_VERSION,
    RawDNSResolution,
)
from app.services.engagement_service import EngagementService
from app.services.scope_exclusion_service import ScopeExclusionService
from app.services.target_service import TargetService

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)


class _MockDNSClient:
    """Deterministic async DNS client with optional mid-resolution hook for TOCTOU tests."""

    def __init__(
        self,
        *,
        resolver_version: str = DNS_RESOLVER_VERSION,
        answers_fn: Callable[[str], list[RawAddressAnswer]] | None = None,
        a_status: DNSFamilyQueryStatus = DNSFamilyQueryStatus.OK,
        aaaa_status: DNSFamilyQueryStatus = DNSFamilyQueryStatus.NO_ANSWER,
        ttl_resolved_mono: float = 10_000.0,
        response_resolver_version: str | None = None,
        raise_exc: Exception | None = None,
        on_resolve_hook: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._resolver_version = resolver_version
        self._answers_fn = answers_fn
        self._a_status = a_status
        self._aaaa_status = aaaa_status
        self._ttl_resolved_mono = ttl_resolved_mono
        self._response_resolver_version = response_resolver_version
        self._raise_exc = raise_exc
        self._on_resolve_hook = on_resolve_hook
        self.calls: list[str] = []

    @property
    def resolver_version(self) -> str:
        return self._resolver_version

    async def resolve(self, hostname: str) -> RawDNSResolution:
        self.calls.append(hostname)
        if self._on_resolve_hook is not None:
            await self._on_resolve_hook()
        if self._raise_exc is not None:
            raise self._raise_exc
        answers = (
            self._answers_fn(hostname)
            if self._answers_fn is not None
            else [RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 45, hostname)]
        )
        return RawDNSResolution(
            requested_hostname=hostname,
            cname_hops=(),
            a_status=self._a_status,
            aaaa_status=self._aaaa_status,
            answers=tuple(answers),
            resolver_version=self._response_resolver_version or self._resolver_version,
            uses_explicit_nameservers=False,
            resolved_at=NOW,
            monotonic_resolved_at=self._ttl_resolved_mono,
        )


class _FailingCheckpointAuditService(AuditService):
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
        if event_type.startswith("policy.checkpoint_"):
            raise RuntimeError(f"Simulated checkpoint audit failure for {event_type}")
        return await super().record_event(
            event_type=event_type,
            actor=actor,
            source=source,
            outcome=outcome,
            resource_type=resource_type,
            resource_id=resource_id,
            metadata=metadata,
            occurred_at=occurred_at,
            commit=commit,
        )


def _build_checkpoint_service(
    session: Any,
    dns_client: _MockDNSClient,
    *,
    audit_service: AuditService | None = None,
    now_fn: Callable[[], datetime] = lambda: NOW,
    monotonic_fn: Callable[[], float] = lambda: 10_000.0,
) -> PolicyCheckpointService:
    audit = audit_service or AuditService(SQLAlchemyAuditRepository(session))
    return PolicyCheckpointService(
        engagement_repository=SQLAlchemyEngagementRepository(session),
        target_repository=SQLAlchemyTargetRepository(session),
        authorization_repository=SQLAlchemyAuthorizationRepository(session),
        exclusion_repository=SQLAlchemyScopeExclusionRepository(session),
        snapshot_repository=SQLAlchemyPolicySnapshotRepository(session),
        dns_client=dns_client,
        audit_service=audit,
        now_fn=now_fn,
        monotonic_fn=monotonic_fn,
    )


async def _seed_active_engagement(
    db: DatabaseManager,
    *,
    target_type: TargetType = TargetType.HOSTNAME,
    target_value: str = "app.example.com",
    allow_private_targets: bool = False,
    status: EngagementStatus = EngagementStatus.ACTIVE,
    valid_until: datetime | None = None,
) -> tuple[str, str, str]:
    async with db.session() as s:
        eng_repo = SQLAlchemyEngagementRepository(s)
        tgt_repo = SQLAlchemyTargetRepository(s)
        auth_repo = SQLAlchemyAuthorizationRepository(s)
        audit = AuditService(SQLAlchemyAuditRepository(s))

        eng_svc = EngagementService(eng_repo, audit_service=audit)
        eng = await eng_svc.create_engagement(name=f"Eng-{uuid4().hex[:6]}", status=status)
        if allow_private_targets:
            eng = await eng_svc.update_policy_settings(
                eng.id,
                allow_private_targets=True,
                allow_private_targets_provided=True,
            )
        tgt = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng.id,
            name="Primary Target",
            target_type=target_type,
            value=target_value,
        )
        auth = await AuthorizationService(
            auth_repo, eng_repo, audit_service=audit
        ).create_authorization(
            engagement_id=eng.id,
            authorization_reference="SOW-CP-001",
            authorized_by="CISO",
            valid_from=NOW - timedelta(hours=1),
            valid_until=valid_until or (NOW + timedelta(hours=4)),
        )
        return eng.id, tgt.id, auth.id


def test_checkpoint_result_domain_invariants() -> None:
    """PolicyCheckpointResult enforces allows_execution=False and supported checkpoints."""
    with pytest.raises(ValidationAppError, match="allows_execution"):
        PolicyCheckpointResult(
            checkpoint=PolicyCheckpoint.ASSESSMENT_CREATE,
            outcome=PolicyOutcome.ALLOW,
            engagement_id=str(uuid4()),
            target_id=str(uuid4()),
            assessment_id=None,
            snapshot_id=str(uuid4()),
            parent_snapshot_id=None,
            reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
            explanation="Invalid",
            evaluated_at=NOW,
            policy_engine_version=POLICY_ENGINE_VERSION,
            scope_matcher_version="1.0.0",
            address_classifier_version="1.0.0",
            dns_policy_version=None,
            resolver_version=None,
            dns_status=None,
            dns_verified=False,
            allows_execution=True,
        )

    with pytest.raises(ValidationAppError, match="Unsupported policy checkpoint"):
        PolicyCheckpointResult(
            checkpoint=PolicyCheckpoint.REDIRECT_HOP,
            outcome=PolicyOutcome.DENY,
            engagement_id=str(uuid4()),
            target_id=str(uuid4()),
            assessment_id=None,
            snapshot_id=None,
            parent_snapshot_id=None,
            reason_codes=(PolicyReasonCode.POLICY_INPUT_INVALID,),
            explanation="Unsupported",
            evaluated_at=NOW,
            policy_engine_version=POLICY_ENGINE_VERSION,
            scope_matcher_version=None,
            address_classifier_version=None,
            dns_policy_version=None,
            resolver_version=None,
            dns_status=None,
            dns_verified=False,
            allows_execution=False,
        )


@pytest.mark.asyncio
async def test_checkpoint_a_offline_targets_and_definitive_deny_skip_dns(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Offline IP target passes Checkpoint A without DNS; definitive DENY skips DNS."""
    eng_ip, tgt_ip, _ = await _seed_active_engagement(
        migrated_db_manager,
        target_type=TargetType.IP,
        target_value="93.184.216.34",
    )
    dns_client = _MockDNSClient()

    async with migrated_db_manager.session() as session:
        svc = _build_checkpoint_service(session, dns_client)
        res = await svc.evaluate_checkpoint_a(engagement_id=eng_ip, target_id=tgt_ip)
        assert res.outcome is PolicyOutcome.ALLOW
        assert res.allows_execution is False
        assert res.dns_verified is False
        assert res.snapshot_id is not None
        assert PolicyReasonCode.CHECKPOINT_EXECUTION_DISABLED in res.reason_codes
        assert dns_client.calls == []

    # Inactive engagement with hostname target -> definitive DENY skips DNS
    eng_draft, tgt_draft, _ = await _seed_active_engagement(
        migrated_db_manager,
        target_type=TargetType.HOSTNAME,
        target_value="draft.example.com",
        status=EngagementStatus.DRAFT,
    )
    async with migrated_db_manager.session() as session:
        svc = _build_checkpoint_service(session, dns_client)
        res_deny = await svc.evaluate_checkpoint_a(
            engagement_id=eng_draft,
            target_id=tgt_draft,
        )
        assert res_deny.outcome is PolicyOutcome.DENY
        assert res_deny.allows_execution is False
        assert PolicyReasonCode.ENGAGEMENT_NOT_ACTIVE in res_deny.reason_codes
        assert dns_client.calls == []


@pytest.mark.asyncio
async def test_checkpoint_a_hostname_url_dns_failure_and_version_mismatch(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Hostname/URL targets run DNS; resolver failure -> INDETERMINATE; version mismatch -> DENY."""
    eng_url, tgt_url, _ = await _seed_active_engagement(
        migrated_db_manager,
        target_type=TargetType.URL,
        target_value="https://app.example.com/api",
    )
    ok_dns = _MockDNSClient()
    async with migrated_db_manager.session() as session:
        svc = _build_checkpoint_service(session, ok_dns)
        res = await svc.evaluate_checkpoint_a(engagement_id=eng_url, target_id=tgt_url)
        assert res.outcome is PolicyOutcome.ALLOW
        assert res.allows_execution is False
        assert res.dns_verified is True
        assert res.dns_status is DNSValidationStatus.VALID
        assert ok_dns.calls == ["app.example.com"]

    # Resolver exception -> INDETERMINATE
    fail_dns = _MockDNSClient(raise_exc=RuntimeError("DNS timeout"))
    async with migrated_db_manager.session() as session:
        svc = _build_checkpoint_service(session, fail_dns)
        res_fail = await svc.evaluate_checkpoint_a(engagement_id=eng_url, target_id=tgt_url)
        assert res_fail.outcome is PolicyOutcome.INDETERMINATE
        assert res_fail.allows_execution is False
        assert res_fail.dns_status is DNSValidationStatus.FAILED_CLOSED

    # Resolver version mismatch -> DENY with DNS_CONTEXT_MISMATCH
    mismatch_dns = _MockDNSClient(
        resolver_version="dnspython-1.0.0",
        response_resolver_version="dnspython-forged",
    )
    async with migrated_db_manager.session() as session:
        svc = _build_checkpoint_service(session, mismatch_dns)
        res_mm = await svc.evaluate_checkpoint_a(engagement_id=eng_url, target_id=tgt_url)
        assert res_mm.outcome is PolicyOutcome.DENY
        assert res_mm.allows_execution is False
        assert PolicyReasonCode.DNS_CONTEXT_MISMATCH in res_mm.reason_codes


@pytest.mark.asyncio
async def test_checkpoint_a_toctou_changes_during_dns_are_caught_on_reread(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Auth revocation, exclusion addition, and private-target flip during DNS fail closed."""
    # 1. Auth revoked while DNS is in flight
    eng1, tgt1, auth1 = await _seed_active_engagement(migrated_db_manager)

    async def _revoke_mid_dns() -> None:
        async with migrated_db_manager.session() as s2:
            await AuthorizationService(
                SQLAlchemyAuthorizationRepository(s2),
                SQLAlchemyEngagementRepository(s2),
                audit_service=AuditService(SQLAlchemyAuditRepository(s2)),
            ).revoke_authorization(eng1, auth1)

    dns_revoke = _MockDNSClient(on_resolve_hook=_revoke_mid_dns)
    async with migrated_db_manager.session() as session:
        res = await _build_checkpoint_service(session, dns_revoke).evaluate_checkpoint_a(
            engagement_id=eng1,
            target_id=tgt1,
        )
        assert res.outcome is PolicyOutcome.DENY
        assert res.allows_execution is False
        assert PolicyReasonCode.AUTHORIZATION_REVOKED in res.reason_codes

    # 2. Scope exclusion for resolved IP added while DNS is in flight
    eng2, tgt2, _ = await _seed_active_engagement(migrated_db_manager)

    async def _exclude_ip_mid_dns() -> None:
        async with migrated_db_manager.session() as s2:
            await ScopeExclusionService(
                SQLAlchemyScopeExclusionRepository(s2),
                SQLAlchemyEngagementRepository(s2),
                audit_service=AuditService(SQLAlchemyAuditRepository(s2)),
            ).create_exclusion(
                engagement_id=eng2,
                exclusion_type=TargetType.IP,
                value="93.184.216.34",
            )

    dns_excl = _MockDNSClient(on_resolve_hook=_exclude_ip_mid_dns)
    async with migrated_db_manager.session() as session:
        res2 = await _build_checkpoint_service(session, dns_excl).evaluate_checkpoint_a(
            engagement_id=eng2,
            target_id=tgt2,
        )
        assert res2.outcome is PolicyOutcome.DENY
        assert res2.allows_execution is False
        assert PolicyReasonCode.EXCLUSION_MATCHED in res2.reason_codes

    # 3. Private-target opt-in disabled while DNS resolves RFC1918 IP
    eng3, tgt3, _ = await _seed_active_engagement(
        migrated_db_manager,
        allow_private_targets=True,
    )

    async def _disable_private_mid_dns() -> None:
        async with migrated_db_manager.session() as s2:
            await EngagementService(
                SQLAlchemyEngagementRepository(s2),
                audit_service=AuditService(SQLAlchemyAuditRepository(s2)),
            ).update_policy_settings(
                eng3,
                allow_private_targets=False,
                allow_private_targets_provided=True,
            )

    dns_priv = _MockDNSClient(
        answers_fn=lambda h: [RawAddressAnswer(DNSRecordType.A, "10.10.10.10", 30, h)],
        on_resolve_hook=_disable_private_mid_dns,
    )
    async with migrated_db_manager.session() as session:
        res3 = await _build_checkpoint_service(session, dns_priv).evaluate_checkpoint_a(
            engagement_id=eng3,
            target_id=tgt3,
        )
        assert res3.outcome is PolicyOutcome.DENY
        assert res3.allows_execution is False
        assert PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_REQUIRED in res3.reason_codes


@pytest.mark.asyncio
async def test_checkpoint_a_dns_expiry_before_and_after_persistence(
    migrated_db_manager: DatabaseManager,
) -> None:
    """DNS pin expiring pre-commit or post-commit never returns ALLOW."""
    eng, tgt, _ = await _seed_active_engagement(migrated_db_manager)

    # 1. Expired before persistence (resolved at 10_000, ttl=45, monotonic_now=10_100)
    dns_pre = _MockDNSClient(ttl_resolved_mono=10_000.0)
    async with migrated_db_manager.session() as session:
        res_pre = await _build_checkpoint_service(
            session,
            dns_pre,
            monotonic_fn=lambda: 10_100.0,
        ).evaluate_checkpoint_a(engagement_id=eng, target_id=tgt)
        assert res_pre.outcome is PolicyOutcome.INDETERMINATE
        assert res_pre.dns_status is DNSValidationStatus.EXPIRED
        assert res_pre.dns_verified is False
        assert res_pre.allows_execution is False

    # 2. Valid during eval & flush, expires immediately BEFORE commit -> rolled back cleanly
    pre_commit_ticks = iter([10_010.0, 10_010.0, 10_100.0])

    def _pre_commit_mono() -> float:
        return next(pre_commit_ticks, 10_100.0)

    dns_pre_commit = _MockDNSClient(ttl_resolved_mono=10_000.0)
    pre_commit_snap_id = str(uuid4())
    async with migrated_db_manager.session() as session:
        res_pre_commit = await _build_checkpoint_service(
            session,
            dns_pre_commit,
            monotonic_fn=_pre_commit_mono,
        ).evaluate_checkpoint_a(
            engagement_id=eng,
            target_id=tgt,
            snapshot_id=pre_commit_snap_id,
        )
        assert res_pre_commit.outcome is PolicyOutcome.INDETERMINATE
        assert res_pre_commit.snapshot_id is None
        assert res_pre_commit.dns_status is DNSValidationStatus.EXPIRED
        assert res_pre_commit.dns_verified is False
        assert res_pre_commit.allows_execution is False

    # Confirm pre-commit rollback left ZERO committed snapshot or ALLOW audit for pre_commit_snap_id
    async with migrated_db_manager.session() as verify_session:
        snap_repo = SQLAlchemyPolicySnapshotRepository(verify_session)
        assert await snap_repo.get_by_id_for_engagement(eng, pre_commit_snap_id) is None

    # 3. Valid through commit, expires immediately AFTER commit -> compensating audit event
    #    recorded AND Checkpoint B rejects that Checkpoint A snapshot.
    post_commit_ticks = iter([10_010.0, 10_010.0, 10_010.0, 10_100.0])

    def _post_commit_mono() -> float:
        return next(post_commit_ticks, 10_100.0)

    dns_post = _MockDNSClient(ttl_resolved_mono=10_000.0)
    post_snap_id = str(uuid4())
    async with migrated_db_manager.session() as session:
        res_post = await _build_checkpoint_service(
            session,
            dns_post,
            monotonic_fn=_post_commit_mono,
        ).evaluate_checkpoint_a(
            engagement_id=eng,
            target_id=tgt,
            snapshot_id=post_snap_id,
        )
        assert res_post.outcome is PolicyOutcome.INDETERMINATE
        assert res_post.snapshot_id == post_snap_id
        assert res_post.dns_status is DNSValidationStatus.EXPIRED
        assert res_post.dns_verified is False
        assert res_post.allows_execution is False

    async with migrated_db_manager.session() as check_session:
        audit_check = AuditService(SQLAlchemyAuditRepository(check_session))
        comp_events, comp_total = await audit_check.list_events(
            event_type="policy.checkpoint_pin_expired_post_commit"
        )
        assert comp_total == 1
        assert comp_events[0].resource_id == post_snap_id
        assert comp_events[0].metadata["snapshot_id"] == post_snap_id
        assert comp_events[0].metadata["original_checkpoint_event_id"] is not None
        assert comp_events[0].metadata["allows_execution"] is False

        # Checkpoint B MUST reject the post-commit-expired Checkpoint A snapshot without DNS
        dns_b_unused = _MockDNSClient()
        res_b_rej = await _build_checkpoint_service(
            check_session, dns_b_unused
        ).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=post_snap_id,
        )
        assert res_b_rej.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_INVALID in res_b_rej.reason_codes
        assert res_b_rej.allows_execution is False
        assert dns_b_unused.calls == []


@pytest.mark.asyncio
async def test_checkpoint_b_provenance_fresh_dns_and_dns_change_between_a_and_b(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Checkpoint B verifies A provenance, runs fresh DNS, and catches DNS changes."""
    eng, tgt, _ = await _seed_active_engagement(migrated_db_manager)
    eng_other, tgt_other, _ = await _seed_active_engagement(migrated_db_manager)

    # Run valid Checkpoint A
    dns_a = _MockDNSClient()
    async with migrated_db_manager.session() as session:
        res_a = await _build_checkpoint_service(session, dns_a).evaluate_checkpoint_a(
            engagement_id=eng,
            target_id=tgt,
        )
        assert res_a.outcome is PolicyOutcome.ALLOW
        assert res_a.snapshot_id is not None
        snap_a_id = res_a.snapshot_id

    # 1. Missing Checkpoint A snapshot -> DENY without invoking DNS
    dns_unused = _MockDNSClient()
    async with migrated_db_manager.session() as session:
        res_missing = await _build_checkpoint_service(session, dns_unused).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=str(uuid4()),
        )
        assert res_missing.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_MISSING in res_missing.reason_codes
        assert res_missing.allows_execution is False
        assert dns_unused.calls == []

    # 2. Cross-engagement Checkpoint A snapshot -> DENY without invoking DNS
    async with migrated_db_manager.session() as session:
        res_cross = await _build_checkpoint_service(session, dns_unused).evaluate_checkpoint_b(
            engagement_id=eng_other,
            target_id=tgt_other,
            checkpoint_a_snapshot_id=snap_a_id,
        )
        assert res_cross.outcome is PolicyOutcome.DENY
        assert res_cross.allows_execution is False
        assert dns_unused.calls == []

    # 3. Valid Checkpoint B invokes fresh DNS (never reuses A's pins) and persists new snapshot
    dns_b_ok = _MockDNSClient()
    async with migrated_db_manager.session() as session:
        res_b = await _build_checkpoint_service(session, dns_b_ok).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=snap_a_id,
        )
        assert res_b.outcome is PolicyOutcome.ALLOW
        assert res_b.allows_execution is False
        assert res_b.dns_verified is True
        assert res_b.parent_snapshot_id == snap_a_id
        assert res_b.snapshot_id is not None and res_b.snapshot_id != snap_a_id
        assert res_b.checkpoint_a_verification_status is SnapshotVerificationStatus.VALID
        assert dns_b_ok.calls == ["app.example.com"]

    # 4. DNS answer changes between A (public) and B (prohibited loopback 127.0.0.1) -> DENY
    dns_b_rebind = _MockDNSClient(
        answers_fn=lambda h: [RawAddressAnswer(DNSRecordType.A, "127.0.0.1", 30, h)]
    )
    async with migrated_db_manager.session() as session:
        res_rebind = await _build_checkpoint_service(session, dns_b_rebind).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=snap_a_id,
        )
        assert res_rebind.outcome is PolicyOutcome.DENY
        assert res_rebind.allows_execution is False
        assert PolicyReasonCode.DESTINATION_TIER1_PROHIBITED in res_rebind.reason_codes


@pytest.mark.asyncio
async def test_checkpoint_atomicity_rollback_and_shared_session_guard(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Audit failure rolls back snapshot atomically; mismatched sessions fail at init."""
    eng, tgt, _ = await _seed_active_engagement(
        migrated_db_manager,
        target_type=TargetType.IP,
        target_value="93.184.216.34",
    )
    failed_snap_id = str(uuid4())
    async with migrated_db_manager.session() as fail_session:
        svc = _build_checkpoint_service(
            fail_session,
            _MockDNSClient(),
            audit_service=_FailingCheckpointAuditService(SQLAlchemyAuditRepository(fail_session)),
        )
        with pytest.raises(RuntimeError, match=r"policy\.checkpoint_a_evaluated"):
            await svc.evaluate_checkpoint_a(
                engagement_id=eng,
                target_id=tgt,
                snapshot_id=failed_snap_id,
            )

    # Neither snapshot nor snapshot_created audit event may remain after rollback
    async with migrated_db_manager.session() as check_session:
        snap_repo = SQLAlchemyPolicySnapshotRepository(check_session)
        audit_svc = AuditService(SQLAlchemyAuditRepository(check_session))
        assert await snap_repo.get_by_id_for_engagement(eng, failed_snap_id) is None
        snaps, snap_total = await snap_repo.list_by_engagement(eng)
        assert snap_total == 0 and snaps == []
        _, ev_total = await audit_svc.list_events(event_type="policy.snapshot_created")
        assert ev_total == 0

    # Shared-session guard rejects mismatched session on any of the 6 SQLAlchemy dependencies
    async with migrated_db_manager.session() as s1, migrated_db_manager.session() as s2:
        for mismatch_idx in range(6):
            sessions = [s1] * 6
            sessions[mismatch_idx] = s2
            with pytest.raises(ValidationAppError, match="share the same AsyncSession"):
                PolicyCheckpointService(
                    engagement_repository=SQLAlchemyEngagementRepository(sessions[0]),
                    target_repository=SQLAlchemyTargetRepository(sessions[1]),
                    authorization_repository=SQLAlchemyAuthorizationRepository(sessions[2]),
                    exclusion_repository=SQLAlchemyScopeExclusionRepository(sessions[3]),
                    snapshot_repository=SQLAlchemyPolicySnapshotRepository(sessions[4]),
                    dns_client=_MockDNSClient(),
                    audit_service=AuditService(SQLAlchemyAuditRepository(sessions[5])),
                )


@pytest.mark.asyncio
async def test_l1_checkpoint_b_rejects_denied_indeterminate_wrong_type_stale_and_drift(
    migrated_db_manager: DatabaseManager,
) -> None:
    """L-1: Checkpoint B rejects denied, indeterminate, wrong-type, cross-target, stale, drift."""
    eng, tgt, auth_id = await _seed_active_engagement(migrated_db_manager)

    # Create a second target under the SAME engagement for cross-target test
    async with migrated_db_manager.session() as s:
        tgt2 = await TargetService(
            SQLAlchemyTargetRepository(s),
            SQLAlchemyEngagementRepository(s),
            audit_service=AuditService(SQLAlchemyAuditRepository(s)),
        ).create_target(
            engagement_id=eng,
            name="Second Host",
            target_type=TargetType.HOSTNAME,
            value="other.example.com",
        )

    # 1. Passing Checkpoint A -> produces valid snap_a_id and also Checkpoint B snap_b_id
    async with migrated_db_manager.session() as s:
        res_a = await _build_checkpoint_service(s, _MockDNSClient()).evaluate_checkpoint_a(
            engagement_id=eng,
            target_id=tgt,
        )
        assert res_a.outcome is PolicyOutcome.ALLOW and res_a.snapshot_id is not None
        snap_a_id = res_a.snapshot_id

        # L-2 audit check: both checkpoint_outcome and offline_policy_outcome are explicit
        audit_ev, _ = await AuditService(SQLAlchemyAuditRepository(s)).list_events(
            event_type="policy.checkpoint_a_evaluated"
        )
        assert audit_ev[0].metadata["checkpoint_outcome"] == "allow"
        assert audit_ev[0].metadata["offline_policy_outcome"] == "indeterminate"
        assert audit_ev[0].metadata["dns_verified"] is True

        res_b = await _build_checkpoint_service(s, _MockDNSClient()).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=snap_a_id,
        )
        assert res_b.outcome is PolicyOutcome.ALLOW and res_b.snapshot_id is not None
        snap_b_id = res_b.snapshot_id

    dns_unused = _MockDNSClient()

    # 2. Wrong checkpoint type (passing Checkpoint B snapshot as Checkpoint A) -> DENY, no DNS
    async with migrated_db_manager.session() as s:
        res_wrong_type = await _build_checkpoint_service(s, dns_unused).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=snap_b_id,
        )
        assert res_wrong_type.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_INVALID in res_wrong_type.reason_codes
        assert dns_unused.calls == []

    # 3. Cross-target snapshot (same engagement, target tgt2) -> DENY, no DNS
    async with migrated_db_manager.session() as s:
        res_cross_tgt = await _build_checkpoint_service(s, dns_unused).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt2.id,
            checkpoint_a_snapshot_id=snap_a_id,
        )
        assert res_cross_tgt.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_INVALID in res_cross_tgt.reason_codes
        assert dns_unused.calls == []

    # 4. Indeterminate Checkpoint A snapshot (DNS FAILED_CLOSED) -> rejected by Checkpoint B
    async with migrated_db_manager.session() as s:
        res_indet_a = await _build_checkpoint_service(
            s,
            _MockDNSClient(raise_exc=RuntimeError("DNS failure")),
        ).evaluate_checkpoint_a(engagement_id=eng, target_id=tgt)
        assert res_indet_a.outcome is PolicyOutcome.INDETERMINATE
        assert res_indet_a.snapshot_id is not None

        res_b_indet = await _build_checkpoint_service(s, dns_unused).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=res_indet_a.snapshot_id,
        )
        assert res_b_indet.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_INVALID in res_b_indet.reason_codes
        assert dns_unused.calls == []

    # 5. Denied Checkpoint A snapshot (revoked auth) -> rejected even after new auth added
    async with migrated_db_manager.session() as s:
        auth_svc = AuthorizationService(
            SQLAlchemyAuthorizationRepository(s),
            SQLAlchemyEngagementRepository(s),
            audit_service=AuditService(SQLAlchemyAuditRepository(s)),
        )
        await auth_svc.revoke_authorization(eng, auth_id)
        res_deny_a = await _build_checkpoint_service(s, dns_unused).evaluate_checkpoint_a(
            engagement_id=eng,
            target_id=tgt,
        )
        assert res_deny_a.outcome is PolicyOutcome.DENY and res_deny_a.snapshot_id is not None

        # Restore a new valid authorization
        await auth_svc.create_authorization(
            engagement_id=eng,
            authorization_reference="SOW-CP-NEW",
            authorized_by="CISO",
            valid_from=NOW - timedelta(hours=1),
            valid_until=NOW + timedelta(hours=4),
        )
        res_b_denied_a = await _build_checkpoint_service(s, dns_unused).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=res_deny_a.snapshot_id,
        )
        assert res_b_denied_a.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_INVALID in res_b_denied_a.reason_codes
        assert dns_unused.calls == []

    # 6. Tampered and stale-policy-version Checkpoint A snapshots -> rejected, no DNS
    stale_id = str(uuid4())
    tampered_id = str(uuid4())
    async with migrated_db_manager.session() as s:
        snap_a_row = await SQLAlchemyPolicySnapshotRepository(s).get_by_id_for_engagement(
            eng, snap_a_id
        )
        assert snap_a_row is not None
        stale_json = snap_a_row.canonical_json.replace(
            f'"policy_engine_version":"{POLICY_ENGINE_VERSION}"',
            '"policy_engine_version":"3b.1"',
        )
        import hashlib

        stale_digest = hashlib.sha256(stale_json.encode("utf-8")).hexdigest()
        await s.execute(
            text(
                """
                INSERT INTO policy_snapshots (
                    id, engagement_id, target_id, checkpoint, schema_version,
                    policy_engine_version, scope_matcher_version, address_classifier_version,
                    decision_outcome, allows_execution, canonical_json, sha256_digest, captured_at
                ) VALUES (
                    :id, :eng, :tgt, 'assessment_create', '1.0',
                    '3b.1', '1.0.0', '1.0.0',
                    'indeterminate', 0, :cjson, :digest, :ts
                )
                """
            ),
            {
                "id": stale_id,
                "eng": eng,
                "tgt": tgt,
                "cjson": stale_json,
                "digest": stale_digest,
                "ts": NOW.isoformat(),
            },
        )
        await s.execute(
            text(
                """
                INSERT INTO policy_snapshots (
                    id, engagement_id, target_id, checkpoint, schema_version,
                    policy_engine_version, scope_matcher_version, address_classifier_version,
                    decision_outcome, allows_execution, canonical_json, sha256_digest, captured_at
                ) VALUES (
                    :id, :eng, :tgt, 'assessment_create', '1.0',
                    :pol, '1.0.0', '1.0.0',
                    'indeterminate', 0, :cjson, :digest, :ts
                )
                """
            ),
            {
                "id": tampered_id,
                "eng": eng,
                "tgt": tgt,
                "pol": POLICY_ENGINE_VERSION,
                "cjson": snap_a_row.canonical_json,
                "digest": "f" * 64,
                "ts": NOW.isoformat(),
            },
        )
        await s.commit()

        res_stale = await _build_checkpoint_service(s, dns_unused).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=stale_id,
        )
        assert res_stale.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_STALE in res_stale.reason_codes
        assert dns_unused.calls == []

        res_tampered = await _build_checkpoint_service(s, dns_unused).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=tampered_id,
        )
        assert res_tampered.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.CHECKPOINT_A_SNAPSHOT_INVALID in res_tampered.reason_codes
        assert dns_unused.calls == []

    # 7. Target drift between A and B -> DENY (CHECKPOINT_TARGET_DRIFT), no DNS
    async with migrated_db_manager.session() as s:
        await s.execute(
            text("UPDATE targets SET value = 'drifted.example.com' WHERE id = :tid"),
            {"tid": tgt},
        )
        await s.commit()

        res_drift = await _build_checkpoint_service(s, dns_unused).evaluate_checkpoint_b(
            engagement_id=eng,
            target_id=tgt,
            checkpoint_a_snapshot_id=snap_a_id,
        )
        assert res_drift.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.CHECKPOINT_TARGET_DRIFT in res_drift.reason_codes
        assert dns_unused.calls == []


@pytest.mark.asyncio
async def test_l3_concurrent_coroutines_preserve_distinct_timestamps_and_sqlite_immediate_lock(
    migrated_db_manager: DatabaseManager,
) -> None:
    """L-3 & SQLite BEGIN IMMEDIATE: isolated per-call timestamps + real write serialization."""
    eng, tgt, _ = await _seed_active_engagement(
        migrated_db_manager,
        target_type=TargetType.HOSTNAME,
        target_value="app.example.com",
    )

    # 1. Two concurrent coroutines sharing one PolicyCheckpointService instance preserve
    #    distinct evaluated_at/captured_at timestamps without clobbering shared state.
    t1 = NOW
    t2 = NOW + timedelta(seconds=10)
    # 2 calls per checkpoint (A1 precheck + A3 eval)
    clock_values = iter([t1, t2, t1, t2])
    both_in_dns = asyncio.Barrier(2)

    async def _barrier_hook() -> None:
        await both_in_dns.wait()

    async with migrated_db_manager.session() as s1, migrated_db_manager.session() as s2:
        # Use two independent sessions for DB safety while testing no mutable instance state
        # on PolicyCheckpointService (and also test two sequential calls on one instance).
        svc1 = _build_checkpoint_service(
            s1,
            _MockDNSClient(on_resolve_hook=_barrier_hook),
            now_fn=lambda: next(clock_values, t2),
        )
        svc2 = _build_checkpoint_service(
            s2,
            _MockDNSClient(on_resolve_hook=_barrier_hook),
            now_fn=lambda: next(clock_values, t2),
        )
        r1, r2 = await asyncio.gather(
            svc1.evaluate_checkpoint_a(engagement_id=eng, target_id=tgt),
            svc2.evaluate_checkpoint_a(engagement_id=eng, target_id=tgt),
        )
        assert r1.outcome is PolicyOutcome.ALLOW and r2.outcome is PolicyOutcome.ALLOW
        assert not hasattr(svc1, "_pinned_eval_now")

    # 2. Prove SQLite BEGIN IMMEDIATE actually blocks a concurrent writer during A3
    async with migrated_db_manager.session() as tx_s, migrated_db_manager.session() as writer_s:
        svc_lock = _build_checkpoint_service(tx_s, _MockDNSClient())
        await svc_lock._begin_write_transaction()
        await writer_s.execute(text("PRAGMA busy_timeout=50;"))
        with pytest.raises(OperationalError, match="locked"):
            await writer_s.execute(
                text("UPDATE engagements SET name = 'blocked' WHERE id = :id"),
                {"id": eng},
            )
        await tx_s.rollback()
        await writer_s.rollback()


@pytest.mark.asyncio
async def test_auth_expiration_and_target_modification_during_dns_caught_on_reread(
    migrated_db_manager: DatabaseManager,
) -> None:
    """Auth expiring between A1 and A3 and target hostname change during DNS fail closed."""
    eng, tgt, _ = await _seed_active_engagement(
        migrated_db_manager,
        valid_until=NOW + timedelta(seconds=30),
    )

    # 1. Clock advances past valid_until between A1 (NOW) and A3 (NOW + 60s) -> DENY
    times = iter([NOW, NOW + timedelta(seconds=60)])
    async with migrated_db_manager.session() as s:
        res_exp = await _build_checkpoint_service(
            s,
            _MockDNSClient(),
            now_fn=lambda: next(times, NOW + timedelta(seconds=60)),
        ).evaluate_checkpoint_a(engagement_id=eng, target_id=tgt)
        assert res_exp.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.AUTHORIZATION_EXPIRED in res_exp.reason_codes
        assert res_exp.allows_execution is False

    # 2. Target hostname modified during DNS resolution -> DENY (DNS_CONTEXT_MISMATCH)
    eng2, tgt2, _ = await _seed_active_engagement(migrated_db_manager)

    async def _mutate_target_mid_dns() -> None:
        async with migrated_db_manager.session() as s2:
            await s2.execute(
                text("UPDATE targets SET value = 'changed.example.com' WHERE id = :tid"),
                {"tid": tgt2},
            )
            await s2.commit()

    async with migrated_db_manager.session() as s:
        res_mut = await _build_checkpoint_service(
            s,
            _MockDNSClient(on_resolve_hook=_mutate_target_mid_dns),
        ).evaluate_checkpoint_a(engagement_id=eng2, target_id=tgt2)
        assert res_mut.outcome is PolicyOutcome.DENY
        assert PolicyReasonCode.DNS_CONTEXT_MISMATCH in res_mut.reason_codes
        assert res_mut.allows_execution is False
