"""Offline service tests for DNSValidator integration (Phase 3B.3 Stage 4).

Uses isolated temporary SQLite databases and an injected fake AsyncDNSClient.
Zero real DNS queries or network traffic are sent.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from httpx import AsyncClient

from app.core.exceptions import NotFoundError, ValidationAppError
from app.db.session import DatabaseManager
from app.domain.audit import AuditEventRecord, AuditOutcome
from app.domain.dns_policy import (
    DNSFamilyQueryStatus,
    DNSRecordType,
    DNSValidationStatus,
    RawAddressAnswer,
    RawCNAMEHop,
)
from app.domain.engagements import EngagementStatus, TargetType
from app.domain.policy import PolicyReasonCode
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.audit_service import AuditService
from app.services.engagement_policy.dns_resolver import DnspythonResolver, RawDNSResolution
from app.services.engagement_policy.dns_validator import DNSValidator
from app.services.engagement_service import EngagementService
from app.services.scope_exclusion_service import ScopeExclusionService
from app.services.target_service import TargetService

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)
MONO = 80_000.0


class _FakeDNSClient:
    """Deterministic offline AsyncDNSClient double."""

    def __init__(
        self,
        handler: Callable[[str], RawDNSResolution],
        *,
        version: str = "fake-dns-1.0.0",
    ) -> None:
        self._handler = handler
        self._version = version
        self.called_hostnames: list[str] = []

    @property
    def resolver_version(self) -> str:
        return self._version

    async def resolve(self, hostname: str) -> RawDNSResolution:
        self.called_hostnames.append(hostname)
        return self._handler(hostname)


class _FailingAuditService(AuditService):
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
        raise RuntimeError(f"Simulated audit failure for {event_type}")


def _raw_res(
    hostname: str,
    *,
    cname_hops: tuple[RawCNAMEHop, ...] = (),
    a_status: DNSFamilyQueryStatus = DNSFamilyQueryStatus.NO_ANSWER,
    aaaa_status: DNSFamilyQueryStatus = DNSFamilyQueryStatus.NO_ANSWER,
    answers: tuple[RawAddressAnswer, ...] = (),
    error_code: str | None = None,
    mono: float = MONO,
) -> RawDNSResolution:
    return RawDNSResolution(
        requested_hostname=hostname,
        cname_hops=cname_hops,
        a_status=a_status,
        aaaa_status=aaaa_status,
        answers=answers,
        resolver_version="fake-dns-1.0.0",
        uses_explicit_nameservers=False,
        resolved_at=NOW,
        monotonic_resolved_at=mono,
        error_code=error_code,
    )


@pytest.mark.asyncio
async def test_dns_validator_ipv4_ipv6_dual_stack_url_and_minimal_audit(
    migrated_db_manager: DatabaseManager,
) -> None:
    async with migrated_db_manager.session() as session:
        eng_repo = SQLAlchemyEngagementRepository(session)
        tgt_repo = SQLAlchemyTargetRepository(session)
        excl_repo = SQLAlchemyScopeExclusionRepository(session)
        audit = AuditService(SQLAlchemyAuditRepository(session))

        eng = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="DNS Eng", status=EngagementStatus.ACTIVE
        )
        t_host = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng.id,
            name="Web Host",
            target_type=TargetType.HOSTNAME,
            value="app.example.com",
        )
        t_url = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng.id,
            name="Web URL",
            target_type=TargetType.URL,
            value="https://portal.example.com/login",
        )

        # 1. IPv4 only + AAAA NODATA
        c_v4 = _FakeDNSClient(
            lambda h: _raw_res(
                h,
                a_status=DNSFamilyQueryStatus.OK,
                aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
                answers=(RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 120, h),),
            )
        )
        v4 = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            c_v4,
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(
            engagement_id=eng.id,
            target_id=t_host.id,
            expected_hostname="APP.EXAMPLE.COM.",
        )
        assert v4.status is DNSValidationStatus.VALID
        assert v4.allows_execution is False
        assert v4.effective_ttl_seconds == 60
        assert len(v4.pinned_destinations) == 1

        # 2. IPv6 only + A NODATA
        c_v6 = _FakeDNSClient(
            lambda h: _raw_res(
                h,
                a_status=DNSFamilyQueryStatus.NO_ANSWER,
                aaaa_status=DNSFamilyQueryStatus.OK,
                answers=(
                    RawAddressAnswer(
                        DNSRecordType.AAAA,
                        "2606:2800:220:1:248:1893:25c8:1946",
                        45,
                        h,
                    ),
                ),
            )
        )
        v6 = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            c_v6,
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)
        assert v6.status is DNSValidationStatus.VALID
        assert v6.allows_execution is False
        assert v6.effective_ttl_seconds == 45

        # 3. Dual-stack on hostname-based URL target
        c_dual = _FakeDNSClient(
            lambda h: _raw_res(
                h,
                a_status=DNSFamilyQueryStatus.OK,
                aaaa_status=DNSFamilyQueryStatus.OK,
                answers=(
                    RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 90, h),
                    RawAddressAnswer(
                        DNSRecordType.AAAA,
                        "2606:2800:220:1:248:1893:25c8:1946",
                        30,
                        h,
                    ),
                ),
            )
        )
        dual = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            c_dual,
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(engagement_id=eng.id, target_id=t_url.id)
        assert dual.status is DNSValidationStatus.VALID
        assert dual.authorized_hostname == "portal.example.com"
        assert dual.allows_execution is False
        assert len(dual.pinned_destinations) == 2

        # Verify minimal audit metadata (no IP lists or CNAME contents leaked)
        events, total = await audit.list_events(event_type="policy.dns_validated")
        assert total == 3
        meta = events[0].metadata
        assert meta["engagement_id"] == eng.id
        assert meta["status"] == "valid"
        assert "93.184.216.34" not in str(meta)
        assert "2606:2800" not in str(meta)
        assert "cname_chain" not in meta


@pytest.mark.asyncio
async def test_dns_validator_tier1_tier2_exclusions_and_cname_policy(
    migrated_db_manager: DatabaseManager,
) -> None:
    async with migrated_db_manager.session() as session:
        eng_repo = SQLAlchemyEngagementRepository(session)
        tgt_repo = SQLAlchemyTargetRepository(session)
        excl_repo = SQLAlchemyScopeExclusionRepository(session)
        audit = AuditService(SQLAlchemyAuditRepository(session))

        eng_svc = EngagementService(eng_repo, audit_service=audit)
        eng = await eng_svc.create_engagement(name="Policy DNS", status=EngagementStatus.ACTIVE)
        t_host = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng.id,
            name="Internal Host",
            target_type=TargetType.HOSTNAME,
            value="internal.example.com",
        )

        # Tier 1 metadata IP rejected even when private targets are enabled
        await eng_svc.update_policy_settings(
            eng.id, allow_private_targets=True, allow_private_targets_provided=True
        )
        t1 = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            _FakeDNSClient(
                lambda h: _raw_res(
                    h,
                    a_status=DNSFamilyQueryStatus.OK,
                    answers=(RawAddressAnswer(DNSRecordType.A, "169.254.169.254", 30, h),),
                )
            ),
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)
        assert t1.status is DNSValidationStatus.INVALID
        assert t1.allows_execution is False
        assert t1.reason_codes == (PolicyReasonCode.DESTINATION_TIER1_PROHIBITED,)

        # Tier 2 private IP accepted when allow_private_targets=True (still allows_execution=False)
        t2_ok = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            _FakeDNSClient(
                lambda h: _raw_res(
                    h,
                    a_status=DNSFamilyQueryStatus.OK,
                    answers=(RawAddressAnswer(DNSRecordType.A, "10.0.0.5", 30, h),),
                )
            ),
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)
        assert t2_ok.status is DNSValidationStatus.VALID
        assert t2_ok.allows_execution is False

        # Tier 2 private IP rejected when allow_private_targets=False
        await eng_svc.update_policy_settings(
            eng.id, allow_private_targets=False, allow_private_targets_provided=True
        )
        t2_denied = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            _FakeDNSClient(
                lambda h: _raw_res(
                    h,
                    a_status=DNSFamilyQueryStatus.OK,
                    answers=(RawAddressAnswer(DNSRecordType.A, "10.0.0.5", 30, h),),
                )
            ),
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)
        assert t2_denied.status is DNSValidationStatus.INVALID
        assert t2_denied.reason_codes == (PolicyReasonCode.DESTINATION_PRIVATE_OPT_IN_REQUIRED,)

        # IP/CIDR exclusion blocks resolved IP
        excl_svc = ScopeExclusionService(excl_repo, eng_repo, audit_service=audit)
        await excl_svc.create_exclusion(
            engagement_id=eng.id,
            exclusion_type=TargetType.CIDR,
            value="93.184.216.0/24",
        )
        ip_excl = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            _FakeDNSClient(
                lambda h: _raw_res(
                    h,
                    a_status=DNSFamilyQueryStatus.OK,
                    answers=(RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, h),),
                )
            ),
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)
        assert ip_excl.status is DNSValidationStatus.INVALID
        assert ip_excl.reason_codes == (PolicyReasonCode.EXCLUSION_MATCHED,)

        # CNAME target matching hostname exclusion rejected
        await excl_svc.create_exclusion(
            engagement_id=eng.id,
            exclusion_type=TargetType.HOSTNAME,
            value="blocked.corp",
            include_subdomains=True,
        )
        cname_excl = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            _FakeDNSClient(
                lambda h: _raw_res(
                    h,
                    cname_hops=(RawCNAMEHop(h, "edge.blocked.corp", 30),),
                    a_status=DNSFamilyQueryStatus.OK,
                    answers=(
                        RawAddressAnswer(DNSRecordType.A, "1.1.1.1", 30, "edge.blocked.corp"),
                    ),
                )
            ),
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)
        assert cname_excl.status is DNSValidationStatus.INVALID
        assert cname_excl.reason_codes == (PolicyReasonCode.EXCLUSION_MATCHED,)


@pytest.mark.asyncio
async def test_dns_validator_context_isolation_errors_expiry_and_audit_rollback(
    migrated_db_manager: DatabaseManager,
) -> None:
    async with migrated_db_manager.session() as session:
        eng_repo = SQLAlchemyEngagementRepository(session)
        tgt_repo = SQLAlchemyTargetRepository(session)
        excl_repo = SQLAlchemyScopeExclusionRepository(session)
        audit = AuditService(SQLAlchemyAuditRepository(session))

        eng_a = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="Eng A", status=EngagementStatus.ACTIVE
        )
        eng_b = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="Eng B", status=EngagementStatus.ACTIVE
        )
        tgt_svc = TargetService(tgt_repo, eng_repo, audit_service=audit)
        t_a = await tgt_svc.create_target(
            engagement_id=eng_a.id,
            name="Host A",
            target_type=TargetType.HOSTNAME,
            value="a.example.com",
        )
        t_b = await tgt_svc.create_target(
            engagement_id=eng_b.id,
            name="Host B",
            target_type=TargetType.HOSTNAME,
            value="b.example.com",
        )
        t_ip = await tgt_svc.create_target(
            engagement_id=eng_a.id,
            name="IP Target",
            target_type=TargetType.IP,
            value="93.184.216.34",
        )
        t_ip_url = await tgt_svc.create_target(
            engagement_id=eng_a.id,
            name="IP URL",
            target_type=TargetType.URL,
            value="http://93.184.216.34/status",
        )

        client = _FakeDNSClient(
            lambda h: _raw_res(
                h,
                a_status=DNSFamilyQueryStatus.OK,
                answers=(RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, h),),
            )
        )
        validator = DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            client,
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        )

        # Missing engagement, missing target, and cross-engagement target -> NotFoundError
        with pytest.raises(NotFoundError):
            await validator.validate_target_dns(engagement_id=str(uuid4()), target_id=t_a.id)
        with pytest.raises(NotFoundError):
            await validator.validate_target_dns(engagement_id=eng_a.id, target_id=str(uuid4()))
        with pytest.raises(NotFoundError):
            await validator.validate_target_dns(engagement_id=eng_a.id, target_id=t_b.id)

        # Unsupported target types (IP, IP-literal URL) & mismatched expected_hostname -> Validation
        with pytest.raises(ValidationAppError):
            await validator.validate_target_dns(engagement_id=eng_a.id, target_id=t_ip.id)
        with pytest.raises(ValidationAppError):
            await validator.validate_target_dns(engagement_id=eng_a.id, target_id=t_ip_url.id)
        with pytest.raises(ValidationAppError):
            await validator.validate_target_dns(
                engagement_id=eng_a.id,
                target_id=t_a.id,
                expected_hostname="other.example.com",
            )
        # Ensure DNS client was NEVER called for any of those rejected pre-checks
        assert client.called_hostnames == []

        # Resolver timeout / config error / unexpected exception -> fail closed, no raw leak
        def _boom(_h: str) -> RawDNSResolution:
            raise RuntimeError("RAW_SECRET_PACKET_TRACE")

        res_boom = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            _FakeDNSClient(_boom),
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(engagement_id=eng_a.id, target_id=t_a.id)
        assert res_boom.status is DNSValidationStatus.FAILED_CLOSED
        assert res_boom.allows_execution is False
        assert "RAW_SECRET_PACKET_TRACE" not in res_boom.explanation

        # Resolver returning wrong requested_hostname -> DNS_CONTEXT_MISMATCH
        res_mismatch = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            _FakeDNSClient(
                lambda _h: _raw_res(
                    "attacker.example.com",
                    a_status=DNSFamilyQueryStatus.OK,
                    answers=(
                        RawAddressAnswer(
                            DNSRecordType.A, "93.184.216.34", 30, "attacker.example.com"
                        ),
                    ),
                )
            ),
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(engagement_id=eng_a.id, target_id=t_a.id)
        assert res_mismatch.status is DNSValidationStatus.INVALID
        assert res_mismatch.reason_codes == (PolicyReasonCode.DNS_CONTEXT_MISMATCH,)

        # Expired DNS result when monotonic_now >= monotonic_expires_at -> EXPIRED
        res_expired = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            client,
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 35.0,
        ).validate_target_dns(engagement_id=eng_a.id, target_id=t_a.id)
        assert res_expired.status is DNSValidationStatus.EXPIRED
        assert res_expired.pinned_destinations == ()
        assert res_expired.reason_codes == (PolicyReasonCode.DNS_PIN_EXPIRED,)

    # Audit failure rolls back cleanly without persisting partial audit events
    async with migrated_db_manager.session() as count_session:
        _, count_before = await AuditService(SQLAlchemyAuditRepository(count_session)).list_events(
            event_type="policy.dns_validated"
        )

    async with migrated_db_manager.session() as fail_session:
        failing_validator = DNSValidator(
            SQLAlchemyEngagementRepository(fail_session),
            SQLAlchemyTargetRepository(fail_session),
            SQLAlchemyScopeExclusionRepository(fail_session),
            client,
            audit_service=_FailingAuditService(SQLAlchemyAuditRepository(fail_session)),
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        )
        with pytest.raises(RuntimeError, match=r"policy\.dns_validated"):
            await failing_validator.validate_target_dns(engagement_id=eng_a.id, target_id=t_a.id)
        await fail_session.commit()

    async with migrated_db_manager.session() as verify_session:
        _, count_after = await AuditService(SQLAlchemyAuditRepository(verify_session)).list_events(
            event_type="policy.dns_validated"
        )
        assert count_after == count_before


@pytest.mark.asyncio
async def test_ordinary_policy_evaluate_api_remains_offline_only(
    api_client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _poison_dns(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("Ordinary /policy/evaluate must NEVER invoke DNS resolution")

    monkeypatch.setattr(DnspythonResolver, "resolve", _poison_dns)

    eng = (
        await api_client.post(
            "/api/v1/engagements",
            json={"name": "Offline Eval Eng", "status": "active"},
        )
    ).json()
    now = datetime.now(UTC)
    await api_client.post(
        f"/api/v1/engagements/{eng['id']}/authorizations",
        json={
            "authorization_reference": "SOW-OFFLINE",
            "authorized_by": "CISO",
            "valid_from": (now - timedelta(hours=1)).isoformat(),
            "valid_until": (now + timedelta(hours=4)).isoformat(),
        },
    )
    target = (
        await api_client.post(
            f"/api/v1/engagements/{eng['id']}/targets",
            json={"name": "Host", "target_type": "hostname", "value": "offline.example.com"},
        )
    ).json()

    resp = await api_client.post(
        f"/api/v1/engagements/{eng['id']}/policy/evaluate",
        json={"target_id": target["id"]},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["outcome"] == "indeterminate"
    assert body["allows_execution"] is False
    assert body["dns_verified"] is False
    assert "DNS_VALIDATION_REQUIRED" in body["reason_codes"]


@pytest.mark.asyncio
async def test_post_audit_expiry_cancellation_and_shared_session_enforcement(
    migrated_db_manager: DatabaseManager,
) -> None:
    async with migrated_db_manager.session() as session:
        eng_repo = SQLAlchemyEngagementRepository(session)
        tgt_repo = SQLAlchemyTargetRepository(session)
        excl_repo = SQLAlchemyScopeExclusionRepository(session)
        audit = AuditService(SQLAlchemyAuditRepository(session))

        eng = await EngagementService(eng_repo, audit_service=audit).create_engagement(
            name="Expiry Eng", status=EngagementStatus.ACTIVE
        )
        t_host = await TargetService(tgt_repo, eng_repo, audit_service=audit).create_target(
            engagement_id=eng.id,
            name="Short TTL Host",
            target_type=TargetType.HOSTNAME,
            value="short.example.com",
        )

        client = _FakeDNSClient(
            lambda h: _raw_res(
                h,
                a_status=DNSFamilyQueryStatus.OK,
                answers=(RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 10, h),),
                mono=MONO,
            )
        )

        # 1. Valid before audit (MONO+1) AND still valid after audit (MONO+2)
        readings_ok = iter([MONO + 1.0, MONO + 2.0])
        res_ok = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            client,
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: next(readings_ok),
        ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)
        assert res_ok.status is DNSValidationStatus.VALID
        assert res_ok.allows_execution is False

        # 2. Valid before audit (MONO+9), expires DURING audit (MONO+10.5) -> returns EXPIRED
        # Original expires_at and monotonic_expires_at are preserved (no TTL refresh)
        readings_exp = iter([MONO + 9.0, MONO + 10.5])
        res_exp = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            client,
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: next(readings_exp),
        ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)
        assert res_exp.status is DNSValidationStatus.EXPIRED
        assert res_exp.pinned_destinations == ()
        assert res_exp.allows_execution is False
        assert res_exp.expires_at == NOW + timedelta(seconds=10)
        assert res_exp.monotonic_expires_at == MONO + 10.0
        assert res_exp.reason_codes == (PolicyReasonCode.DNS_PIN_EXPIRED,)

        # 3. Expires EXACTLY at deadline (MONO+10.0) -> returns EXPIRED
        readings_exact = iter([MONO + 5.0, MONO + 10.0])
        res_exact = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            client,
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: next(readings_exact),
        ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)
        assert res_exact.status is DNSValidationStatus.EXPIRED
        assert res_exact.pinned_destinations == ()

        # 4. Resolver version mismatch between client and RawDNSResolution -> INVALID
        bad_ver_client = _FakeDNSClient(
            lambda h: _raw_res(
                h,
                a_status=DNSFamilyQueryStatus.OK,
                answers=(RawAddressAnswer(DNSRecordType.A, "93.184.216.34", 30, h),),
            ),
            version="expected-resolver-2.0.0",
        )
        res_ver = await DNSValidator(
            eng_repo,
            tgt_repo,
            excl_repo,
            bad_ver_client,
            audit_service=audit,
            now_fn=lambda: NOW,
            monotonic_fn=lambda: MONO + 1.0,
        ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)
        assert res_ver.status is DNSValidationStatus.INVALID
        assert res_ver.reason_codes == (PolicyReasonCode.DNS_CONTEXT_MISMATCH,)

        # 5. asyncio.CancelledError propagates cleanly through validate_target_dns
        class _CancellingDNSClient:
            @property
            def resolver_version(self) -> str:
                return "cancel-1.0"

            async def resolve(self, hostname: str) -> RawDNSResolution:
                raise asyncio.CancelledError

        with pytest.raises(asyncio.CancelledError):
            await DNSValidator(
                eng_repo,
                tgt_repo,
                excl_repo,
                _CancellingDNSClient(),
                audit_service=audit,
                now_fn=lambda: NOW,
                monotonic_fn=lambda: MONO + 1.0,
            ).validate_target_dns(engagement_id=eng.id, target_id=t_host.id)

    # 6. Shared-session invariant: mismatched SQLAlchemy sessions rejected at construction
    async with migrated_db_manager.session() as s1, migrated_db_manager.session() as s2:
        with pytest.raises(ValidationAppError, match="share the same AsyncSession"):
            DNSValidator(
                SQLAlchemyEngagementRepository(s1),
                SQLAlchemyTargetRepository(s1),
                SQLAlchemyScopeExclusionRepository(s1),
                client,
                audit_service=AuditService(SQLAlchemyAuditRepository(s2)),
            )
