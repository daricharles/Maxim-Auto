"""Comprehensive deterministic tests for the Scanning & Execution Engine (Gates A-D).

Covers:
- Gate A: Closed scanner registry, strict config validation, deterministic mock scanner.
- Gate B: Single-concurrency worker, atomic claiming, fresh prelaunch authorization gate.
- Gate C: Constrained Docker argv security assertions, runtime unavailable, timeout,
  cancellation, and authoritative `DockerCleanupVerifier`.
- Gate D: Hashed atomic evidence storage, path-traversal defense, findings persistence,
  migration 0012 ownership/no-delete triggers, and authenticated REST API endpoints.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_dns_client, get_runtime_factory
from app.core.config import Settings
from app.core.exceptions import ValidationAppError
from app.db.session import DatabaseManager
from app.domain.assessments import AssessmentRecord, AssessmentStatus
from app.domain.dns_policy import DNSFamilyQueryStatus, DNSRecordType, RawAddressAnswer
from app.domain.engagements import EngagementStatus, TargetType
from app.domain.executions import CleanupStatus, ExecutionStatus
from app.domain.runtime import RuntimeBinding
from app.domain.scanners import (
    MOCK_SCANNER_ID,
    MOCK_SCANNER_VERSION,
    ClosedScannerRegistry,
    MockScannerAdapter,
    build_deterministic_mock_payload,
)
from app.main import create_app
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.finding_repository import (
    SQLAlchemyEvidenceRepository,
    SQLAlchemyFindingRepository,
)
from app.repositories.policy_snapshot_repository import SQLAlchemyPolicySnapshotRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.assessment_service import AssessmentService
from app.services.audit_service import AuditService
from app.services.docker_runtime import (
    ContainerExecutionRequest,
    ContainerExecutionResult,
    ContainerInspectState,
    DockerCleanupVerifier,
    RuntimeUnavailableError,
    build_docker_run_argv,
)
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService
from app.services.engagement_policy.dns_resolver import RawDNSResolution
from app.services.evidence_store import LocalEvidenceStore
from app.services.execution_service import ExecutionService
from app.services.execution_worker import LocalExecutionWorker
from tests.conftest import StubRuntimeFactory
from tests.launch_helpers import seed_fence_decision

BACKEND_DIR = Path(__file__).resolve().parents[1]
BASE_NOW = datetime(2026, 12, 18, 12, 0, 0, tzinfo=UTC)


def _alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.attributes["database_url"] = db_url
    cfg.attributes["skip_logging_config"] = True
    return cfg


class _FakeDNSClient:
    resolver_version = "dnspython-2.9.2"

    def __init__(
        self,
        *,
        fail: bool = False,
        monotonic_fn: Callable[[], float] | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.fail = fail
        self._monotonic_fn = monotonic_fn or (lambda: 100.0)
        self._now_fn = now_fn or (lambda: BASE_NOW)
        self.calls: list[str] = []

    async def resolve(self, hostname: str) -> RawDNSResolution:
        self.calls.append(hostname)
        now = self._now_fn()
        mono = self._monotonic_fn()
        if self.fail:
            return RawDNSResolution(
                requested_hostname=hostname,
                cname_hops=(),
                a_status=DNSFamilyQueryStatus.ERROR,
                aaaa_status=DNSFamilyQueryStatus.ERROR,
                answers=(),
                resolved_at=now,
                monotonic_resolved_at=mono,
                resolver_version=self.resolver_version,
                uses_explicit_nameservers=True,
                error_code="timeout",
            )
        return RawDNSResolution(
            requested_hostname=hostname,
            cname_hops=(),
            a_status=DNSFamilyQueryStatus.OK,
            aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
            answers=(
                RawAddressAnswer(
                    record_type=DNSRecordType.A,
                    ip="93.184.216.34",
                    ttl=60,
                    owner_name=hostname,
                ),
            ),
            resolved_at=now,
            monotonic_resolved_at=mono,
            resolver_version=self.resolver_version,
            uses_explicit_nameservers=True,
            error_code=None,
        )


class _FakeContainerRuntime:
    """Deterministic in-memory stand-in for `ContainerRuntime` (unit tests)."""

    def __init__(
        self,
        *,
        exit_code: int = 0,
        stdout: bytes | None = None,
        stderr: bytes = b"",
        timed_out: bool = False,
        output_limit_exceeded: bool = False,
        unavailable: bool = False,
        cleanup_still_exists: bool = False,
        on_run: Callable[[ContainerExecutionRequest, asyncio.Event | None], Any] | None = None,
    ) -> None:
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr
        self.timed_out = timed_out
        self.output_limit_exceeded = output_limit_exceeded
        self.unavailable = unavailable
        self.cleanup_still_exists = cleanup_still_exists
        self.on_run = on_run
        self.run_requests: list[ContainerExecutionRequest] = []
        self.stopped_containers: list[str] = []
        self.live: set[str] = set()

    async def verify_daemon(self) -> str:
        return "test-daemon-id"

    async def run_scanner(
        self,
        request: ContainerExecutionRequest,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> ContainerExecutionResult:
        self.run_requests.append(request)
        if self.unavailable:
            raise RuntimeUnavailableError("Docker daemon not running (simulated).")
        self.live.add(request.container_name)
        if self.on_run is not None:
            res = self.on_run(request, cancel_event)
            if asyncio.iscoroutine(res):
                await res
        if cancel_event is not None and cancel_event.is_set():
            return ContainerExecutionResult(
                container_id=request.container_name,
                exit_code=None,
                stdout=b"",
                stderr=b"",
                cancelled=True,
            )
        scenario = request.env_vars.get("CS_MOCK_SCENARIO", "baseline")
        count = int(request.env_vars.get("CS_MOCK_FINDING_COUNT", "2"))
        target = request.env_vars.get("CS_TARGET_REF", "app.example.com")
        payload = (
            self.stdout
            if self.stdout is not None
            else build_deterministic_mock_payload(
                scenario=scenario, finding_count=count, target_value=target
            )
        )
        return ContainerExecutionResult(
            container_id=request.container_name,
            exit_code=None if self.timed_out else self.exit_code,
            stdout=payload,
            stderr=self.stderr,
            timed_out=self.timed_out,
            output_limit_exceeded=self.output_limit_exceeded,
        )

    async def stop_and_remove_container(self, container_id: str) -> None:
        self.stopped_containers.append(container_id)
        self.live.discard(container_id)

    async def inspect_container_labels(self, container_id: str) -> dict[str, str] | None:
        if not (await self.inspect_container(container_id)).exists:
            return None
        return {"cybersentinel.execution_id": container_id.removeprefix("cs-exec-")}

    async def inspect_container(self, container_id: str) -> ContainerInspectState:
        if self.cleanup_still_exists or container_id in self.live:
            return ContainerInspectState(exists=True, running=True, status="running")
        return ContainerInspectState(exists=False, running=False, status="removed")


async def _seed_and_queue(
    session: AsyncSession,
    dns_client: _FakeDNSClient,
    *,
    tool_config: dict[str, Any] | None = None,
    runtime_binding: RuntimeBinding | None = None,
) -> tuple[AssessmentRecord, str, str, str]:
    eng_repo = SQLAlchemyEngagementRepository(session)
    tgt_repo = SQLAlchemyTargetRepository(session)
    auth_repo = SQLAlchemyAuthorizationRepository(session)
    audit_svc = AuditService(SQLAlchemyAuditRepository(session))

    eng = await eng_repo.create(
        name="Scan Engagement",
        description="End-to-end scan test",
        status=EngagementStatus.ACTIVE,
        now=BASE_NOW,
    )
    tgt = await tgt_repo.create(
        engagement_id=eng.id,
        name="Web Target",
        target_type=TargetType.HOSTNAME,
        value="app.example.com",
        description=None,
        now=BASE_NOW,
    )
    auth = await auth_repo.create(
        engagement_id=eng.id,
        authorization_reference="AUTH-SCAN-001",
        authorized_by="Security Lead",
        valid_from=BASE_NOW - timedelta(days=1),
        valid_until=BASE_NOW + timedelta(days=7),
        notes="Approved",
        now=BASE_NOW,
    )
    cp_svc = PolicyCheckpointService(
        engagement_repository=eng_repo,
        target_repository=tgt_repo,
        authorization_repository=auth_repo,
        exclusion_repository=SQLAlchemyScopeExclusionRepository(session),
        snapshot_repository=SQLAlchemyPolicySnapshotRepository(session),
        dns_client=dns_client,
        audit_service=audit_svc,
        now_fn=lambda: BASE_NOW,
        monotonic_fn=lambda: 100.0,
    )
    assess_svc = AssessmentService(
        assessment_repository=SQLAlchemyAssessmentRepository(session),
        engagement_repository=eng_repo,
        target_repository=tgt_repo,
        checkpoint_service=cp_svc,
        audit_service=audit_svc,
        now_fn=lambda: BASE_NOW,
    )
    assessment = await assess_svc.create_assessment(
        engagement_id=eng.id, target_id=tgt.id, name="Baseline Scan"
    )
    assert assessment.status is AssessmentStatus.POLICY_VERIFIED

    exec_svc = ExecutionService(
        assessment_repository=SQLAlchemyAssessmentRepository(session),
        execution_repository=SQLAlchemyExecutionRepository(session),
        checkpoint_service=cp_svc,
        audit_service=audit_svc,
        now_fn=lambda: BASE_NOW,
    )
    prep = await exec_svc.prepare_execution(
        assessment_id=assessment.id,
        tool_id=MOCK_SCANNER_ID,
        tool_version=MOCK_SCANNER_VERSION,
        tool_config=tool_config or {"scenario": "baseline", "finding_count": 2},
        runtime_binding=runtime_binding,
    )
    assert prep.execution is not None and prep.queued_for_future_worker is True
    return assessment, eng.id, auth.id, prep.execution.id


def test_gate_a_closed_registry_mock_scanner_and_docker_argv_isolation() -> None:
    """Verify Gate A registry/mock invariants and Gate C Docker isolation flags."""
    registry = ClosedScannerRegistry()
    adapter = registry.resolve(tool_id=MOCK_SCANNER_ID, tool_version=MOCK_SCANNER_VERSION)
    assert adapter.profile.is_simulated is True

    # Unknown scanner & unknown version rejected
    with pytest.raises(ValidationAppError):
        registry.resolve(tool_id="nmap", tool_version="1.0.0")
    with pytest.raises(ValidationAppError):
        registry.resolve(tool_id=MOCK_SCANNER_ID, tool_version="9.9.9")

    # Invalid config keys / values rejected
    with pytest.raises(ValidationAppError):
        adapter.validate_config({"docker_args": ["--privileged"]})
    with pytest.raises(ValidationAppError):
        adapter.validate_config({"scenario": "shell"})
    with pytest.raises(ValidationAppError):
        adapter.validate_config({"finding_count": 99})

    # Deterministic mock output & simulated classification
    raw1 = build_deterministic_mock_payload(
        scenario="baseline", finding_count=2, target_value="app.example.com"
    )
    raw2 = build_deterministic_mock_payload(
        scenario="baseline", finding_count=2, target_value="app.example.com"
    )
    assert raw1 == raw2
    parsed = adapter.parse_output(stdout=raw1, stderr=b"", target_value="app.example.com")
    assert parsed.is_simulated is True
    assert len(parsed.findings) == 2
    assert all(f.is_simulated is True for f in parsed.findings)

    # Malformed & oversized output rejected
    with pytest.raises(ValidationAppError):
        adapter.parse_output(stdout=b"{not json", stderr=b"", target_value="app.example.com")
    with pytest.raises(ValidationAppError):
        adapter.parse_output(stdout=b"A" * (300 * 1024), stderr=b"", target_value="app.example.com")

    # Docker isolation argv verification
    exec_id = str(uuid4())
    req = ContainerExecutionRequest(
        execution_id=exec_id,
        container_name=f"cs-exec-{exec_id}",
        profile=MockScannerAdapter().profile,
        env_vars=adapter.build_container_env(
            validated_config={"scenario": "baseline", "finding_count": 2},
            target_value="app.example.com",
            execution_id=exec_id,
        ),
        timeout_seconds=30,
    )
    argv = build_docker_run_argv(req)
    assert argv[:2] == ["docker", "run"]
    assert "--read-only" in argv
    assert "--cap-drop=ALL" in argv
    assert "--security-opt=no-new-privileges:true" in argv
    assert "--ipc=private" in argv
    assert "--user" in argv and argv[argv.index("--user") + 1] == "65532:65532"
    assert "--network" in argv and argv[argv.index("--network") + 1] == "none"
    assert "--cpus" in argv and "--memory" in argv and "--pids-limit" in argv
    assert "--tmpfs" in argv
    # Forbidden flags absent
    for forbidden in ("--privileged", "-v", "--volume", "--mount", "--pid=host", "docker.sock"):
        assert all(forbidden not in tok for tok in argv)


@pytest.mark.asyncio
async def test_gate_b_c_d_end_to_end_worker_prelaunch_evidence_and_findings(
    tmp_path: Path,
) -> None:
    """Verify end-to-end worker flow, atomic claiming, prelaunch gate, and evidence/findings."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'scan_e2e.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    evidence_store = LocalEvidenceStore(tmp_path / "evidence")
    try:
        dns = _FakeDNSClient()
        async with db.session_factory() as s:
            _, _, _, exec_id = await _seed_and_queue(s, dns)
        assert len(dns.calls) == 2  # Checkpoint A + Checkpoint B

        # Atomic claiming across 2 workers -> only 1 claims
        rt = _FakeContainerRuntime()
        w1 = LocalExecutionWorker(
            db_manager=db,
            runtime=rt,
            evidence_store=evidence_store,
            dns_client=dns,
            worker_id="worker-1",
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        w2 = LocalExecutionWorker(
            db_manager=db,
            runtime=rt,
            evidence_store=evidence_store,
            dns_client=dns,
            worker_id="worker-2",
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        c1, c2 = await asyncio.gather(w1.claim_next_queued(), w2.claim_next_queued())
        claimed = [c for c in (c1, c2) if c is not None]
        assert len(claimed) == 1
        winner = w1 if c1 is not None else w2

        # Execute claimed job -> fresh prelaunch DNS (call #3) -> container -> evidence + findings
        final = await winner.execute_claimed(exec_id)
        assert final.status is ExecutionStatus.COMPLETED
        assert final.exit_code == 0
        assert final.cleanup_status is CleanupStatus.VERIFIED
        assert len(dns.calls) == 3  # Fresh prelaunch DNS executed!
        assert len(rt.run_requests) == 1

        async with db.session_factory() as s:
            ev_items, ev_total = await SQLAlchemyEvidenceRepository(s).list_by_execution(exec_id)
            f_items, f_total = await SQLAlchemyFindingRepository(s).list_by_execution(exec_id)
            assert ev_total == 1 and len(ev_items) == 1
            assert f_total == 2 and len(f_items) == 2
            assert all(f.is_simulated is True for f in f_items)
            assert all(f.evidence_id == ev_items[0].id for f in f_items)

            # Verify exact-byte SHA-256 on disk
            raw = evidence_store.read_and_verify(
                storage_relpath=ev_items[0].storage_relpath,
                expected_sha256=ev_items[0].sha256_digest,
            )
            assert hashlib.sha256(raw).hexdigest() == ev_items[0].sha256_digest
            assert len(raw) == ev_items[0].size_bytes

            # Evidence & finding no-delete triggers enforced
            with pytest.raises(IntegrityError):
                await s.execute(
                    text("DELETE FROM execution_evidence WHERE id = :id"),
                    {"id": ev_items[0].id},
                )
            await s.rollback()
            with pytest.raises(IntegrityError):
                await s.execute(
                    text("DELETE FROM execution_findings WHERE id = :id"),
                    {"id": f_items[0].id},
                )
            await s.rollback()
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_prelaunch_denial_runtime_failures_timeout_and_running_cancellation(
    tmp_path: Path,
) -> None:
    """Verify prelaunch denial blocks Docker, plus timeout, runtime unavailable, and cancel."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'scan_failures.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    evidence_store = LocalEvidenceStore(tmp_path / "evidence")
    try:
        # 1. Auth revoked between queueing and launch -> prelaunch denied, ZERO Docker calls
        dns1 = _FakeDNSClient()
        async with db.session_factory() as s:
            _, eng_id, auth_id, _exec_id = await _seed_and_queue(s, dns1)
            await SQLAlchemyAuthorizationRepository(s).revoke_for_engagement(
                eng_id, auth_id, revoked_at=BASE_NOW
            )
        rt1 = _FakeContainerRuntime()
        w1 = LocalExecutionWorker(
            db_manager=db,
            runtime=rt1,
            evidence_store=evidence_store,
            dns_client=dns1,
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        res1 = await w1.process_one()
        assert res1 is not None and res1.status is ExecutionStatus.FAILED
        assert rt1.run_requests == []

        # 2. Runtime unavailable -> FAILED (never falls back to host)
        dns2 = _FakeDNSClient()
        async with db.session_factory() as s:
            await _seed_and_queue(s, dns2)
        w2 = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(unavailable=True),
            evidence_store=evidence_store,
            dns_client=dns2,
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        res2 = await w2.process_one()
        assert res2 is not None and res2.status is ExecutionStatus.FAILED

        # 3. Timeout -> TIMED_OUT with verified cleanup
        dns3 = _FakeDNSClient()
        async with db.session_factory() as s:
            await _seed_and_queue(s, dns3)
        w3 = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(timed_out=True),
            evidence_store=evidence_store,
            dns_client=dns3,
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        res3 = await w3.process_one()
        assert res3 is not None and res3.status is ExecutionStatus.TIMED_OUT
        assert res3.cleanup_status is CleanupStatus.VERIFIED

        # 4. Cleanup verification fails -> FAILED (never COMPLETED)
        dns4 = _FakeDNSClient()
        async with db.session_factory() as s:
            await _seed_and_queue(s, dns4)
        w4 = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(cleanup_still_exists=True),
            evidence_store=evidence_store,
            dns_client=dns4,
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        res4 = await w4.process_one()
        assert res4 is not None and res4.status is ExecutionStatus.FAILED
        assert res4.cleanup_status is CleanupStatus.FAILED

        # 5. Cancellation during running -> CANCELLED with authoritative DockerCleanupVerifier
        dns5 = _FakeDNSClient()
        async with db.session_factory() as s:
            await _seed_and_queue(s, dns5)

        def _trigger_cancel(_req: ContainerExecutionRequest, ev: asyncio.Event | None) -> None:
            if ev is not None:
                ev.set()

        rt5 = _FakeContainerRuntime(on_run=_trigger_cancel)
        w5 = LocalExecutionWorker(
            db_manager=db,
            runtime=rt5,
            evidence_store=evidence_store,
            dns_client=dns5,
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        res5 = await w5.process_one()
        assert res5 is not None and res5.status is ExecutionStatus.CANCELLED
        assert res5.cleanup_status is CleanupStatus.VERIFIED
        assert len(rt5.stopped_containers) >= 1

        # 6. Evidence path traversal & size limit rejected
        with pytest.raises(ValidationAppError):
            evidence_store.resolve_safe_path("../outside.json")
        with pytest.raises(ValidationAppError):
            evidence_store.resolve_safe_path("/etc/passwd")
        with pytest.raises(ValidationAppError):
            evidence_store.write_bytes(
                execution_id=str(uuid4()),
                evidence_id=str(uuid4()),
                extension="json",
                data=b"X" * (300 * 1024),
            )

        # 7. DockerCleanupVerifier directly verifies container absence
        verifier = DockerCleanupVerifier(_FakeContainerRuntime(cleanup_still_exists=True))
        fail_receipt = await verifier.verify_cleanup(res5)
        assert fail_receipt.cleanup_status is CleanupStatus.FAILED
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_authenticated_execution_rest_api_endpoints(tmp_path: Path) -> None:
    """Verify authenticated Execution REST endpoints enforce Bearer auth and registry allowlist."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'scan_api.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    settings = Settings(
        env="testing",
        database_url=db_url,
        api_token=SecretStr("test-secret-token-3d-0123456789abcdef"),
    )
    app = create_app(settings=settings, db_manager=db)
    real_now = datetime.now(UTC)
    fake_dns = _FakeDNSClient(monotonic_fn=time.monotonic, now_fn=lambda: datetime.now(UTC))
    app.dependency_overrides[get_dns_client] = lambda: fake_dns
    app.dependency_overrides[get_runtime_factory] = StubRuntimeFactory
    headers = {"Authorization": "Bearer test-secret-token-3d-0123456789abcdef"}

    try:
        async with db.session_factory() as s:
            eng = await SQLAlchemyEngagementRepository(s).create(
                name="API Eng", description=None, status=EngagementStatus.ACTIVE, now=real_now
            )
            tgt = await SQLAlchemyTargetRepository(s).create(
                engagement_id=eng.id,
                name="API Target",
                target_type=TargetType.HOSTNAME,
                value="app.example.com",
                description=None,
                now=real_now,
            )
            await SQLAlchemyAuthorizationRepository(s).create(
                engagement_id=eng.id,
                authorization_reference="AUTH-API-1",
                authorized_by="Lead",
                valid_from=real_now - timedelta(days=1),
                valid_until=real_now + timedelta(days=7),
                notes=None,
                now=real_now,
            )
            cp = PolicyCheckpointService(
                engagement_repository=SQLAlchemyEngagementRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                authorization_repository=SQLAlchemyAuthorizationRepository(s),
                exclusion_repository=SQLAlchemyScopeExclusionRepository(s),
                snapshot_repository=SQLAlchemyPolicySnapshotRepository(s),
                dns_client=fake_dns,
                audit_service=AuditService(SQLAlchemyAuditRepository(s)),
            )
            assess = await AssessmentService(
                assessment_repository=SQLAlchemyAssessmentRepository(s),
                engagement_repository=SQLAlchemyEngagementRepository(s),
                target_repository=SQLAlchemyTargetRepository(s),
                checkpoint_service=cp,
                audit_service=AuditService(SQLAlchemyAuditRepository(s)),
            ).create_assessment(engagement_id=eng.id, target_id=tgt.id, name="API Assess")

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            # Unauthenticated -> 401
            r_unauth = await client.post(
                f"/api/v1/assessments/{assess.id}/executions",
                json={"tool_id": MOCK_SCANNER_ID, "tool_version": MOCK_SCANNER_VERSION},
            )
            assert r_unauth.status_code == 401

            # Unknown scanner -> 422
            r_unknown = await client.post(
                f"/api/v1/assessments/{assess.id}/executions",
                headers=headers,
                json={"tool_id": "arbitrary-shell", "tool_version": "1.0.0"},
            )
            assert r_unknown.status_code == 422

            # Approved mock scanner -> 201 QUEUED
            r_ok = await client.post(
                f"/api/v1/assessments/{assess.id}/executions",
                headers=headers,
                json={
                    "tool_id": MOCK_SCANNER_ID,
                    "tool_version": MOCK_SCANNER_VERSION,
                    "tool_config": {"scenario": "baseline", "finding_count": 2},
                },
            )
            assert r_ok.status_code == 201
            body = r_ok.json()
            assert body["queued_for_future_worker"] is True
            assert body["allows_runtime_launch"] is False
            exec_id = body["execution"]["id"]

            # GET status, findings, evidence
            assert (
                await client.get(f"/api/v1/executions/{exec_id}", headers=headers)
            ).status_code == 200
            r_f = await client.get(f"/api/v1/executions/{exec_id}/findings", headers=headers)
            assert r_f.status_code == 200 and r_f.json()["total"] == 0
            r_e = await client.get(f"/api/v1/executions/{exec_id}/evidence", headers=headers)
            assert r_e.status_code == 200 and r_e.json()["total"] == 0

            # Cancel QUEUED execution via API
            r_cancel = await client.post(
                f"/api/v1/executions/{exec_id}/cancel",
                headers=headers,
                json={"reason": "Operator cancelled via API"},
            )
            assert r_cancel.status_code == 200
            assert r_cancel.json()["status"] == "cancelled"
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_worker_startup_reconciliation_handles_interrupted_and_preserves_queued(
    tmp_path: Path,
) -> None:
    """Verify restart reconciliation fails interrupted RUNNING/PREPARING and preserves QUEUED."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'scan_restart.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")

    db = DatabaseManager(db_url)
    evidence_store = LocalEvidenceStore(tmp_path / "evidence")
    try:
        dns = _FakeDNSClient()
        async with db.session_factory() as s:
            _, _, _, exec_running_id = await _seed_and_queue(s, dns)
            _, _, _, exec_queued_id = await _seed_and_queue(s, dns)
            repo = SQLAlchemyExecutionRepository(s)
            await repo.transition_status(
                exec_running_id,
                expected_status=ExecutionStatus.QUEUED,
                target_status=ExecutionStatus.PREPARING,
                updated_at=BASE_NOW,
                worker_id="dead-worker",
                runtime_kind="rootless",
                daemon_id="test-daemon",
            )
            ld = await seed_fence_decision(s, exec_running_id)
            await repo.transition_status(
                exec_running_id,
                expected_status=ExecutionStatus.PREPARING,
                target_status=ExecutionStatus.RUNNING,
                launch_decision_id=ld,
                updated_at=BASE_NOW,
                started_at=BASE_NOW,
                container_id=f"cs-exec-{exec_running_id}",
            )

        rt = _FakeContainerRuntime()
        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=rt,
            evidence_store=evidence_store,
            dns_client=dns,
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        reconciled = await worker.reconcile_interrupted_on_startup()
        assert reconciled == 1

        async with db.session_factory() as s:
            r_repo = SQLAlchemyExecutionRepository(s)
            interrupted = await r_repo.get_by_id(exec_running_id)
            still_queued = await r_repo.get_by_id(exec_queued_id)
            assert interrupted is not None and interrupted.status is ExecutionStatus.FAILED
            assert still_queued is not None and still_queued.status is ExecutionStatus.QUEUED
    finally:
        await db.dispose()
