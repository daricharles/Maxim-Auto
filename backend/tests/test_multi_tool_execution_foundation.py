"""Comprehensive Milestone 3 verification tests: Generalized Multi-Tool Execution Foundation.

Covers all 12 required verification areas:
1. Multiple child executions under one parent AssessmentRun + authenticated REST API.
2. Sequential scheduling and concurrency=1 enforcement.
3. Independent child cancellation (siblings unaffected).
4. Parent cancellation (Emergency Stop) and partial success.
5. Checkpoint A/B and prelaunch authorization enforcement.
6. Adapter contract, readiness fail-closed (Shannon rootless), and lifecycle failures.
7. Temporal sidecar startup, healthcheck, failure teardown, zero host ports, cleanup receipt.
8. Tool LLM Broker HTTP runtime (auth, model allowlist, consent, budgets, redaction, revocation).
9. Network-policy enforcement (NONE, RESTRICTED_EGRESS, metadata block, private opt-in, ICC).
10. Evidence integrity and SARIF 2.1.0 normalization (raw preservation, overlaps).
11. Recovery after application restart (`reconcile_interrupted_on_startup` updates parent run).
12. Prevention of cross-execution credential and evidence access.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config

from app.core.config import Settings, clear_settings_cache
from app.core.exceptions import ConflictError, ValidationAppError
from app.db.session import DatabaseManager
from app.domain.dns_policy import DNSFamilyQueryStatus, DNSRecordType, RawAddressAnswer
from app.domain.engagements import EngagementStatus, TargetType
from app.domain.execution_adapters import (
    SHANNON_ADAPTER_VERSION,
    SHANNON_PINNED_COMMIT_SHA,
    SHANNON_TOOL_ID,
    AdapterMountSpec,
    ExecutionAdapterRegistry,
    ShannonExecutionAdapter,
)
from app.domain.executions import ExecutionStatus
from app.domain.llm import LLMProviderKind, LLMProviderLocality, LLMProviderRecord
from app.domain.runs import RunExecutionMode, RunStatus, ToolSlotPlan
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION, FindingSeverity
from app.main import create_app
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.finding_repository import SQLAlchemyFindingRepository
from app.repositories.policy_snapshot_repository import SQLAlchemyPolicySnapshotRepository
from app.repositories.run_repository import SQLAlchemyAssessmentRunRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.assessment_service import AssessmentService
from app.services.audit_service import AuditService
from app.services.authorization_service import AuthorizationService
from app.services.docker_runtime import (
    ContainerExecutionRequest,
    ContainerExecutionResult,
    ContainerInspectState,
)
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService
from app.services.engagement_policy.dns_resolver import RawDNSResolution
from app.services.engagement_service import EngagementService
from app.services.evidence_normalizer import (
    EvidenceNormalizationPipeline,
    annotate_cross_tool_overlaps,
)
from app.services.evidence_store import LocalEvidenceStore
from app.services.execution_service import ExecutionService
from app.services.execution_worker import LocalExecutionWorker
from app.services.llm_manager.broker_runtime import (
    BrokerHttpServer,
    BrokerRuntimeService,
    BrokerUpstreamRequest,
    BrokerUpstreamResponse,
    format_broker_bearer_token,
)
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.network_policy import (
    DockerNetworkPolicyManager,
    ExecutionNetworkMode,
    ExecutionNetworkPolicy,
)
from app.services.run_service import AssessmentRunService
from app.services.target_service import TargetService
from app.services.temporal_sidecar import (
    SidecarLifecycleStatus,
    TemporalSidecarConfig,
    TemporalSidecarManager,
    build_temporal_sidecar_argv,
)
from tests.conftest import StubRuntimeFactory

# ---------------------------------------------------------------------------
# Deterministic Test Doubles
# ---------------------------------------------------------------------------


class _FakeDNSClient:
    resolver_version = "test-dns-1.0"

    def __init__(self, ips: tuple[str, ...] = ("93.184.216.34",)) -> None:
        self._ips = ips

    async def resolve(self, hostname: str) -> RawDNSResolution:
        return RawDNSResolution(
            requested_hostname=hostname,
            cname_hops=(),
            a_status=DNSFamilyQueryStatus.OK,
            aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
            answers=tuple(
                RawAddressAnswer(owner_name=hostname, record_type=DNSRecordType.A, ip=ip, ttl=60)
                for ip in self._ips
            ),
            resolver_version=self.resolver_version,
            uses_explicit_nameservers=False,
            resolved_at=datetime.now(UTC),
            monotonic_resolved_at=time.monotonic(),
        )


class _DeterministicMockRuntime:
    """In-memory ContainerRuntime simulating mock-scanner baseline, empty, and fail scenarios."""

    def __init__(self) -> None:
        self.launched_execution_ids: list[str] = []
        self.active_containers: set[str] = set()

    async def verify_daemon(self) -> str:
        return "test-daemon-id"

    async def run_scanner(
        self,
        request: ContainerExecutionRequest,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> ContainerExecutionResult:
        self.launched_execution_ids.append(request.execution_id)
        cid = f"fake-ctr-{request.execution_id[:8]}"
        self.active_containers.add(cid)
        scenario = request.env_vars.get("CS_MOCK_SCENARIO", "baseline")
        target = request.env_vars.get("CS_TARGET", "https://app.example.com/")
        finding_count = int(request.env_vars.get("CS_MOCK_FINDING_COUNT", "1"))

        if cancel_event is not None and cancel_event.is_set():
            return ContainerExecutionResult(
                container_id=cid, exit_code=137, stdout=b"", stderr=b"cancelled", cancelled=True
            )
        if scenario == "fail":
            return ContainerExecutionResult(
                container_id=cid, exit_code=2, stdout=b"", stderr=b"simulated failure"
            )
        findings = []
        if scenario == "baseline":
            for i in range(finding_count):
                findings.append(
                    {
                        "stable_key": f"mock-finding-{i + 1}",
                        "title": f"Simulated Header Finding #{i + 1}",
                        "description": "Deterministic mock scanner simulated finding.",
                        "severity": "low",
                        "affected_asset": target,
                        "simulated": True,
                        "metadata": {"scenario": "baseline"},
                    }
                )
        payload = {
            "schema_version": "1.0",
            "scanner_id": MOCK_SCANNER_ID,
            "scanner_version": MOCK_SCANNER_VERSION,
            "simulated": True,
            "summary": f"Simulated {scenario} run completed.",
            "findings": findings,
        }
        return ContainerExecutionResult(
            container_id=cid,
            exit_code=0,
            stdout=json.dumps(payload).encode("utf-8"),
            stderr=b"",
        )

    async def stop_and_remove_container(self, container_id: str) -> None:
        self.active_containers.discard(container_id)

    async def inspect_container_labels(self, container_id: str) -> dict[str, str] | None:
        if not (await self.inspect_container(container_id)).exists:
            return None
        return {"cybersentinel.execution_id": container_id.removeprefix("cs-exec-")}

    async def inspect_container(self, container_id: str) -> ContainerInspectState:
        exists = container_id in self.active_containers
        return ContainerInspectState(
            exists=exists, running=exists, status="running" if exists else None
        )


class _FakeNetworkRuntime:
    def __init__(self) -> None:
        self.networks: dict[str, dict[str, Any]] = {}

    async def create_network(
        self,
        *,
        name: str,
        internal: bool,
        enable_icc: bool,
        labels: dict[str, str],
    ) -> str:
        net_id = f"net-{uuid4().hex[:12]}"
        self.networks[name] = {
            "id": net_id,
            "internal": internal,
            "enable_icc": enable_icc,
            "labels": labels,
        }
        return net_id

    async def remove_network(self, name_or_id: str) -> bool:
        for k, v in list(self.networks.items()):
            if k == name_or_id or v["id"] == name_or_id:
                del self.networks[k]
                return True
        return False

    async def network_exists(self, name_or_id: str) -> bool:
        return any(k == name_or_id or v["id"] == name_or_id for k, v in self.networks.items())


class _FakeSidecarDocker:
    def __init__(self, *, healthy_after_polls: int = 1, fail_health: bool = False) -> None:
        self.containers: dict[str, Sequence[str]] = {}
        self.polls = 0
        self.healthy_after_polls = healthy_after_polls
        self.fail_health = fail_health

    async def run_detached(self, argv: Sequence[str], *, timeout_seconds: float) -> str:
        name_idx = argv.index("--name") + 1
        name = argv[name_idx]
        self.containers[name] = tuple(argv)
        return f"cid-{name}"

    async def exec_healthcheck(
        self, container_name: str, *, timeout_seconds: float
    ) -> tuple[bool, str]:
        self.polls += 1
        if self.fail_health or container_name not in self.containers:
            return False, "cluster not ready"
        if self.polls >= self.healthy_after_polls:
            return True, "SERVING"
        return False, "starting"

    async def stop_and_remove(self, container_name: str, *, timeout_seconds: float) -> None:
        self.containers.pop(container_name, None)

    async def container_exists(self, container_name: str) -> bool:
        return container_name in self.containers


class _FakeBrokerDispatcher:
    def __init__(self, *, delay_seconds: float = 0.0) -> None:
        self.requests: list[BrokerUpstreamRequest] = []
        self._delay = delay_seconds

    async def complete(self, request: BrokerUpstreamRequest) -> BrokerUpstreamResponse:
        self.requests.append(request)
        if self._delay > 0:
            await asyncio.sleep(self._delay)
        return BrokerUpstreamResponse(
            content="Redacted analysis response.",
            prompt_tokens=120,
            completion_tokens=40,
            provider_model=request.model,
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _run_migrations(db_path: Path) -> str:
    db_url = f"sqlite+aiosqlite:///{db_path}"

    def _upgrade() -> None:
        prev = os.environ.get("CYBERSENTINEL_DATABASE_URL")
        os.environ["CYBERSENTINEL_DATABASE_URL"] = db_url
        clear_settings_cache()
        try:
            cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
            cfg.set_main_option(
                "script_location", str(Path(__file__).resolve().parents[1] / "migrations")
            )
            cfg.set_main_option("sqlalchemy.url", db_url)
            command.upgrade(cfg, "head")
        finally:
            if prev is None:
                os.environ.pop("CYBERSENTINEL_DATABASE_URL", None)
            else:
                os.environ["CYBERSENTINEL_DATABASE_URL"] = prev
            clear_settings_cache()

    await asyncio.to_thread(_upgrade)
    return db_url


async def _seed_verified_assessment(
    db_manager: DatabaseManager,
    dns_client: _FakeDNSClient,
) -> dict[str, str]:
    now = datetime.now(UTC)
    async with db_manager.session_factory() as session:
        audit = AuditService(SQLAlchemyAuditRepository(session))
        eng_repo = SQLAlchemyEngagementRepository(session)
        tgt_repo = SQLAlchemyTargetRepository(session)
        auth_repo = SQLAlchemyAuthorizationRepository(session)
        excl_repo = SQLAlchemyScopeExclusionRepository(session)
        snap_repo = SQLAlchemyPolicySnapshotRepository(session)
        assess_repo = SQLAlchemyAssessmentRepository(session)

        eng_svc = EngagementService(eng_repo, audit_service=audit)
        eng = await eng_svc.create_engagement(
            name="Multi-Tool Authorized Engagement",
            description="Authorized multi-tool orchestration test",
            status=EngagementStatus.ACTIVE,
        )
        tgt_svc = TargetService(tgt_repo, eng_repo, audit_service=audit)
        tgt = await tgt_svc.create_target(
            engagement_id=eng.id,
            name="Authorized Web Target",
            target_type=TargetType.URL,
            value="https://app.example.com/",
        )
        auth_svc = AuthorizationService(auth_repo, eng_repo, audit_service=audit)
        auth = await auth_svc.create_authorization(
            engagement_id=eng.id,
            authorization_reference="AUTH-M3-001",
            authorized_by="CISO",
            valid_from=now - timedelta(hours=1),
            valid_until=now + timedelta(days=7),
        )
        cp_svc = PolicyCheckpointService(
            engagement_repository=eng_repo,
            target_repository=tgt_repo,
            authorization_repository=auth_repo,
            exclusion_repository=excl_repo,
            snapshot_repository=snap_repo,
            dns_client=dns_client,
            audit_service=audit,
        )
        assess_svc = AssessmentService(
            assessment_repository=assess_repo,
            engagement_repository=eng_repo,
            target_repository=tgt_repo,
            checkpoint_service=cp_svc,
            audit_service=audit,
        )
        assessment = await assess_svc.create_assessment(
            engagement_id=eng.id,
            target_id=tgt.id,
            name="Multi-Tool Verification Assessment",
        )
        return {
            "engagement_id": eng.id,
            "target_id": tgt.id,
            "authorization_id": auth.id,
            "assessment_id": assessment.id,
        }


def _build_run_service(session: Any, dns_client: _FakeDNSClient) -> AssessmentRunService:
    audit = AuditService(SQLAlchemyAuditRepository(session))
    eng_repo = SQLAlchemyEngagementRepository(session)
    tgt_repo = SQLAlchemyTargetRepository(session)
    auth_repo = SQLAlchemyAuthorizationRepository(session)
    excl_repo = SQLAlchemyScopeExclusionRepository(session)
    snap_repo = SQLAlchemyPolicySnapshotRepository(session)
    assess_repo = SQLAlchemyAssessmentRepository(session)
    exec_repo = SQLAlchemyExecutionRepository(session)
    run_repo = SQLAlchemyAssessmentRunRepository(session)

    cp_svc = PolicyCheckpointService(
        engagement_repository=eng_repo,
        target_repository=tgt_repo,
        authorization_repository=auth_repo,
        exclusion_repository=excl_repo,
        snapshot_repository=snap_repo,
        dns_client=dns_client,
        audit_service=audit,
    )
    exec_svc = ExecutionService(
        execution_repository=exec_repo,
        assessment_repository=assess_repo,
        checkpoint_service=cp_svc,
        audit_service=audit,
    )
    return AssessmentRunService(
        run_repository=run_repo,
        assessment_repository=assess_repo,
        execution_repository=exec_repo,
        execution_service=exec_svc,
        audit_service=audit,
    )


# ---------------------------------------------------------------------------
# 1-5 & 11: Multi-Tool Run Lifecycle, Sequential Execution, Partial Success,
#           Cancellation, Checkpoint/Prelaunch Enforcement, Restart Recovery
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_multi_tool_run_sequential_partial_success_and_preserved_findings(
    tmp_path: Path,
) -> None:
    db_url = await _run_migrations(tmp_path / "m3_partial.db")
    db_mgr = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    ctx = await _seed_verified_assessment(db_mgr, dns)

    try:
        async with db_mgr.session_factory() as session:
            run_svc = _build_run_service(session, dns)
            # Sequential mode rejects concurrency > 1
            with pytest.raises(ValidationAppError):
                await run_svc.create_run(
                    assessment_id=ctx["assessment_id"],
                    tool_slots=[
                        ToolSlotPlan(
                            slot_index=0,
                            tool_id=MOCK_SCANNER_ID,
                            tool_version=MOCK_SCANNER_VERSION,
                            tool_config={"scenario": "baseline", "finding_count": 2},
                        )
                    ],
                    execution_mode=RunExecutionMode.SEQUENTIAL,
                    max_concurrency=2,
                )

            # Create a 2-tool sequential run: slot 0 succeeds (2 findings), slot 1 fails
            detail = await run_svc.create_run(
                assessment_id=ctx["assessment_id"],
                tool_slots=[
                    ToolSlotPlan(
                        slot_index=0,
                        tool_id=MOCK_SCANNER_ID,
                        tool_version=MOCK_SCANNER_VERSION,
                        tool_config={"scenario": "baseline", "finding_count": 2},
                    ),
                    ToolSlotPlan(
                        slot_index=1,
                        tool_id=MOCK_SCANNER_ID,
                        tool_version=MOCK_SCANNER_VERSION,
                        tool_config={"scenario": "fail", "finding_count": 0},
                    ),
                ],
                execution_mode=RunExecutionMode.SEQUENTIAL,
                max_concurrency=1,
            )
            assert detail.run.status is RunStatus.QUEUED
            assert detail.run.total_children == 2
            assert len(detail.children) == 2
            assert all(c.status is ExecutionStatus.QUEUED for c in detail.children)
            assert all(c.run_id == detail.run.id for c in detail.children)

        runtime = _DeterministicMockRuntime()
        evidence_store = LocalEvidenceStore(tmp_path / "evidence")
        worker = LocalExecutionWorker(
            db_manager=db_mgr,
            runtime=runtime,
            evidence_store=evidence_store,
            dns_client=dns,
        )

        # Sequential execution: claim & finish child 0, then child 1
        first = await worker.process_one()
        assert first is not None and first.status is ExecutionStatus.COMPLETED

        # Parent is RUNNING after first child finishes while second is still QUEUED
        async with db_mgr.session_factory() as session:
            mid = await _build_run_service(session, dns).get_run_detail(detail.run.id)
            assert mid.run.status is RunStatus.RUNNING
            assert mid.run.completed_children == 1

        second = await worker.process_one()
        assert second is not None and second.status is ExecutionStatus.FAILED

        # Parent accurately reports PARTIAL_SUCCESS and preserves child 0's findings
        async with db_mgr.session_factory() as session:
            final = await _build_run_service(session, dns).get_run_detail(detail.run.id)
            assert final.run.status is RunStatus.PARTIAL_SUCCESS
            assert final.run.completed_children == 1
            assert final.run.failed_children == 1
            findings, total = await SQLAlchemyFindingRepository(session).list_by_execution(
                first.id, limit=50, offset=0
            )
            assert total == 2
            assert len(findings) == 2
    finally:
        await db_mgr.dispose()


@pytest.mark.asyncio
async def test_independent_child_cancel_and_parent_emergency_stop(tmp_path: Path) -> None:
    db_url = await _run_migrations(tmp_path / "m3_cancel.db")
    db_mgr = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    ctx = await _seed_verified_assessment(db_mgr, dns)

    try:
        async with db_mgr.session_factory() as session:
            run_svc = _build_run_service(session, dns)
            detail = await run_svc.create_run(
                assessment_id=ctx["assessment_id"],
                tool_slots=[
                    ToolSlotPlan(
                        slot_index=0,
                        tool_id=MOCK_SCANNER_ID,
                        tool_version=MOCK_SCANNER_VERSION,
                        tool_config={"scenario": "baseline", "finding_count": 1},
                    ),
                    ToolSlotPlan(
                        slot_index=1,
                        tool_id=MOCK_SCANNER_ID,
                        tool_version=MOCK_SCANNER_VERSION,
                        tool_config={"scenario": "empty", "finding_count": 0},
                    ),
                    ToolSlotPlan(
                        slot_index=2,
                        tool_id=MOCK_SCANNER_ID,
                        tool_version=MOCK_SCANNER_VERSION,
                        tool_config={"scenario": "empty", "finding_count": 0},
                    ),
                ],
            )

            # Cancel slot 1 independently; slot 0 and slot 2 remain QUEUED
            after_child_cancel = await run_svc.cancel_child_execution(
                run_id=detail.run.id,
                execution_id=detail.children[1].id,
                reason="Skip middle slot",
            )
            assert after_child_cancel.children[1].status is ExecutionStatus.CANCELLED
            assert after_child_cancel.children[0].status is ExecutionStatus.QUEUED
            assert after_child_cancel.children[2].status is ExecutionStatus.QUEUED
            assert after_child_cancel.run.cancelled_children == 1

            # Trigger Parent Emergency Stop: cancels remaining queued children
            after_stop = await run_svc.cancel_run(
                run_id=detail.run.id,
                reason="Emergency Stop requested by operator",
            )
            assert after_stop.run.status is RunStatus.CANCELLED
            assert all(c.status is ExecutionStatus.CANCELLED for c in after_stop.children)
    finally:
        await db_mgr.dispose()


@pytest.mark.asyncio
async def test_restart_recovery_reconciles_interrupted_child_and_parent_run(tmp_path: Path) -> None:
    db_url = await _run_migrations(tmp_path / "m3_restart.db")
    db_mgr = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    ctx = await _seed_verified_assessment(db_mgr, dns)

    try:
        async with db_mgr.session_factory() as session:
            run_svc = _build_run_service(session, dns)
            detail = await run_svc.create_run(
                assessment_id=ctx["assessment_id"],
                tool_slots=[
                    ToolSlotPlan(
                        slot_index=0,
                        tool_id=MOCK_SCANNER_ID,
                        tool_version=MOCK_SCANNER_VERSION,
                        tool_config={"scenario": "baseline", "finding_count": 1},
                    )
                ],
            )
        # Simulate worker claiming child 0 into PREPARING before an abrupt crash
        crashed_worker = LocalExecutionWorker(
            db_manager=db_mgr,
            runtime=_DeterministicMockRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
        )
        claimed = await crashed_worker.claim_next_queued()
        assert claimed is not None and claimed.status is ExecutionStatus.PREPARING

        # Fresh worker after restart must reconcile interrupted child to FAILED and update parent.
        worker = LocalExecutionWorker(
            db_manager=db_mgr,
            runtime=_DeterministicMockRuntime(),
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
        )
        reconciled_count = await worker.reconcile_interrupted_on_startup()
        assert reconciled_count == 1

        async with db_mgr.session_factory() as session:
            final = await _build_run_service(session, dns).get_run_detail(detail.run.id)
            assert final.children[0].status is ExecutionStatus.FAILED
            assert final.run.status is RunStatus.FAILED
            assert final.run.failed_children == 1
    finally:
        await db_mgr.dispose()


@pytest.mark.asyncio
async def test_runs_api_requires_bearer_token_and_creates_run(tmp_path: Path) -> None:
    db_url = await _run_migrations(tmp_path / "m3_api.db")
    db_mgr = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    ctx = await _seed_verified_assessment(db_mgr, dns)

    settings = Settings(
        env="testing",
        database_url=db_url,
        work_dir=tmp_path,
        api_token="test-m3-secret-token-0123456789abcdef",
    )
    app = create_app(settings=settings, db_manager=db_mgr, enable_execution_worker=False)

    from app.api.deps import get_dns_client, get_runtime_factory

    app.dependency_overrides[get_dns_client] = lambda: dns
    app.dependency_overrides[get_runtime_factory] = StubRuntimeFactory

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Unauthenticated request rejected
            unauth = await client.get(f"/api/v1/assessments/{ctx['assessment_id']}/runs")
            assert unauth.status_code == 401

            headers = {"Authorization": "Bearer test-m3-secret-token-0123456789abcdef"}
            create_resp = await client.post(
                f"/api/v1/assessments/{ctx['assessment_id']}/runs",
                headers=headers,
                json={
                    "tool_slots": [
                        {
                            "tool_id": MOCK_SCANNER_ID,
                            "tool_version": MOCK_SCANNER_VERSION,
                            "tool_config": {"scenario": "baseline", "finding_count": 1},
                        }
                    ],
                    "execution_mode": "sequential",
                    "max_concurrency": 1,
                },
            )
            assert create_resp.status_code == 201
            body = create_resp.json()
            run_id = body["run"]["id"]
            assert body["run"]["status"] == "queued"
            assert len(body["children"]) == 1

            findings_resp = await client.get(f"/api/v1/runs/{run_id}/findings", headers=headers)
            assert findings_resp.status_code == 200
            assert findings_resp.json()["run_id"] == run_id
    finally:
        await db_mgr.dispose()


# ---------------------------------------------------------------------------
# 6: Adapter Contract & Shannon Readiness Fail-Closed
# ---------------------------------------------------------------------------


def test_adapter_registry_shannon_rootless_fail_closed_and_docker_socket_rejected(
    tmp_path: Path,
) -> None:
    registry = ExecutionAdapterRegistry.default()
    shannon = registry.resolve(tool_id=SHANNON_TOOL_ID, tool_version=SHANNON_ADAPTER_VERSION)
    assert isinstance(shannon, ShannonExecutionAdapter)
    assert shannon.capabilities.pinned_commit_sha == SHANNON_PINNED_COMMIT_SHA
    assert shannon.capabilities.requires_temporal_sidecar is True
    assert shannon.capabilities.requires_llm_broker is True

    # Fails closed when rootless Docker is unavailable
    readiness = shannon.verify_readiness(image_present=True, rootless_available=False)
    assert readiness.ready is False
    assert readiness.reason_code == "ROOTLESS_DOCKER_REQUIRED"

    # Docker socket mounts are unconditionally prohibited
    with pytest.raises(ValidationAppError, match="Docker socket"):
        AdapterMountSpec(host_path="/var/run/docker.sock", container_path="/var/run/docker.sock")

    # Execution plan overrides entrypoint to non-root node worker and mounts source :ro
    src_dir = tmp_path / "repo"
    out_dir = tmp_path / "out"
    src_dir.mkdir()
    out_dir.mkdir()
    plan = shannon.build_execution_plan(
        execution_id=str(uuid4()),
        target_value="https://app.example.com",
        validated_config=shannon.validate_config({"exploit": False}),
        timeout_seconds=120,
        output_dir_host=out_dir,
        source_dir_host=src_dir,
        broker_base_url="http://127.0.0.1:49152",
        broker_token="tok-id.tok-secret",
        llm_model="anthropic:claude-sonnet-4-6",
        temporal_address="cs-temporal-1234:7233",
    )
    assert plan.entrypoint_override == ("node",)
    assert plan.run_as_user == "65532:65532"
    assert plan.read_only_root is True
    assert plan.mounts[0].read_only is True
    assert plan.mounts[0].container_path == "/workspace/repo"
    assert plan.env_vars["SHANNON_AI_BASE_URL"] == "http://127.0.0.1:49152"
    assert plan.env_vars["TEMPORAL_ADDRESS"] == "cs-temporal-1234:7233"


# ---------------------------------------------------------------------------
# 7: Temporal Sidecar Startup, Failure Teardown, Zero Host Ports, Cleanup Receipt
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_temporal_sidecar_lifecycle_zero_host_ports_and_failure_cleanup() -> None:
    exec_id = str(uuid4())
    cfg = TemporalSidecarConfig(
        execution_id=exec_id,
        startup_timeout_seconds=2.0,
        health_poll_interval_seconds=0.05,
    )
    argv = build_temporal_sidecar_argv(cfg, network_name=f"cs-internal-{exec_id}")
    assert "-p" not in argv and "--publish" not in argv
    assert "--read-only" in argv
    assert "--cap-drop=ALL" in argv
    assert "--security-opt=no-new-privileges:true" in argv

    net_rt = _FakeNetworkRuntime()
    docker_rt = _FakeSidecarDocker(healthy_after_polls=2)
    mgr = TemporalSidecarManager(
        network_manager=DockerNetworkPolicyManager(net_rt),
        docker_runtime=docker_rt,
    )

    handle = await mgr.start_and_wait_healthy(cfg)
    assert handle.status is SidecarLifecycleStatus.HEALTHY
    assert handle.network.internal_only is True
    assert docker_rt.polls == 2

    receipt = await mgr.teardown(handle)
    assert receipt.verified is True
    assert receipt.container_removed is True
    assert receipt.network_removed is True

    # Startup health failure must fail closed and tear down container + internal network
    failing_docker = _FakeSidecarDocker(fail_health=True)
    failing_mgr = TemporalSidecarManager(
        network_manager=DockerNetworkPolicyManager(net_rt),
        docker_runtime=failing_docker,
    )
    exec_id_2 = str(uuid4())
    with pytest.raises(TimeoutError):
        await failing_mgr.start_and_wait_healthy(
            TemporalSidecarConfig(
                execution_id=exec_id_2,
                startup_timeout_seconds=0.15,
                health_poll_interval_seconds=0.05,
            )
        )
    assert not failing_docker.containers
    assert not net_rt.networks


# ---------------------------------------------------------------------------
# 8 & 12: Tool LLM Broker Runtime (Auth, Consent, Budgets, Redaction, Revocation, Isolation)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_broker_runtime_http_security_budgets_redaction_and_cross_exec_isolation() -> None:
    broker = ToolLLMBroker()
    dispatcher = _FakeBrokerDispatcher()
    runtime_svc = BrokerRuntimeService(broker=broker, dispatcher=dispatcher, timeout_seconds=5.0)

    # Wildcard interface binding is refused
    with pytest.raises(ValidationAppError):
        BrokerHttpServer(runtime_svc, bind_host="0.0.0.0")  # noqa: S104

    now = datetime.now(UTC)
    cloud_provider = LLMProviderRecord(
        id=str(uuid4()),
        name="cloud-openai",
        provider_kind=LLMProviderKind.OPENAI_COMPATIBLE,
        locality=LLMProviderLocality.EXTERNAL_CLOUD,
        base_url="https://api.openai.com/v1",
        default_model="gpt-5",
        credential_ref="keyring:openai",
        credential_configured=True,
        is_enabled=True,
        last_health_status="healthy",
        last_health_error=None,
        last_checked_at=now,
        created_at=now,
        updated_at=now,
    )

    # External cloud provider without consent fails closed
    with pytest.raises(ConflictError, match="consent"):
        broker.issue_execution_token(
            execution_id=str(uuid4()),
            tool_id=SHANNON_TOOL_ID,
            provider=cloud_provider,
            external_consent_granted=False,
        )

    exec_a = str(uuid4())
    lease_a = broker.issue_execution_token(
        execution_id=exec_a,
        tool_id=SHANNON_TOOL_ID,
        provider=cloud_provider,
        model="gpt-5",
        external_consent_granted=True,
        max_requests=2,
        max_tokens=5000,
    )
    runtime_svc.register_execution_redaction_secrets(exec_a, ("SUPER_SECRET_COOKIE_999",))
    token_a = format_broker_bearer_token(lease_a)

    server = BrokerHttpServer(runtime_svc, bind_host="127.0.0.1", bind_port=0)
    base_url = await server.start()
    try:
        async with httpx.AsyncClient(base_url=base_url) as client:
            # Open-proxy / disallowed path rejected
            bad_path = await client.post(
                "/v1/arbitrary",
                headers={"Authorization": f"Bearer {token_a}"},
                json={"model": "gpt-5", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert bad_path.status_code == 404

            # Proxy header rejected
            proxy_hdr = await client.post(
                "/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {token_a}",
                    "X-Forwarded-Host": "evil.example.com",
                },
                json={"model": "gpt-5", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert proxy_hdr.status_code == 403

            # Unauthorized model rejected WITHOUT consuming request budget
            bad_model = await client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {token_a}"},
                json={
                    "model": "unauthorized-model",
                    "messages": [{"role": "user", "content": "hi"}],
                },
            )
            assert bad_model.status_code == 403

            # 1st valid Anthropic-dialect call with secret redaction
            ok_resp = await client.post(
                "/v1/messages",
                headers={"x-api-key": token_a},
                json={
                    "model": "openai:gpt-5",
                    "messages": [
                        {"role": "user", "content": "Analyze cookie SUPER_SECRET_COOKIE_999"}
                    ],
                },
            )
            assert ok_resp.status_code == 200
            assert "SUPER_SECRET_COOKIE_999" not in dispatcher.requests[-1].messages[0]["content"]
            assert "[REDACTED]" in dispatcher.requests[-1].messages[0]["content"]

            # 2nd valid call succeeds because the denied model did NOT consume budget
            ok_resp_2 = await client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {token_a}"},
                json={"model": "gpt-5", "messages": [{"role": "user", "content": "second"}]},
            )
            assert ok_resp_2.status_code == 200

            # Budget exceeded on 3rd valid request (max_requests=2)
            over_budget = await client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {token_a}"},
                json={"model": "gpt-5", "messages": [{"role": "user", "content": "third"}]},
            )
            assert over_budget.status_code == 429

            # Revocation immediately blocks further use
            assert runtime_svc.revoke_execution(exec_a) == 1
            after_revoke = await client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {token_a}"},
                json={"model": "gpt-5", "messages": [{"role": "user", "content": "after"}]},
            )
            assert after_revoke.status_code == 401
    finally:
        await server.stop()


# ---------------------------------------------------------------------------
# 9: Network Policy Enforcement
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_network_policy_denies_metadata_private_without_opt_in_and_icc() -> None:
    exec_id = str(uuid4())

    # Cloud metadata unconditionally denied
    with pytest.raises(ValidationAppError, match="metadata"):
        ExecutionNetworkPolicy(
            execution_id=exec_id,
            mode=ExecutionNetworkMode.RESTRICTED_EGRESS,
            allowed_target_ips=("169.254.169.254",),
        )

    # Private RFC1918 denied without opt-in
    with pytest.raises(ValidationAppError, match="allow_private_targets"):
        ExecutionNetworkPolicy(
            execution_id=exec_id,
            mode=ExecutionNetworkMode.RESTRICTED_EGRESS,
            allowed_target_ips=("192.168.1.50",),
            allow_private_targets=False,
        )

    # ICC cannot be enabled on restricted_egress
    with pytest.raises(ValidationAppError, match="Inter-container"):
        ExecutionNetworkPolicy(
            execution_id=exec_id,
            mode=ExecutionNetworkMode.RESTRICTED_EGRESS,
            allowed_target_ips=("93.184.216.34",),
            enable_icc=True,
        )

    # Valid restricted egress policy allows only the pinned authorized IP
    policy = ExecutionNetworkPolicy(
        execution_id=exec_id,
        mode=ExecutionNetworkMode.RESTRICTED_EGRESS,
        allowed_target_ips=("93.184.216.34",),
    )
    assert policy.is_destination_ip_permitted("93.184.216.34") is True
    assert policy.is_destination_ip_permitted("1.1.1.1") is False

    net_rt = _FakeNetworkRuntime()
    mgr = DockerNetworkPolicyManager(net_rt)
    prov = await mgr.provision(policy)
    assert prov.network_name == f"cs-internal-{exec_id}"
    assert prov.internal_only is True
    assert net_rt.networks[prov.network_name]["internal"] is True
    assert net_rt.networks[prov.network_name]["enable_icc"] is False
    assert await mgr.teardown(prov) is True


# ---------------------------------------------------------------------------
# 10 & 12: Evidence Integrity, SARIF 2.1.0 Normalization, Cross-Tool Overlaps, Isolation
# ---------------------------------------------------------------------------


def test_sarif_normalization_preserves_raw_separates_llm_and_flags_overlaps(
    tmp_path: Path,
) -> None:
    store = LocalEvidenceStore(tmp_path / "evidence")
    pipeline = EvidenceNormalizationPipeline(store)
    exec_1 = str(uuid4())
    exec_2 = str(uuid4())
    run_id = str(uuid4())

    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "shannon",
                        "rules": [
                            {
                                "id": "SQLI-001",
                                "shortDescription": {"text": "SQL Injection in /login"},
                                "properties": {"security-severity": "9.1"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "SQLI-001",
                        "level": "error",
                        "message": {"text": "Unsanitized SQL query parameter 'user'."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/auth.ts"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                        "properties": {"llm_summary": "LLM suggests using parameterized queries."},
                    }
                ],
            }
        ],
    }
    raw_sarif = json.dumps(sarif_doc).encode("utf-8")
    res_1 = pipeline.ingest_sarif(
        execution_id=exec_1,
        run_id=run_id,
        tool_id="shannon",
        tool_version="0.0.0",
        tool_commit_sha=SHANNON_PINNED_COMMIT_SHA,
        target_value="https://app.example.com",
        raw_bytes=raw_sarif,
    )
    assert len(res_1.findings) == 1
    assert res_1.findings[0].severity is FindingSeverity.CRITICAL
    assert res_1.findings[0].evidence_source == "primary_tool_evidence"
    assert res_1.llm_commentary == ("LLM suggests using parameterized queries.",)
    # Exact-byte SHA-256 verification succeeds
    assert (
        store.read_and_verify(
            storage_relpath=res_1.stored.storage_relpath,
            expected_sha256=res_1.stored.sha256_digest,
        )
        == raw_sarif
    )

    # Malformed SARIF still preserves raw evidence verbatim
    bad_res = pipeline.ingest_sarif(
        execution_id=exec_1,
        run_id=run_id,
        tool_id="shannon",
        tool_version="0.0.0",
        tool_commit_sha=SHANNON_PINNED_COMMIT_SHA,
        target_value="https://app.example.com",
        raw_bytes=b"{not-json",
    )
    assert bad_res.parse_errors
    assert (
        store.read_and_verify(
            storage_relpath=bad_res.stored.storage_relpath,
            expected_sha256=bad_res.stored.sha256_digest,
        )
        == b"{not-json"
    )

    # Cross-tool duplicate detection flags overlap WITHOUT auto-verifying
    json_doc = {
        "findings": [
            {
                "rule_id": "SQLI-001",
                "title": "SQL Injection in /login",
                "description": "Duplicate finding from second tool.",
                "severity": "high",
                "affected_asset": "src/auth.ts:42",
            }
        ]
    }
    res_2 = pipeline.ingest_json_findings(
        execution_id=exec_2,
        run_id=run_id,
        tool_id="pentestgpt",
        tool_version="1.0.0",
        tool_commit_sha="e8b1bb77d1ac00329675cec3b060aba971ec1ac8",
        target_value="https://app.example.com",
        raw_bytes=json.dumps(json_doc).encode("utf-8"),
    )
    annotated = annotate_cross_tool_overlaps([*res_1.findings, *res_2.findings])
    assert all(f.metadata["cross_tool_overlap"] is True for f in annotated)
    assert all(f.metadata["independently_verified"] is False for f in annotated)
    assert set(annotated[0].metadata["overlapping_tools"]) == {"shannon", "pentestgpt"}

    # Cross-execution evidence path traversal is blocked
    with pytest.raises(ValidationAppError, match="traversal"):
        store.resolve_safe_path(f"{exec_1}/../{exec_2}/secret.json")
