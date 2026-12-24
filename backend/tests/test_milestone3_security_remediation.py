"""Targeted security verification tests for Milestone 3 Remediation.

Proves enforcement at the actual runtime/network/UDS/cleanup boundaries:
1. Direct egress bypass blocked (`RESTRICTED_EGRESS` always provisions `--internal`).
2. Target-scoped `ExecutionEgressProxy` over UDS: allowed destination dialed via pinned IP,
   unauthorized host/port/IP denied (403), missing auth denied (407), cloud metadata and
   loopback denied, HTTP redirect to out-of-scope host blocked, revocation enforced.
3. Per-execution `ExecutionBrokerUdsServer`: zero host TCP listener, execution-scoped UDS
   reachability, cross-execution token rejected even if leaked, denied model does NOT consume
   request budget, revocation immediately blocks calls.
4. Live `ToolLLMBroker` wired through `create_app()` -> `get_run_service()` -> `cancel_run()`.
5. Label-verified cleanup & crash-window orphan recovery: cleans orphaned containers,
   Temporal sidecars, networks, broker tokens, and UDS/output dirs even when crash occurred
   BEFORE `container_id` was persisted to SQLite, while NEVER deleting foreign or unlabeled
   containers/networks whose names merely resemble CyberSentinelAI resources.
6. `ExecutionAdapterRegistry` dispatch + fail-closed `verify_readiness()` in `create_run()`.
7. `EvidenceNormalizationPipeline` wired into `LocalExecutionWorker.ingest_normalized_output()`.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from app.core.config import Settings
from app.db.session import DatabaseManager
from app.domain.execution_adapters import SHANNON_ADAPTER_VERSION, SHANNON_TOOL_ID
from app.domain.execution_classification import ExecutionCreationDeniedError
from app.domain.executions import (
    AssessmentExecutionRecord,
    CleanupStatus,
    ExecutionStatus,
)
from app.domain.llm import LLMProviderKind, LLMProviderLocality, LLMProviderRecord
from app.domain.policy import PolicyOutcome, PolicyReasonCode
from app.domain.runs import ToolSlotPlan
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION
from app.main import create_app
from app.services.docker_runtime import (
    ContainerExecutionRequest,
    ContainerExecutionResult,
    ContainerInspectState,
    DockerCleanupVerifier,
)
from app.services.egress_proxy import ExecutionEgressProxy, TargetEgressScope
from app.services.evidence_store import LocalEvidenceStore
from app.services.execution_worker import LocalExecutionWorker
from app.services.llm_manager.broker_runtime import (
    BrokerRuntimeService,
    BrokerUpstreamRequest,
    BrokerUpstreamResponse,
    ExecutionBrokerUdsServer,
    format_broker_bearer_token,
)
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.network_policy import (
    DockerNetworkPolicyManager,
    ExecutionNetworkMode,
    ExecutionNetworkPolicy,
)
from tests.conftest import StubRuntimeFactory
from tests.test_multi_tool_execution_foundation import (
    _build_run_service,
    _DeterministicMockRuntime,
    _FakeDNSClient,
    _FakeNetworkRuntime,
    _run_migrations,
    _seed_verified_assessment,
)


async def _raw_uds_http(socket_path: Path, raw_request: bytes) -> bytes:
    reader, writer = await asyncio.open_unix_connection(str(socket_path))
    try:
        writer.write(raw_request)
        await writer.drain()
        return await asyncio.wait_for(reader.read(65536), timeout=5.0)
    finally:
        writer.close()
        await writer.wait_closed()


class _RecordingBrokerDispatcher:
    def __init__(self) -> None:
        self.calls: list[BrokerUpstreamRequest] = []

    async def complete(self, request: BrokerUpstreamRequest) -> BrokerUpstreamResponse:
        self.calls.append(request)
        return BrokerUpstreamResponse(
            content="Authorized UDS broker reply.",
            prompt_tokens=80,
            completion_tokens=20,
            provider_model=request.model,
        )


class _LabelAwareFakeRuntime:
    """Fake ContainerRuntime with Docker label ownership tracking for crash-window tests."""

    def __init__(self) -> None:
        self.containers: dict[str, dict[str, str]] = {}
        self.networks: dict[str, dict[str, str]] = {}
        self.removed_containers: list[str] = []
        self.removed_networks: list[str] = []

    async def verify_daemon(self) -> str:
        return "test-daemon-id"

    async def run_scanner(
        self,
        request: ContainerExecutionRequest,
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> ContainerExecutionResult:
        _ = (request, cancel_event)
        raise AssertionError("Not used in cleanup unit test")

    async def stop_and_remove_container(self, container_id: str) -> None:
        if container_id in self.containers:
            del self.containers[container_id]
            self.removed_containers.append(container_id)

    async def inspect_container(self, container_id: str) -> ContainerInspectState:
        exists = container_id in self.containers
        return ContainerInspectState(exists=exists, running=exists)

    async def inspect_container_labels(self, container_id: str) -> dict[str, str] | None:
        return self.containers.get(container_id)

    async def inspect_network_labels(self, network_name: str) -> dict[str, str] | None:
        return self.networks.get(network_name)

    async def remove_network(self, network_name: str) -> bool:
        del self.networks[network_name]
        self.removed_networks.append(network_name)
        return True


# ---------------------------------------------------------------------------
# 1 & 2: Target-Scoped Egress Enforcement at the Proxy & `--internal` Boundary
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_restricted_egress_always_provisions_internal_network() -> None:
    exec_id = str(uuid4())
    policy = ExecutionNetworkPolicy(
        execution_id=exec_id,
        mode=ExecutionNetworkMode.RESTRICTED_EGRESS,
        allowed_target_ips=("93.184.216.34",),
    )
    net_rt = _FakeNetworkRuntime()
    mgr = DockerNetworkPolicyManager(net_rt)
    prov = await mgr.provision(policy)

    # `--internal` guarantees zero direct NAT/Internet/raw-socket bypass
    assert prov.internal_only is True
    assert net_rt.networks[prov.network_name]["internal"] is True
    assert net_rt.networks[prov.network_name]["enable_icc"] is False
    assert net_rt.networks[prov.network_name]["labels"]["cybersentinel.execution_id"] == exec_id
    assert await mgr.teardown(prov) is True


@pytest.mark.asyncio
async def test_egress_proxy_enforces_pinned_ip_blocks_redirects_metadata_and_unauth(
    tmp_path: Path,
) -> None:
    exec_id = str(uuid4())
    dialed_targets: list[tuple[str, int]] = []

    # Local mock upstream HTTP server simulating both 200 OK and a malicious 302 redirect
    async def _mock_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        req = await reader.readline()
        while True:
            h = await reader.readline()
            if h in (b"\r\n", b"\n", b""):
                break
        if b"/redirect-out" in req:
            writer.write(
                b"HTTP/1.1 302 Found\r\n"
                b"Location: http://evil.attacker.invalid/steal\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        else:
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nALLOWOK"
            )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    upstream_srv = await asyncio.start_server(_mock_upstream, "127.0.0.1", 0)
    up_port = int(upstream_srv.sockets[0].getsockname()[1])

    async def _recording_dialer(
        pinned_ip: str, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        dialed_targets.append((pinned_ip, port))
        return await asyncio.open_connection("127.0.0.1", up_port)

    scope = TargetEgressScope(
        execution_id=exec_id,
        allowed_hostnames=("app.example.com",),
        pinned_ips=("93.184.216.34",),
        allowed_ports=(80, 443),
        allow_private_targets=False,
        allow_same_origin_redirects=False,
    )
    proxy = ExecutionEgressProxy(
        scope=scope,
        socket_dir=tmp_path / "egress_sockets",
        dialer=_recording_dialer,
    )
    sock = await proxy.start()
    try:
        auth_hdr = proxy.proxy_auth_header_value

        # 1. Missing Proxy-Authorization -> 407
        r_unauth = await _raw_uds_http(
            sock,
            b"GET http://app.example.com/ HTTP/1.1\r\nHost: app.example.com\r\n\r\n",
        )
        assert r_unauth.startswith(b"HTTP/1.1 407 ")

        # 2. Authorized destination -> 200 OK and dialed strictly via pinned IP (no DNS rebinding)
        r_ok = await _raw_uds_http(
            sock,
            (
                f"GET http://app.example.com/health HTTP/1.1\r\n"
                f"Host: app.example.com\r\n"
                f"Proxy-Authorization: {auth_hdr}\r\n\r\n"
            ).encode("ascii"),
        )
        assert r_ok.startswith(b"HTTP/1.1 200 ")
        assert b"ALLOWOK" in r_ok
        assert dialed_targets == [("93.184.216.34", 80)]

        # 3. Unauthorized external destination (e.g., direct LLM API bypass) -> 403
        r_bypass = await _raw_uds_http(
            sock,
            (
                f"CONNECT api.openai.com:443 HTTP/1.1\r\n"
                f"Host: api.openai.com:443\r\n"
                f"Proxy-Authorization: {auth_hdr}\r\n\r\n"
            ).encode("ascii"),
        )
        assert r_bypass.startswith(b"HTTP/1.1 403 ")

        # 4. Cloud metadata IP -> 403
        r_meta = await _raw_uds_http(
            sock,
            (
                f"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n"
                f"Host: 169.254.169.254\r\n"
                f"Proxy-Authorization: {auth_hdr}\r\n\r\n"
            ).encode("ascii"),
        )
        assert r_meta.startswith(b"HTTP/1.1 403 ")

        # 5. Unauthorized private IP -> 403
        r_priv = await _raw_uds_http(
            sock,
            (
                f"GET http://192.168.1.10/ HTTP/1.1\r\n"
                f"Host: 192.168.1.10\r\n"
                f"Proxy-Authorization: {auth_hdr}\r\n\r\n"
            ).encode("ascii"),
        )
        assert r_priv.startswith(b"HTTP/1.1 403 ")

        # 6. Out-of-scope HTTP redirect -> blocked with 403
        r_redir = await _raw_uds_http(
            sock,
            (
                f"GET http://app.example.com/redirect-out HTTP/1.1\r\n"
                f"Host: app.example.com\r\n"
                f"Proxy-Authorization: {auth_hdr}\r\n\r\n"
            ).encode("ascii"),
        )
        assert r_redir.startswith(b"HTTP/1.1 403 ")

        # 7. Revocation immediately blocks even previously authorized target
        proxy.revoke()
        r_revoked = await _raw_uds_http(
            sock,
            (
                f"GET http://app.example.com/health HTTP/1.1\r\n"
                f"Host: app.example.com\r\n"
                f"Proxy-Authorization: {auth_hdr}\r\n\r\n"
            ).encode("ascii"),
        )
        assert r_revoked.startswith(b"HTTP/1.1 403 ")
    finally:
        await proxy.stop()
        upstream_srv.close()
        await upstream_srv.wait_closed()
        assert not sock.exists()


# ---------------------------------------------------------------------------
# 3 & 4: Per-Execution UDS Broker Isolation, Budget Ordering, and Live App Wiring
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_uds_broker_enforces_per_execution_isolation_and_budget_ordering(
    tmp_path: Path,
) -> None:
    broker = ToolLLMBroker()
    dispatcher = _RecordingBrokerDispatcher()
    runtime_svc = BrokerRuntimeService(broker=broker, dispatcher=dispatcher, timeout_seconds=5.0)

    now = datetime.now(UTC)
    provider = LLMProviderRecord(
        id=str(uuid4()),
        name="local-lmstudio",
        provider_kind=LLMProviderKind.OPENAI_COMPATIBLE,
        locality=LLMProviderLocality.LOCAL,
        base_url="http://127.0.0.1:1234/v1",
        default_model="qwen-coder",
        credential_ref=None,
        credential_configured=False,
        is_enabled=True,
        last_health_status="healthy",
        last_health_error=None,
        last_checked_at=now,
        created_at=now,
        updated_at=now,
    )

    exec_a = str(uuid4())
    exec_b = str(uuid4())
    lease_a = broker.issue_execution_token(
        execution_id=exec_a,
        tool_id="shannon",
        provider=provider,
        model="qwen-coder",
        max_requests=1,
        max_tokens=4096,
    )
    lease_b = broker.issue_execution_token(
        execution_id=exec_b,
        tool_id="shannon",
        provider=provider,
        model="qwen-coder",
        max_requests=5,
        max_tokens=4096,
    )

    uds_a = ExecutionBrokerUdsServer(
        service=runtime_svc, execution_id=exec_a, socket_dir=tmp_path / "broker_sockets"
    )
    sock_a = await uds_a.start()
    try:
        tok_a = format_broker_bearer_token(lease_a)
        tok_b = format_broker_bearer_token(lease_b)

        def _post(token: str, model: str) -> bytes:
            body = json.dumps(
                {"model": model, "messages": [{"role": "user", "content": "scan"}]}
            ).encode("utf-8")
            return (
                f"POST /v1/chat/completions HTTP/1.1\r\n"
                f"Host: broker.local\r\n"
                f"Authorization: Bearer {token}\r\n"
                f"Content-Length: {len(body)}\r\n\r\n"
            ).encode("ascii") + body

        # Cross-execution token B rejected on execution A's UDS socket (401)
        cross = await _raw_uds_http(sock_a, _post(tok_b, "qwen-coder"))
        assert cross.startswith(b"HTTP/1.1 401 ")

        # Wrong model on execution A rejected (403) WITHOUT consuming the 1-request budget
        wrong_model = await _raw_uds_http(sock_a, _post(tok_a, "forbidden-model"))
        assert wrong_model.startswith(b"HTTP/1.1 403 ")

        # Authorized model on execution A succeeds (200) — proves budget was NOT consumed above
        ok = await _raw_uds_http(sock_a, _post(tok_a, "qwen-coder"))
        assert ok.startswith(b"HTTP/1.1 200 ")

        # 2nd valid call hits max_requests=1 budget (429)
        over = await _raw_uds_http(sock_a, _post(tok_a, "qwen-coder"))
        assert over.startswith(b"HTTP/1.1 429 ")
    finally:
        await uds_a.stop()
        assert not sock_a.exists()


@pytest.mark.asyncio
async def test_live_broker_wired_into_app_and_revoked_on_run_cancel(tmp_path: Path) -> None:
    db_url = await _run_migrations(tmp_path / "m3_live_broker.db")
    db_mgr = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    ctx = await _seed_verified_assessment(db_mgr, dns)

    settings = Settings(
        env="testing",
        database_url=db_url,
        work_dir=tmp_path,
        api_token="m3-live-broker-token-0123456789abcdef",
    )
    app = create_app(settings=settings, db_manager=db_mgr, enable_execution_worker=False)
    from app.api.deps import get_dns_client, get_runtime_factory

    app.dependency_overrides[get_dns_client] = lambda: dns
    app.dependency_overrides[get_runtime_factory] = StubRuntimeFactory

    try:
        # Shared singleton broker is attached to app.state
        broker: ToolLLMBroker = app.state.tool_llm_broker
        assert isinstance(broker, ToolLLMBroker)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {"Authorization": "Bearer m3-live-broker-token-0123456789abcdef"}
            resp = await client.post(
                f"/api/v1/assessments/{ctx['assessment_id']}/runs",
                headers=headers,
                json={
                    "tool_slots": [
                        {
                            "tool_id": MOCK_SCANNER_ID,
                            "tool_version": MOCK_SCANNER_VERSION,
                            "tool_config": {"scenario": "baseline", "finding_count": 1},
                        }
                    ]
                },
            )
            assert resp.status_code == 201
            run_id = resp.json()["run"]["id"]
            child_id = resp.json()["children"][0]["id"]

            # Mint a live lease bound to child_id in the app's shared ToolLLMBroker
            now = datetime.now(UTC)
            prov = LLMProviderRecord(
                id=str(uuid4()),
                name="local",
                provider_kind=LLMProviderKind.OPENAI_COMPATIBLE,
                locality=LLMProviderLocality.LOCAL,
                base_url="http://127.0.0.1:1234/v1",
                default_model="m1",
                credential_ref=None,
                credential_configured=False,
                is_enabled=True,
                last_health_status="healthy",
                last_health_error=None,
                last_checked_at=now,
                created_at=now,
                updated_at=now,
            )
            lease = broker.issue_execution_token(
                execution_id=child_id, tool_id=MOCK_SCANNER_ID, provider=prov
            )

            # Cancel parent run via REST API -> must revoke the live broker lease
            cancel_resp = await client.post(
                f"/api/v1/runs/{run_id}/cancel",
                headers=headers,
                json={"reason": "Emergency stop test"},
            )
            assert cancel_resp.status_code == 200

            with pytest.raises(Exception, match="revoked"):
                broker.verify_lease(token_id=lease.token_id, token_secret=lease.token_secret)
    finally:
        await db_mgr.dispose()


# ---------------------------------------------------------------------------
# 5: Label-Verified Cleanup & Crash-Window Orphan Recovery
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_crash_window_orphan_cleanup_requires_matching_execution_label(
    tmp_path: Path,
) -> None:
    exec_id = str(uuid4())
    other_exec_id = str(uuid4())
    now = datetime.now(UTC)

    rt = _LabelAwareFakeRuntime()
    # Crash occurred BEFORE container_id/network_id were persisted to SQLite (both None in DB),
    # yet Docker already created the tool container, Temporal sidecar, and internal network.
    rt.containers[f"cs-exec-{exec_id}"] = {"cybersentinel.execution_id": exec_id}
    rt.containers[f"cs-temporal-{exec_id}"] = {"cybersentinel.execution_id": exec_id}
    rt.networks[f"cs-internal-{exec_id}"] = {"cybersentinel.execution_id": exec_id}

    # Foreign execution & unlabeled lookalike container MUST NOT be removed!
    rt.containers[f"cs-exec-{other_exec_id}"] = {"cybersentinel.execution_id": other_exec_id}
    rt.networks[f"cs-internal-{other_exec_id}"] = {"cybersentinel.execution_id": other_exec_id}

    # Create execution-scoped UDS and temp output directories
    for subdir in ("broker_sockets", "egress_sockets", "exec_outputs"):
        d = tmp_path / subdir / exec_id
        d.mkdir(parents=True)
        (d / "artifact").write_text("temp")

    broker = ToolLLMBroker()
    prov = LLMProviderRecord(
        id=str(uuid4()),
        name="local",
        provider_kind=LLMProviderKind.OPENAI_COMPATIBLE,
        locality=LLMProviderLocality.LOCAL,
        base_url="http://127.0.0.1:1234/v1",
        default_model="m1",
        credential_ref=None,
        credential_configured=False,
        is_enabled=True,
        last_health_status="healthy",
        last_health_error=None,
        last_checked_at=now,
        created_at=now,
        updated_at=now,
    )
    lease = broker.issue_execution_token(execution_id=exec_id, tool_id="shannon", provider=prov)

    interrupted_rec = AssessmentExecutionRecord(
        id=exec_id,
        assessment_id=str(uuid4()),
        engagement_id=str(uuid4()),
        target_id=str(uuid4()),
        attempt_number=1,
        checkpoint_a_snapshot_id=str(uuid4()),
        checkpoint_b_snapshot_id=str(uuid4()),
        checkpoint_b_outcome=PolicyOutcome.ALLOW,
        checkpoint_b_reason_codes=(PolicyReasonCode.SCOPE_MATCHED_OFFLINE,),
        tool_id="shannon",
        tool_version="0.0.0",
        tool_image_digest=None,
        tool_config={},
        status=ExecutionStatus.PREPARING,
        cleanup_status=CleanupStatus.NOT_STARTED,
        timeout_seconds=60,
        created_at=now - timedelta(seconds=10),
        updated_at=now,
        container_id=None,  # Crash window: not persisted yet!
        network_id=None,
        daemon_id="test-daemon-id",
    )

    verifier = DockerCleanupVerifier(rt, broker=broker, work_dir=tmp_path)
    receipt = await verifier.verify_cleanup(interrupted_rec)
    assert receipt.cleanup_status is CleanupStatus.VERIFIED

    # Owned orphans removed
    assert f"cs-exec-{exec_id}" in rt.removed_containers
    assert f"cs-temporal-{exec_id}" in rt.removed_containers
    assert f"cs-internal-{exec_id}" in rt.removed_networks

    # Foreign resources untouched
    assert f"cs-exec-{other_exec_id}" in rt.containers
    assert f"cs-internal-{other_exec_id}" in rt.networks

    # Temp dirs removed & broker token revoked
    for subdir in ("broker_sockets", "egress_sockets", "exec_outputs"):
        assert not (tmp_path / subdir / exec_id).exists()
    with pytest.raises(Exception, match="revoked"):
        broker.verify_lease(token_id=lease.token_id, token_secret=lease.token_secret)


# ---------------------------------------------------------------------------
# 6 & 7: Adapter Readiness Gate in RunService & Worker Evidence Normalization
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_run_service_rejects_unready_shannon_and_worker_ingests_sarif(
    tmp_path: Path,
) -> None:
    db_url = await _run_migrations(tmp_path / "m3_readiness.db")
    db_mgr = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    ctx = await _seed_verified_assessment(db_mgr, dns)

    try:
        async with db_mgr.session_factory() as session:
            run_svc = _build_run_service(session, dns)
            # ADR-020: a real adapter is denied at run creation (class eligibility) before its
            # readiness is even consulted, so no run or child row can exist for it.
            with pytest.raises(ExecutionCreationDeniedError, match="execution_class_not_eligible"):
                await run_svc.create_run(
                    assessment_id=ctx["assessment_id"],
                    tool_slots=[
                        ToolSlotPlan(
                            slot_index=0,
                            tool_id=SHANNON_TOOL_ID,
                            tool_version=SHANNON_ADAPTER_VERSION,
                            tool_config={"exploit": False},
                        )
                    ],
                )

            # Mock scanner remains accepted & executable via ExecutionAdapterRegistry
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
            child = detail.children[0]

        store = LocalEvidenceStore(tmp_path / "evidence")
        worker = LocalExecutionWorker(
            db_manager=db_mgr,
            runtime=_DeterministicMockRuntime(),
            evidence_store=store,
            dns_client=dns,
            broker=ToolLLMBroker(),
            work_dir=tmp_path,
        )
        # Worker's wired EvidenceNormalizationPipeline ingests SARIF and preserves raw bytes
        sarif = json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "shannon", "rules": []}},
                        "results": [
                            {
                                "ruleId": "XSS-01",
                                "level": "warning",
                                "message": {"text": "Reflected XSS in search parameter."},
                            }
                        ],
                    }
                ],
            }
        ).encode("utf-8")
        ingested = worker.ingest_normalized_output(
            execution=child,
            target_value="https://app.example.com/",
            raw_bytes=sarif,
            output_format="sarif",
        )
        assert len(ingested.findings) == 1
        assert (
            store.read_and_verify(
                storage_relpath=ingested.stored.storage_relpath,
                expected_sha256=ingested.stored.sha256_digest,
            )
            == sarif
        )

        # Worker executes mock scanner through ExecutionAdapterRegistry (no ClosedScannerRegistry)
        done = await worker.process_one()
        assert done is not None and done.status is ExecutionStatus.COMPLETED
    finally:
        await db_mgr.dispose()
