"""Milestone 3 Final Integration Readiness tests.

Covers:
1. End-to-end `uds_loopback_shim.py` + `ExecutionUdsTransportManager` (broker & egress UDS,
   cross-execution rejection, revocation, symlink/world-writable fail-closed, non-loopback refusal).
2. Real Docker-backed label-verified cleanup & crash-window orphan recovery (runs live against
   the local Docker daemon when `/var/run/docker.sock` is accessible, using first-party
   `cybersentinel/mock-scanner:1.0.0` only — zero untrusted repository builds).
3. End-to-end mock-adapter worker -> raw evidence + SHA-256 + normalized finding persistence
   and SARIF/JSON provenance + overlap separation.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import shutil
import subprocess
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import httpx
import pytest

from app.core.exceptions import ValidationAppError
from app.db.session import DatabaseManager
from app.domain.executions import AssessmentExecutionRecord, CleanupStatus, ExecutionStatus
from app.domain.llm import LLMProviderKind, LLMProviderLocality, LLMProviderRecord
from app.domain.policy import PolicyOutcome, PolicyReasonCode
from app.domain.runs import ToolSlotPlan
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION
from app.repositories.finding_repository import (
    SQLAlchemyEvidenceRepository,
    SQLAlchemyFindingRepository,
)
from app.services.docker_endpoint import rootful_endpoint
from app.services.docker_runtime import DockerCleanupVerifier, DockerCliRuntime
from app.services.egress_proxy import TargetEgressScope
from app.services.evidence_normalizer import annotate_cross_tool_overlaps
from app.services.evidence_store import LocalEvidenceStore
from app.services.execution_worker import LocalExecutionWorker
from app.services.llm_manager.broker_runtime import (
    BrokerRuntimeService,
    BrokerUpstreamRequest,
    BrokerUpstreamResponse,
    format_broker_bearer_token,
)
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.uds_transport import (
    SHIM_TEMPLATE_PATH,
    ExecutionUdsTransportManager,
    validate_host_uds_socket_for_execution,
)
from tests.test_multi_tool_execution_foundation import (
    _build_run_service,
    _DeterministicMockRuntime,
    _FakeDNSClient,
    _run_migrations,
    _seed_verified_assessment,
)


def _load_shim_module():
    spec = importlib.util.spec_from_file_location("uds_loopback_shim", SHIM_TEMPLATE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _docker_available() -> bool:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False
    try:
        res = subprocess.run(  # noqa: S603
            [docker_bin, "image", "inspect", "cybersentinel/mock-scanner:1.0.0"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


async def _exec_docker(*args: str) -> tuple[int, str]:
    """Run against the rootful daemon, the one `DockerCliRuntime()` cleans up."""
    endpoint = rootful_endpoint()
    proc = await asyncio.create_subprocess_exec(
        *endpoint.command(*args),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=endpoint.env(),
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=15.0)
    except BaseException:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        raise
    return proc.returncode or 0, stdout.decode()


async def _run_docker(*args: str, check: bool = False) -> int:
    rc, _ = await _exec_docker(*args)
    if check and rc != 0:
        raise RuntimeError(f"docker {' '.join(args)} exited with {rc}")
    return rc


async def _owned_ids(kind: str, execution_id: str) -> list[str]:
    """IDs of containers or networks carrying exactly this execution's ownership label."""
    listing = ["ps", "-a"] if kind == "container" else ["network", "ls"]
    label = f"label=cybersentinel.execution_id={execution_id}"
    rc, out = await _exec_docker(*listing, "-q", "--no-trunc", "--filter", label)
    if rc != 0:
        raise RuntimeError(f"Cannot list test-owned {kind}s; cleanup is unverified.")
    return out.split()


@asynccontextmanager
async def _removing_owned_resources(*execution_ids: str) -> AsyncIterator[None]:
    """Remove whatever these freshly generated IDs labelled, however far setup got.

    Selection is by label, never by name, so a resource that merely shares a name
    survives. Containers go first because they hold the networks open.
    """
    try:
        yield
    finally:
        for execution_id in execution_ids:
            for container_id in await _owned_ids("container", execution_id):
                # One hung removal must not skip the rest; the re-listing below reports it.
                with suppress(TimeoutError):
                    await _exec_docker("rm", "-f", container_id)
        leftovers: list[str] = []
        for execution_id in execution_ids:
            for network_id in await _owned_ids("network", execution_id):
                with suppress(TimeoutError):
                    await _exec_docker("network", "rm", network_id)
            leftovers += await _owned_ids("container", execution_id)
            leftovers += await _owned_ids("network", execution_id)
        if leftovers:
            raise RuntimeError(f"Test-owned Docker resources remain: {leftovers}")


class _StubBrokerDispatcher:
    async def complete(self, request: BrokerUpstreamRequest) -> BrokerUpstreamResponse:
        return BrokerUpstreamResponse(
            content=f"Broker reply for {request.execution_id}",
            prompt_tokens=64,
            completion_tokens=16,
            provider_model=request.model,
        )


# ---------------------------------------------------------------------------
# 1: End-to-End Loopback-to-UDS Shim + ExecutionUdsTransportManager
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_uds_loopback_shim_end_to_end_isolation_revocation_and_permissions(
    tmp_path: Path,
) -> None:
    shim = _load_shim_module()
    exec_a = str(uuid4())
    exec_b = str(uuid4())
    now = datetime.now(UTC)

    # Mock upstream target HTTP server
    async def _target_server(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readline()
        while True:
            h = await reader.readline()
            if h in (b"\r\n", b"\n", b""):
                break
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nTARGET_OK")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    target_srv = await asyncio.start_server(_target_server, "127.0.0.1", 0)
    target_port = int(target_srv.sockets[0].getsockname()[1])
    dialed: list[tuple[str, int]] = []

    async def _pinned_dialer(
        pinned_ip: str, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        dialed.append((pinned_ip, port))
        return await asyncio.open_connection("127.0.0.1", target_port)

    broker = ToolLLMBroker()
    provider = LLMProviderRecord(
        id=str(uuid4()),
        name="local-llm",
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
    lease_a = broker.issue_execution_token(
        execution_id=exec_a, tool_id="shannon", provider=provider, model="qwen-coder"
    )
    lease_b = broker.issue_execution_token(
        execution_id=exec_b, tool_id="shannon", provider=provider, model="qwen-coder"
    )
    broker_svc = BrokerRuntimeService(broker=broker, dispatcher=_StubBrokerDispatcher())

    scope_a = TargetEgressScope(
        execution_id=exec_a,
        allowed_hostnames=("app.example.com",),
        pinned_ips=("93.184.216.34",),
        allowed_ports=(80, 443),
    )

    transport_mgr = ExecutionUdsTransportManager(work_dir=tmp_path)
    handle = await transport_mgr.start_for_execution(
        execution_id=exec_a,
        broker_service=broker_svc,
        egress_scope=scope_a,
        egress_dialer=_pinned_dialer,
    )
    assert handle.broker_socket_host is not None
    assert handle.egress_socket_host is not None
    assert len(handle.mounts) == 3  # broker.sock, egress.sock, uds_loopback_shim.py:ro

    # Non-loopback bind refused by shim
    with pytest.raises(ValueError, match="non-loopback"):
        shim.LoopbackToUdsForwarder(
            bind_host="0.0.0.0",  # noqa: S104
            bind_port=0,
            uds_path=handle.broker_socket_host,
        )

    # Cross-execution socket mount validation fails closed
    with pytest.raises(ValidationAppError, match="not scoped to this execution_id"):
        validate_host_uds_socket_for_execution(handle.broker_socket_host, execution_id=exec_b)

    # Symlinked socket fails closed in both validator and shim
    symlink_path = tmp_path / "evil.sock"
    symlink_path.symlink_to(handle.broker_socket_host)
    with pytest.raises(ValidationAppError, match="symlink"):
        validate_host_uds_socket_for_execution(symlink_path, execution_id=exec_a)
    with pytest.raises(PermissionError, match="symlink"):
        shim.validate_uds_socket(symlink_path)

    # Start loopback forwarders simulating in-container shim
    broker_fwd = shim.LoopbackToUdsForwarder(
        bind_host="127.0.0.1", bind_port=0, uds_path=handle.broker_socket_host
    )
    egress_fwd = shim.LoopbackToUdsForwarder(
        bind_host="127.0.0.1", bind_port=0, uds_path=handle.egress_socket_host
    )
    broker_port = await broker_fwd.start()
    egress_port = await egress_fwd.start()
    try:
        tok_a = format_broker_bearer_token(lease_a)
        tok_b = format_broker_bearer_token(lease_b)

        async with httpx.AsyncClient() as client:
            # 1. Valid execution A reaches its own broker via loopback shim
            ok_broker = await client.post(
                f"http://127.0.0.1:{broker_port}/v1/chat/completions",
                headers={"Authorization": f"Bearer {tok_a}"},
                json={"model": "qwen-coder", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert ok_broker.status_code == 200

            # 2. Execution B's token rejected on execution A's broker shim
            cross_broker = await client.post(
                f"http://127.0.0.1:{broker_port}/v1/chat/completions",
                headers={"Authorization": f"Bearer {tok_b}"},
                json={"model": "qwen-coder", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert cross_broker.status_code == 401

        # 3. Valid execution A reaches pinned target through loopback egress shim
        reader, writer = await asyncio.open_connection("127.0.0.1", egress_port)
        writer.write(
            (
                f"GET http://app.example.com/ HTTP/1.1\r\n"
                f"Host: app.example.com\r\n"
                f"Proxy-Authorization: {handle.egress_proxy_auth_header}\r\n\r\n"
            ).encode("ascii")
        )
        await writer.drain()
        egress_resp = await asyncio.wait_for(reader.read(4096), timeout=5.0)
        writer.close()
        await writer.wait_closed()
        assert egress_resp.startswith(b"HTTP/1.1 200 ")
        assert b"TARGET_OK" in egress_resp
        assert dialed == [("93.184.216.34", 80)]

        # 4. Revocation immediately blocks both broker and egress through the shim
        transport_mgr.revoke_execution(exec_a)
        async with httpx.AsyncClient() as client:
            revoked_broker = await client.post(
                f"http://127.0.0.1:{broker_port}/v1/chat/completions",
                headers={"Authorization": f"Bearer {tok_a}"},
                json={"model": "qwen-coder", "messages": [{"role": "user", "content": "hi"}]},
            )
            assert revoked_broker.status_code == 401

        reader2, writer2 = await asyncio.open_connection("127.0.0.1", egress_port)
        writer2.write(
            (
                f"GET http://app.example.com/ HTTP/1.1\r\n"
                f"Host: app.example.com\r\n"
                f"Proxy-Authorization: {handle.egress_proxy_auth_header}\r\n\r\n"
            ).encode("ascii")
        )
        await writer2.drain()
        revoked_egress = await asyncio.wait_for(reader2.read(4096), timeout=5.0)
        writer2.close()
        await writer2.wait_closed()
        assert revoked_egress.startswith(b"HTTP/1.1 403 ")

        # 5. World-writable socket fails closed in permission validator
        os.chmod(handle.broker_socket_host, 0o666)  # noqa: S103 - intentional negative test
        with pytest.raises(ValidationAppError, match="world-writable"):
            validate_host_uds_socket_for_execution(handle.broker_socket_host, execution_id=exec_a)
    finally:
        await broker_fwd.stop()
        await egress_fwd.stop()
        await transport_mgr.stop_for_execution(exec_a)
        target_srv.close()
        await target_srv.wait_closed()
        assert not handle.broker_socket_host.exists()
        assert not handle.egress_socket_host.exists()


# ---------------------------------------------------------------------------
# 2: Real Docker-Backed Label-Verified Cleanup & Crash-Window Recovery
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.skipif(
    not _docker_available(),
    reason="Docker daemon or cybersentinel/mock-scanner:1.0.0 not accessible in current sandbox.",
)
async def test_real_docker_crash_window_orphan_cleanup_and_label_protection(
    tmp_path: Path,
) -> None:
    exec_id = str(uuid4())
    foreign_id = str(uuid4())
    now = datetime.now(UTC)

    owned_exec_ctr = f"cs-exec-{exec_id}"
    owned_sidecar_ctr = f"cs-temporal-{exec_id}"
    owned_net = f"cs-internal-{exec_id}"
    foreign_ctr = f"cs-exec-{foreign_id}"

    async with _removing_owned_resources(exec_id, foreign_id):
        # Create real Docker resources simulating a crash BEFORE container_id/network_id DB write
        await _run_docker(
            "network",
            "create",
            "--driver",
            "bridge",
            "--internal",
            "--opt",
            "com.docker.network.bridge.enable_icc=false",
            "--label",
            f"cybersentinel.execution_id={exec_id}",
            owned_net,
            check=True,
        )
        for cname in (owned_exec_ctr, owned_sidecar_ctr):
            await _run_docker(
                "run",
                "-d",
                "--name",
                cname,
                "--network",
                owned_net,
                "--user",
                "65532:65532",
                "--read-only",
                "--cap-drop=ALL",
                "--label",
                f"cybersentinel.execution_id={exec_id}",
                "--entrypoint",
                "python3",
                "cybersentinel/mock-scanner:1.0.0",
                "-c",
                "import time; time.sleep(60)",
                check=True,
            )

        # Foreign lookalike container with different execution_id label MUST NOT be removed
        await _run_docker(
            "run",
            "-d",
            "--name",
            foreign_ctr,
            "--network",
            "none",
            "--user",
            "65532:65532",
            "--read-only",
            "--cap-drop=ALL",
            "--label",
            f"cybersentinel.execution_id={foreign_id}",
            "--entrypoint",
            "python3",
            "cybersentinel/mock-scanner:1.0.0",
            "-c",
            "import time; time.sleep(60)",
            check=True,
        )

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

        rec = AssessmentExecutionRecord(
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
            created_at=now - timedelta(seconds=5),
            updated_at=now,
            container_id=None,
            network_id=None,
            daemon_id=await DockerCliRuntime().verify_daemon(),
        )

        verifier = DockerCleanupVerifier(DockerCliRuntime(), broker=broker, work_dir=tmp_path)
        receipt = await verifier.verify_cleanup(rec)
        assert receipt.cleanup_status is CleanupStatus.VERIFIED

        # Owned Docker resources genuinely gone
        assert await _run_docker("inspect", owned_exec_ctr) != 0
        assert await _run_docker("inspect", owned_sidecar_ctr) != 0
        assert await _run_docker("network", "inspect", owned_net) != 0
        # Foreign container untouched
        assert await _run_docker("inspect", foreign_ctr) == 0
        # Broker token revoked
        with pytest.raises(Exception, match="revoked"):
            broker.verify_lease(token_id=lease.token_id, token_secret=lease.token_secret)


class _FakeDocker:
    """Label-aware stand-in for the Docker CLI. Fails at the Nth create, after creating."""

    def __init__(self, fail_at: int) -> None:
        self.fail_at = fail_at
        self.creates = 0
        # id -> (kind, ownership label). The bystander belongs to someone else.
        self.resources = {
            "bystander-ct": ("container", "cybersentinel.execution_id=someone-else"),
            "bystander-net": ("network", "cybersentinel.execution_id=someone-else"),
        }

    async def __call__(self, *args: str) -> tuple[int, str]:
        kind = "network" if args[0] == "network" else "container"
        if args[0] == "run" or args[:2] == ("network", "create"):
            self.creates += 1
            label = args[args.index("--label") + 1]
            self.resources[f"new-{self.creates}"] = (kind, label)
            if self.creates == self.fail_at:
                raise TimeoutError("simulated setup failure")
            return 0, ""
        if args[0] == "ps" or args[:2] == ("network", "ls"):
            wanted = args[-1].removeprefix("label=")
            return 0, "\n".join(k for k, v in self.resources.items() if v == (kind, wanted))
        if args[0] == "rm" or args[:2] == ("network", "rm"):
            del self.resources[args[-1]]
            return 0, ""
        raise AssertionError(f"unexpected docker call: {args}")


@pytest.mark.asyncio
async def test_hung_removal_does_not_skip_the_others(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = _FakeDocker(fail_at=0)
    owner = "cybersentinel.execution_id=mine"
    fake.resources |= {"stuck": ("container", owner), "next": ("container", owner)}

    async def _stuck(*args: str) -> tuple[int, str]:
        if args[-1] == "stuck":
            raise TimeoutError
        return await fake(*args)

    monkeypatch.setitem(globals(), "_exec_docker", _stuck)
    with pytest.raises(RuntimeError, match="remain: \\['stuck'\\]"):
        async with _removing_owned_resources("mine"):
            pass
    assert sorted(fake.resources) == ["bystander-ct", "bystander-net", "stuck"]


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_at", [1, 2, 3, 4])
async def test_crash_window_partial_setup_leaves_only_foreign_resources(
    fail_at: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = _FakeDocker(fail_at)
    monkeypatch.setitem(globals(), "_exec_docker", fake)

    with pytest.raises(TimeoutError, match="simulated setup failure"):
        await test_real_docker_crash_window_orphan_cleanup_and_label_protection(tmp_path)

    assert fake.creates == fail_at
    assert sorted(fake.resources) == ["bystander-ct", "bystander-net"]


# ---------------------------------------------------------------------------
# 3: End-to-End Mock Adapter Worker -> Raw Evidence SHA-256 + Normalized Findings
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_e2e_mock_adapter_worker_persists_raw_evidence_and_normalized_findings(
    tmp_path: Path,
) -> None:
    db_url = await _run_migrations(tmp_path / "m3_e2e_evidence.db")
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
                        tool_config={"scenario": "baseline", "finding_count": 2},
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
        completed = await worker.process_one()
        assert completed is not None and completed.status is ExecutionStatus.COMPLETED

        # Verify persisted raw artifact + SHA-256 + linked findings in DB
        async with db_mgr.session_factory() as session:
            ev_items, ev_total = await SQLAlchemyEvidenceRepository(session).list_by_execution(
                child.id, limit=20, offset=0
            )
            assert ev_total >= 1
            raw_artifact = next(
                e for e in ev_items if e.artifact_kind in ("stdout_raw", "structured_output")
            )
            raw_bytes = store.read_and_verify(
                storage_relpath=raw_artifact.storage_relpath,
                expected_sha256=raw_artifact.sha256_digest,
            )
            parsed_raw = json.loads(raw_bytes.decode("utf-8"))
            assert parsed_raw["scanner_id"] == MOCK_SCANNER_ID
            assert parsed_raw["simulated"] is True

            f_items, f_total = await SQLAlchemyFindingRepository(session).list_by_execution(
                child.id, limit=20, offset=0
            )
            assert f_total == 2
            assert all(f.evidence_id == raw_artifact.id for f in f_items)
            assert all(f.is_simulated is True for f in f_items)

        # Also verify worker's SARIF/JSON pipeline keeps LLM commentary separate & non-auto-verified
        ing_json = worker.ingest_normalized_output(
            execution=completed,
            target_value="https://app.example.com/",
            raw_bytes=json.dumps(
                {
                    "llm_commentary": "AI triage note: review header policy.",
                    "findings": [
                        {
                            "rule_id": "HDR-1",
                            "title": "Missing CSP Header",
                            "description": "Primary scanner observation.",
                            "severity": "low",
                            "affected_asset": "https://app.example.com/",
                        }
                    ],
                }
            ).encode("utf-8"),
            output_format="json",
            is_simulated=True,
        )
        assert ing_json.llm_commentary == ("AI triage note: review header policy.",)
        assert ing_json.findings[0].evidence_source == "primary_tool_evidence"
        annotated = annotate_cross_tool_overlaps(ing_json.findings)
        assert annotated[0].metadata["independently_verified"] is False
    finally:
        await db_mgr.dispose()
