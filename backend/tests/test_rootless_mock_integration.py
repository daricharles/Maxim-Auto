"""Milestone 4 Phase 3: the mock scanner through the real application on each daemon.

Containers only, all `--network none` or removed by the test that made them. No Docker
network is created, and no image is built or pulled.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import subprocess
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from alembic import command
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from app.api.deps import get_dns_client
from app.core.config import Settings
from app.db.session import DatabaseManager
from app.domain.runtime import RuntimeKind
from app.domain.scanners import (
    MOCK_SCANNER_ID,
    MOCK_SCANNER_VERSION,
    ClosedScannerRegistry,
)
from app.main import create_app
from app.services import docker_runtime, runtime_factory
from app.services.docker_endpoint import DockerEndpoint, rootful_endpoint, rootless_endpoint
from app.services.docker_runtime import (
    ContainerExecutionRequest,
    ContainerExecutionResult,
    DockerCliRuntime,
)
from app.services.execution_worker import LocalExecutionWorker
from app.services.launch_permission import LaunchPermissionService
from tests.conftest import AUTH_HEADERS, TEST_API_TOKEN
from tests.launch_helpers import permitted
from tests.test_multi_tool_execution_foundation import _FakeDNSClient, _seed_verified_assessment
from tests.test_scanning_engine import _alembic_config

_IMAGE = "cybersentinel/mock-scanner:1.0.0"
_ENDPOINTS = {
    RuntimeKind.ROOTFUL: rootful_endpoint(),
    RuntimeKind.ROOTLESS: rootless_endpoint(),
}


def _sync_docker(endpoint: DockerEndpoint, *args: str) -> tuple[int, str]:
    proc = subprocess.run(  # noqa: S603
        endpoint.command(*args), capture_output=True, env=endpoint.env(), timeout=30, check=False
    )
    return proc.returncode, proc.stdout.decode()


async def _docker(kind: RuntimeKind, *args: str) -> str:
    code, out = await asyncio.to_thread(_sync_docker, _ENDPOINTS[kind], *args)
    assert code == 0, f"docker {args} failed on {kind.value}"
    return out.strip()


def _ready(kind: RuntimeKind) -> bool:
    endpoint = _ENDPOINTS[kind]
    return endpoint.socket_path.is_socket() and (
        _sync_docker(endpoint, "image", "inspect", _IMAGE)[0] == 0
    )


@pytest.fixture(scope="module")
def both_daemons() -> None:
    """Ask the daemons only when a test is about to run, never at import or collection."""
    if not all(_ready(kind) for kind in RuntimeKind):
        pytest.skip("Needs both daemons with the mock image.")


pytestmark = pytest.mark.usefixtures("both_daemons")


async def _containers(kind: RuntimeKind, execution_id: str) -> list[str]:
    label = f"label=cybersentinel.execution_id={execution_id}"
    return (await _docker(kind, "ps", "-a", "-q", "--no-trunc", "--filter", label)).split()


@asynccontextmanager
async def _removing(*execution_ids: str) -> AsyncIterator[None]:
    """Remove containers carrying these test-generated labels, on both daemons."""
    try:
        yield
    finally:
        for kind in RuntimeKind:
            for execution_id in execution_ids:
                for container_id in await _containers(kind, execution_id):
                    await _docker(kind, "rm", "-f", container_id)


@pytest.fixture(autouse=True)
def _hostile_ambient_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOCKER_HOST", "tcp://127.0.0.1:1")
    monkeypatch.setenv("DOCKER_CONTEXT", "cs-no-such-context")
    monkeypatch.setattr("app.main.DnspythonResolver", lambda **_: _FakeDNSClient())


@pytest_asyncio.fixture
async def db(tmp_path: Path) -> AsyncIterator[DatabaseManager]:
    url = f"sqlite+aiosqlite:///{tmp_path / 'p3.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(url), "head")
    manager = DatabaseManager(url)
    yield manager
    await manager.dispose()


@asynccontextmanager
async def _application(
    db: DatabaseManager, tmp_path: Path, kind: RuntimeKind
) -> AsyncIterator[tuple[AsyncClient, LocalExecutionWorker]]:
    """The application as `main.py` assembles it, with its own worker loop running."""
    settings = Settings(
        _env_file=None,
        env="testing",
        database_url=db.database_url,
        container_runtime=kind,
        work_dir=tmp_path / "work",
        api_token=TEST_API_TOKEN,
    )
    app = create_app(settings=settings, db_manager=db, enable_execution_worker=True)
    app.dependency_overrides[get_dns_client] = lambda: _FakeDNSClient()
    async with (
        app.router.lifespan_context(app),
        AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test", headers=AUTH_HEADERS
        ) as client,
    ):
        yield client, app.state.execution_worker


async def _create_run(
    client: AsyncClient, db: DatabaseManager, *configs: dict[str, Any]
) -> tuple[str, list[str]]:
    assessment_id = (await _seed_verified_assessment(db, _FakeDNSClient()))["assessment_id"]
    response = await client.post(
        f"/api/v1/assessments/{assessment_id}/runs",
        json={
            "tool_slots": [
                {
                    "tool_id": MOCK_SCANNER_ID,
                    "tool_version": MOCK_SCANNER_VERSION,
                    "tool_config": config,
                }
                for config in configs
            ]
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    return body["run"]["id"], [child["id"] for child in body["children"]]


async def _until(predicate: Callable[[], Any], what: str) -> Any:
    for _ in range(300):
        if result := await predicate():
            return result
        await asyncio.sleep(0.1)
    pytest.fail(f"Timed out waiting for {what}.")


async def _finished_run(client: AsyncClient, run_id: str) -> dict[str, Any]:
    async def _poll() -> dict[str, Any] | None:
        body = (await client.get(f"/api/v1/runs/{run_id}")).json()
        busy = {"queued", "preparing", "running", "cancelling"}
        return body if body["run"]["status"] not in busy else None

    run: dict[str, Any] = await _until(_poll, "the run to finish")
    return run


async def _sql(db: DatabaseManager, statement: str, execution_id: str) -> tuple[Any, ...] | None:
    async with db.session_factory() as session:
        row = (await session.execute(text(statement), {"id": execution_id})).one_or_none()
        return None if row is None else tuple(row)


_OWNER = "SELECT runtime_kind FROM assessment_executions WHERE id=:id"
_TASK = "SELECT runtime_kind, state FROM execution_cleanup_tasks WHERE execution_id=:id"


def _use_sleeper(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the hardened argv; only replace what runs, so it can be observed mid-flight."""
    original = docker_runtime.build_docker_run_argv

    def _argv(request: ContainerExecutionRequest) -> list[str]:
        argv = original(request)
        return [*argv[:-1], "--entrypoint", "sleep", argv[-1], "60"]

    monkeypatch.setattr(docker_runtime, "build_docker_run_argv", _argv)


@pytest.mark.parametrize("kind", list(RuntimeKind))
async def test_application_runs_mock_scanner_on_selected_daemon(
    kind: RuntimeKind,
    db: DatabaseManager,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    other = next(k for k in RuntimeKind if k is not kind)
    inspected: dict[str, dict[str, Any]] = {}
    original = DockerCliRuntime.run_scanner

    async def _observe(
        self: DockerCliRuntime, request: ContainerExecutionRequest, **kwargs: Any
    ) -> ContainerExecutionResult:
        result = await original(self, request, **kwargs)
        # The container still exists here: cleanup runs after the runtime returns.
        raw = await _docker(self.endpoint.kind, "inspect", request.container_name)
        inspected[request.execution_id] = json.loads(raw)[0]
        assert not await _containers(other, request.execution_id)
        return result

    monkeypatch.setattr(DockerCliRuntime, "run_scanner", _observe)
    images = await _docker(kind, "image", "ls", "-q", "--no-trunc")

    async with _application(db, tmp_path, kind) as (client, _):
        run_id, ids = await _create_run(
            client,
            db,
            {"scenario": "baseline", "finding_count": 2},
            {"scenario": "fail"},
        )
        async with _removing(*ids):
            run = await _finished_run(client, run_id)
            good, bad = ids

            assert run["run"]["status"] == "partial_success"
            children = {child["id"]: child for child in run["children"]}
            assert children[good]["status"] == "completed"
            assert children[bad]["status"] == "failed"

            for execution_id in ids:
                assert children[execution_id]["cleanup_status"] == "verified"
                assert await _sql(db, _OWNER, execution_id) == (kind.value,)
                engine_id = await _docker(kind, "info", "--format", "{{.ID}}")
                assert children[execution_id]["runtime_kind"] == kind.value
                assert children[execution_id]["daemon_id"] == engine_id
                assert await _sql(db, _TASK, execution_id) == (kind.value, "verified")
                assert not await _containers(kind, execution_id)

                container = inspected[execution_id]
                config, host = container["Config"], container["HostConfig"]
                assert container["Name"] == f"/cs-exec-{execution_id}"
                assert container["Image"] == await _docker(
                    kind, "image", "inspect", "--format", "{{.Id}}", _IMAGE
                )
                assert config["Labels"]["cybersentinel.execution_id"] == execution_id
                assert config["Labels"]["cybersentinel.scanner_id"] == MOCK_SCANNER_ID
                assert config["User"] == "65532:65532"
                assert host["ReadonlyRootfs"] is True
                assert host["Privileged"] is False
                assert host["CapDrop"] == ["ALL"]
                assert not host["CapAdd"]
                assert "no-new-privileges:true" in host["SecurityOpt"]
                assert host["NetworkMode"] == "none"
                assert host["IpcMode"] == "private"
                assert host["Memory"] == host["MemorySwap"] == 128 * 1024 * 1024
                assert host["NanoCpus"] == 500_000_000
                assert host["PidsLimit"] == 32
                assert set(host["Tmpfs"]) == {"/tmp"}  # noqa: S108
                assert not host["Binds"] and not container["Mounts"]
                assert not host["PortBindings"]

            evidence = (await client.get(f"/api/v1/executions/{good}/evidence")).json()["items"]
            findings = (await client.get(f"/api/v1/executions/{good}/findings")).json()["items"]
            stored = await _sql(
                db,
                "SELECT id, storage_relpath, sha256_digest, size_bytes FROM execution_evidence "
                "WHERE execution_id=:id AND artifact_kind='structured_output'",
                good,
            )
            assert stored is not None
            evidence_id, relpath, digest, size = stored
            (raw_file,) = (tmp_path / "work").rglob(Path(relpath).name)
            raw = raw_file.read_bytes()
            assert (hashlib.sha256(raw).hexdigest(), len(raw)) == (digest, size)
            assert json.loads(raw)["scanner_id"] == MOCK_SCANNER_ID
            assert evidence_id in {item["id"] for item in evidence}
            assert len(findings) == 2
            for finding in findings:
                assert finding["execution_id"] == good
                assert finding["evidence_id"] == evidence_id
                assert finding["scanner_id"] == MOCK_SCANNER_ID
                assert finding["is_simulated"] is True

    assert await _docker(kind, "image", "ls", "-q", "--no-trunc") == images


_PROBE = """
import json, os
def read(path):
    try:
        with open(path) as handle:
            return handle.read().strip()
    except OSError as exc:
        return 'errno %d' % exc.errno
status = dict(l.split(':', 1) for l in read('/proc/self/status').splitlines() if ':' in l)
try:
    open('/probe', 'w')
    write = 'WRITABLE'
except OSError as exc:
    write = exc.errno
print(json.dumps({
    'uid': os.getuid(), 'gid': os.getgid(), 'rootfs_write': write,
    'interfaces': sorted(os.listdir('/sys/class/net')),
    'memory': read('/sys/fs/cgroup/memory.max'), 'swap': read('/sys/fs/cgroup/memory.swap.max'),
    'cpu': read('/sys/fs/cgroup/cpu.max'), 'pids': read('/sys/fs/cgroup/pids.max'),
    'caps': status['CapEff'].strip(), 'nnp': status['NoNewPrivs'].strip(),
    'seccomp': status['Seccomp'].strip(), 'apparmor': read('/proc/self/attr/current'),
}))
"""


@pytest.mark.parametrize("kind", list(RuntimeKind))
async def test_limits_are_enforced_by_the_kernel(
    kind: RuntimeKind, monkeypatch: pytest.MonkeyPatch, record_property: Any
) -> None:
    """`inspect` shows what was requested; this reads what the container actually got."""
    original = docker_runtime.build_docker_run_argv

    def _argv(request: ContainerExecutionRequest) -> list[str]:
        argv = original(request)
        return [*argv[:-1], "--entrypoint", "python3", argv[-1], "-c", _PROBE]

    monkeypatch.setattr(docker_runtime, "build_docker_run_argv", _argv)
    execution_id = str(uuid4())
    profile = ClosedScannerRegistry().resolve(tool_id=MOCK_SCANNER_ID, tool_version="1.0.0").profile
    request = ContainerExecutionRequest(
        execution_id=execution_id,
        container_name=f"cs-exec-{execution_id}",
        profile=profile,
        env_vars={},
        timeout_seconds=30,
    )
    async with _removing(execution_id):
        runtime = runtime_factory.ContainerRuntimeFactory(kind).runtime()
        result = await runtime.run_scanner(await permitted(request, runtime))
        assert result.exit_code == 0, result.stderr
        seen = json.loads(result.stdout)
        record_property("probe", seen)
        print(kind.value, json.dumps(seen))

    quota, period = seen.pop("cpu").split()
    assert int(quota) / int(period) == 0.5
    assert seen.pop("apparmor")  # recorded as evidence; profile differs by daemon
    assert seen == {
        "uid": 65532,
        "gid": 65532,
        "rootfs_write": 30,  # EROFS
        "interfaces": ["lo"],
        "memory": str(128 * 1024 * 1024),
        "swap": "0",
        "pids": "32",
        "caps": "0000000000000000",
        "nnp": "1",
        "seccomp": "2",
    }


async def test_api_cancellation_removes_the_rootless_container(
    db: DatabaseManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_sleeper(monkeypatch)
    async with _application(db, tmp_path, RuntimeKind.ROOTLESS) as (client, _):
        run_id, (first, second) = await _create_run(client, db, {}, {})
        async with _removing(first, second):

            async def _running() -> str | None:
                found = await _containers(RuntimeKind.ROOTLESS, first)
                if not found:
                    return None
                state = await _docker(
                    RuntimeKind.ROOTLESS, "inspect", "-f", "{{.State.Running}}", found[0]
                )
                return found[0] if state == "true" else None

            await _until(_running, "the container to start")
            # Sequential: the sibling has not started while the first is running.
            assert not await _containers(RuntimeKind.ROOTLESS, second)
            response = await client.post(
                f"/api/v1/runs/{run_id}/cancel", json={"reason": "phase 3 test"}
            )
            assert response.status_code == 200, response.text
            run = await _finished_run(client, run_id)

            assert run["run"]["status"] == "cancelled"
            assert {child["status"] for child in run["children"]} == {"cancelled"}
            assert not await _containers(RuntimeKind.ROOTLESS, first)
            assert not await _containers(RuntimeKind.ROOTLESS, second)
            assert await _sql(db, _OWNER, first) == ("rootless",)
            assert await _sql(db, _TASK, first) == ("rootless", "verified")


async def test_restart_recovers_from_original_daemon_and_spares_foreign(
    db: DatabaseManager, tmp_path: Path
) -> None:
    # Leave the state a killed backend would: RUNNING row plus a live rootless container.
    async with _application(db, tmp_path, RuntimeKind.ROOTLESS) as (client, worker):
        worker.stop()
        await asyncio.sleep(0.6)
        _, (execution_id,) = await _create_run(client, db, {})
    crashed = LocalExecutionWorker(
        db_manager=db,
        runtime=runtime_factory.ContainerRuntimeFactory(RuntimeKind.ROOTLESS).runtime(),
        runtime_kind=RuntimeKind.ROOTLESS,
        evidence_store=None,  # type: ignore[arg-type]
        dns_client=_FakeDNSClient(),
    )
    foreign_rootless, foreign_rootful = str(uuid4()), str(uuid4())
    async with _removing(execution_id, foreign_rootless, foreign_rootful):
        assert await crashed.claim_next_queued() is not None
        name = f"cs-exec-{execution_id}"
        async with db.session_factory() as s:
            snapshot_id = (
                await s.execute(
                    text("SELECT checkpoint_b_snapshot_id FROM assessment_executions WHERE id=:i"),
                    {"i": execution_id},
                )
            ).scalar_one()
            decision = await LaunchPermissionService(
                s, now_boot_fn=crashed._authority.now
            ).decide_prelaunch(
                execution_id=execution_id,
                policy_snapshot_id=snapshot_id,
                checkpoint_allowed=True,
                authority_deadline_boot_s=crashed._authority.now() + 3600,
                actor="test",
            )
        assert decision.allowed
        assert (await crashed._run_fence(execution_id)).permitted
        for kind, owner, container in (
            (RuntimeKind.ROOTLESS, execution_id, name),
            (RuntimeKind.ROOTLESS, foreign_rootless, f"cs-exec-{foreign_rootless}"),
            (RuntimeKind.ROOTFUL, foreign_rootful, f"cs-exec-{foreign_rootful}"),
        ):
            await _docker(
                kind, "run", "-d", "--pull=never", "--network", "none", "--name", container,
                "--label", f"cybersentinel.execution_id={owner}",
                "--entrypoint", "sleep", _IMAGE, "60",
            )  # fmt: skip

        async with _application(db, tmp_path, RuntimeKind.ROOTFUL) as (client, _):
            body = (await client.get(f"/api/v1/executions/{execution_id}")).json()

        assert (body["status"], body["cleanup_status"]) == ("failed", "verified")
        assert await _sql(db, _TASK, execution_id) == ("rootless", "verified")
        assert not await _containers(RuntimeKind.ROOTLESS, execution_id)
        assert await _containers(RuntimeKind.ROOTLESS, foreign_rootless)
        assert await _containers(RuntimeKind.ROOTFUL, foreign_rootful)


async def test_queued_work_is_not_moved_when_restarted_on_the_other_daemon(
    db: DatabaseManager, tmp_path: Path
) -> None:
    for created, restarted in (
        (RuntimeKind.ROOTLESS, RuntimeKind.ROOTFUL),
        (RuntimeKind.ROOTFUL, RuntimeKind.ROOTLESS),
    ):
        async with _application(db, tmp_path, created) as (client, worker):
            worker.stop()
            await asyncio.sleep(0.6)
            run_id, (execution_id,) = await _create_run(client, db, {})
        async with _removing(execution_id):
            async with _application(db, tmp_path, restarted) as (client, _):
                await asyncio.sleep(1.5)  # several worker polls
                child = (await client.get(f"/api/v1/runs/{run_id}")).json()["children"][0]
                assert (child["status"], child["runtime_kind"]) == ("queued", created.value)
                for kind in RuntimeKind:
                    assert not await _containers(kind, execution_id)
                cancelled = await client.post(
                    f"/api/v1/runs/{run_id}/cancel", json={"reason": "stranded"}
                )
                assert cancelled.json()["children"][0]["status"] == "cancelled"


async def test_unavailable_daemon_refuses_new_work_and_holds_queued_work(
    db: DatabaseManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _application(db, tmp_path, RuntimeKind.ROOTLESS) as (client, worker):
        worker.stop()
        await asyncio.sleep(0.6)
        run_id, (execution_id,) = await _create_run(client, db, {})

    absent = DockerEndpoint(RuntimeKind.ROOTLESS, tmp_path / "absent.sock")
    monkeypatch.setattr(runtime_factory, "rootless_endpoint", lambda: absent)

    async with _removing(execution_id):
        async with _application(db, tmp_path, RuntimeKind.ROOTLESS) as (client, _):
            await asyncio.sleep(1.5)
            run = (await client.get(f"/api/v1/runs/{run_id}")).json()
            status = (await client.get("/api/v1/runtime/status")).json()
            assessment = await _seed_verified_assessment(db, _FakeDNSClient())
            refused = await client.post(
                f"/api/v1/assessments/{assessment['assessment_id']}/runs",
                json={
                    "tool_slots": [
                        {"tool_id": MOCK_SCANNER_ID, "tool_version": MOCK_SCANNER_VERSION}
                    ]
                },
            )
            runs = await client.get(f"/api/v1/assessments/{assessment['assessment_id']}/runs")

            assert run["children"][0]["status"] == "queued"
            assert (status["selected"], status["available"]) == ("rootless", False)
            assert refused.status_code == 503, refused.text
            assert runs.json()["total"] == 0
            for kind in RuntimeKind:
                assert not await _containers(kind, execution_id)
