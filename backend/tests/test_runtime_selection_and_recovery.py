"""Milestone 4 Phases 1-2: explicit runtime selection, ownership and cleanup recovery.

Nothing here creates a Docker network. Real-daemon tests only query, or run one
short-lived container that the test itself removes.
"""

from __future__ import annotations

import asyncio
import socket
import subprocess
import sys
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from alembic import command
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
from sqlalchemy import text

from app.core.config import Settings
from app.core.database_guard import DatabaseGuardError
from app.db import migration_guard
from app.db.session import DatabaseManager
from app.domain.executions import CleanupStatus
from app.domain.runtime import RuntimeBinding, RuntimeKind
from app.domain.scanners import ClosedScannerRegistry
from app.main import create_app
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.services.docker_endpoint import (
    ROOTFUL_SOCKET,
    DockerEndpoint,
    rootful_endpoint,
    rootless_endpoint,
)
from app.services.docker_runtime import (
    ContainerExecutionRequest,
    ContainerExecutionResult,
    ContainerInspectState,
    DockerCliRuntime,
    ImageVerificationError,
    RuntimeUnavailableError,
)
from app.services.evidence_store import LocalEvidenceStore
from app.services.execution_worker import LocalExecutionWorker
from app.services.runtime_factory import ContainerRuntimeFactory
from tests.conftest import AUTH_HEADERS, BACKEND_ROOT, TEST_API_TOKEN
from tests.launch_helpers import permitted
from tests.test_scanning_engine import (
    BASE_NOW,
    _alembic_config,
    _FakeDNSClient,
    _seed_and_queue,
)

_MOCK_IMAGE = "cybersentinel/mock-scanner:1.0.0"


def _api_settings(db: DatabaseManager) -> Settings:
    return Settings(
        _env_file=None, env="testing", database_url=db.database_url, api_token=TEST_API_TOKEN
    )


class _Daemon:
    """In-memory Docker daemon that can be taken offline or swapped."""

    def __init__(self, daemon_id: str = "engine-a") -> None:
        self.daemon_id = daemon_id
        self.down = False
        self.containers: dict[str, dict[str, str]] = {}
        self.removed: list[str] = []
        self.calls = 0
        self.on_run: Any = None

    def _touch(self) -> None:
        self.calls += 1
        if self.down:
            raise RuntimeUnavailableError("daemon down (simulated)")

    async def verify_daemon(self) -> str:
        self._touch()
        return self.daemon_id

    async def run_scanner(
        self, request: ContainerExecutionRequest, *, cancel_event: asyncio.Event | None = None
    ) -> ContainerExecutionResult:
        self._touch()
        self.containers[request.container_name] = {
            "cybersentinel.execution_id": request.execution_id
        }
        if self.on_run is not None:
            await self.on_run(request)
        return ContainerExecutionResult(
            container_id=request.container_name, exit_code=1, stdout=b"", stderr=b""
        )

    async def stop_and_remove_container(self, container_id: str) -> None:
        self._touch()
        if self.containers.pop(container_id, None) is not None:
            self.removed.append(container_id)

    async def inspect_container(self, container_id: str) -> ContainerInspectState:
        if self.down:
            return ContainerInspectState(exists=True, running=False, error="daemon down")
        return ContainerInspectState(exists=container_id in self.containers, running=False)

    async def inspect_container_labels(self, container_id: str) -> dict[str, str] | None:
        self._touch()
        return self.containers.get(container_id)


@pytest_asyncio.fixture
async def db(tmp_path: Path) -> AsyncIterator[DatabaseManager]:
    url = f"sqlite+aiosqlite:///{tmp_path / 'm4.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(url), "head")
    manager = DatabaseManager(url)
    yield manager
    await manager.dispose()


def _worker(
    db: DatabaseManager,
    tmp_path: Path,
    daemons: dict[RuntimeKind, _Daemon],
    selected: RuntimeKind,
) -> LocalExecutionWorker:
    return LocalExecutionWorker(
        db_manager=db,
        runtime=daemons[selected],
        runtime_kind=selected,
        recovery_runtime_for=daemons.get,
        evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
        dns_client=_FakeDNSClient(),
        work_dir=tmp_path / "work",
        now_fn=lambda: BASE_NOW,
        monotonic_fn=lambda: 100.0,
    )


async def _queue(db: DatabaseManager, binding: RuntimeBinding | None = None) -> str:
    """Queue one execution; without a binding it looks like a pre-identity row."""
    async with db.session_factory() as session:
        seeded = await _seed_and_queue(session, _FakeDNSClient(), runtime_binding=binding)
    return seeded[3]


def _bound(daemons: dict[RuntimeKind, _Daemon], kind: RuntimeKind) -> RuntimeBinding:
    return RuntimeBinding(kind, daemons[kind].daemon_id)


async def _row(db: DatabaseManager, sql: str, execution_id: str) -> Any:
    async with db.session_factory() as session:
        return (await session.execute(text(sql), {"id": execution_id})).one_or_none()


_TASK = "SELECT runtime_kind, state, attempts FROM execution_cleanup_tasks WHERE execution_id=:id"
_EXEC = "SELECT runtime_kind, status, cleanup_status FROM assessment_executions WHERE id=:id"


async def _presented(db: DatabaseManager, execution_id: str) -> dict[str, CleanupStatus]:
    """Cleanup status as each repository read path reports it."""
    async with db.session_factory() as session:
        repo = SQLAlchemyExecutionRepository(session)
        record = await repo.get_by_id(execution_id)
        assert record is not None
        records = {
            "by_id": record,
            "for_assessment": await repo.get_by_id_for_assessment(record.assessment_id, record.id),
            "latest": await repo.get_latest_for_assessment(record.assessment_id),
            "listed": (await repo.list_by_assessment(record.assessment_id))[0][0],
        }
        if record.run_id is not None:
            records["run"] = (await repo.list_by_run(record.run_id))[0]
        return {key: value.cleanup_status for key, value in records.items() if value}


def _daemons() -> dict[RuntimeKind, _Daemon]:
    return {kind: _Daemon(f"{kind.value}-engine") for kind in RuntimeKind}


async def _crash_while_running(
    db: DatabaseManager,
    tmp_path: Path,
    daemons: dict[RuntimeKind, _Daemon],
    kind: RuntimeKind,
    *,
    bind: bool = True,
) -> str:
    """Leave an execution RUNNING with a live container, as a killed backend would."""
    binding = _bound(daemons, kind) if bind else None
    execution_id = await _queue(db, binding)
    started = asyncio.Event()

    async def _hang(_: ContainerExecutionRequest) -> None:
        started.set()
        await asyncio.Event().wait()

    daemons[kind].on_run = _hang
    worker = _worker(db, tmp_path, daemons, kind)
    task = asyncio.create_task(worker.process_one())
    await asyncio.wait_for(started.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    daemons[kind].on_run = None
    return execution_id


# --- Selection and endpoints -------------------------------------------------


def test_rootful_is_the_default_and_selection_is_validated() -> None:
    assert Settings(_env_file=None).container_runtime is RuntimeKind.ROOTFUL
    assert Settings(_env_file=None, container_runtime=" Rootless ").container_runtime == "rootless"
    with pytest.raises(ValidationError):
        Settings(_env_file=None, container_runtime="auto")
    assert DockerCliRuntime().endpoint == rootful_endpoint()


def _record_spawns(monkeypatch: pytest.MonkeyPatch) -> list[tuple[list[str], dict[str, str]]]:
    calls: list[tuple[list[str], dict[str, str]]] = []

    async def _spawn(*argv: str, env: dict[str, str], **_: Any) -> Any:
        calls.append((list(argv), env))
        raise OSError("not executed")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _spawn)
    return calls


@pytest.mark.parametrize("kind", list(RuntimeKind))
async def test_every_service_ignores_ambient_docker_settings(
    kind: RuntimeKind, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DOCKER_HOST", "tcp://attacker.invalid:2375")
    monkeypatch.setenv("DOCKER_CONTEXT", "somewhere-else")
    calls = _record_spawns(monkeypatch)
    factory = ContainerRuntimeFactory(kind)
    runtime = factory.runtime()
    name = f"cs-exec-{uuid4()}"

    await runtime.stop_and_remove_container(name)
    await runtime.inspect_container(name)
    with pytest.raises(RuntimeUnavailableError):
        await runtime.inspect_container_labels(name)
    with pytest.raises(RuntimeUnavailableError):
        await runtime.inspect_network_labels(name)
    with pytest.raises(OSError, match="not executed"):
        await factory.network_runtime().network_exists(name)
    with pytest.raises(OSError, match="not executed"):
        await factory.sidecar_runtime().container_exists(name)
    await factory.builder(allow_rootful_constrained_build=False)._remove_container_and_verify(name)

    socket_arg = f"unix://{factory.endpoint().socket_path}"
    assert len(calls) >= 8
    for argv, env in calls:
        assert argv[:3] == ["docker", "--host", socket_arg]
        assert not [key for key in env if key.startswith("DOCKER_")]


@pytest.mark.parametrize(
    "endpoint", [rootful_endpoint(), rootless_endpoint()], ids=lambda e: e.kind
)
async def test_real_daemon_is_verified_despite_ambient_settings(
    endpoint: DockerEndpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not endpoint.socket_path.is_socket():
        pytest.skip("Daemon not running.")
    monkeypatch.setenv("DOCKER_HOST", "tcp://127.0.0.1:1")
    monkeypatch.setenv("DOCKER_CONTEXT", "cs-no-such-context")
    await endpoint.verify()


@pytest.mark.parametrize(
    ("expected", "security_options"),
    [(RuntimeKind.ROOTLESS, "[name=seccomp]"), (RuntimeKind.ROOTFUL, "[name=rootless]")],
    ids=["rootful-daemon-on-rootless", "rootless-daemon-on-rootful"],
)
async def test_endpoint_with_wrong_privilege_mode_is_refused(
    expected: RuntimeKind, security_options: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A real socket of our own and a stubbed CLI reply: no daemon is involved."""
    calls: list[tuple[str, ...]] = []

    class _Info:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return f"engine-0123456789|{security_options}\n".encode(), b""

    async def _spawn(*argv: str, **_: Any) -> _Info:
        calls.append(argv)
        return _Info()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _spawn)
    # A short directory of its own: AF_UNIX paths are limited to about 107 bytes.
    with tempfile.TemporaryDirectory(prefix="cs-t-") as name:
        path = Path(name) / "docker.sock"
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            with pytest.raises(RuntimeUnavailableError, match="wrong privilege mode"):
                await DockerEndpoint(expected, path).verify()

    assert [argv[:4] for argv in calls] == [("docker", "--host", f"unix://{path}", "info")]


async def test_unavailable_rootless_never_reaches_rootful(
    db: DatabaseManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _record_spawns(monkeypatch)
    missing = DockerEndpoint(RuntimeKind.ROOTLESS, tmp_path / "absent.sock")
    factory = ContainerRuntimeFactory(
        RuntimeKind.ROOTLESS,
        endpoints={RuntimeKind.ROOTFUL: rootful_endpoint(), RuntimeKind.ROOTLESS: missing},
    )
    execution_id = await _queue(db, RuntimeBinding(RuntimeKind.ROOTLESS, "engine-a"))
    worker = LocalExecutionWorker(
        db_manager=db,
        runtime=factory.runtime(),
        runtime_kind=factory.selected,
        recovery_runtime_for=factory.runtime,
        evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
        dns_client=_FakeDNSClient(),
        work_dir=tmp_path / "work",
        now_fn=lambda: BASE_NOW,
        monotonic_fn=lambda: 100.0,
    )

    result = await worker.process_one()
    await worker.retry_outstanding_cleanups()

    # The work waits for its daemon: not failed, not claimed, nothing owned anywhere.
    assert result is None
    assert tuple(await _row(db, _EXEC, execution_id))[:2] == ("rootless", "queued")
    assert await _row(db, _TASK, execution_id) is None
    assert not [argv for argv, _ in calls if f"unix://{ROOTFUL_SOCKET}" in argv]
    ok, _ = await factory.availability()
    assert ok is False


# --- Ownership and recovery --------------------------------------------------


async def test_runtime_identity_is_durable_before_any_resource(
    db: DatabaseManager, tmp_path: Path
) -> None:
    daemons = _daemons()
    execution_id = await _queue(db, _bound(daemons, RuntimeKind.ROOTLESS))
    seen: list[Any] = []

    async def _observe(_: ContainerExecutionRequest) -> None:
        seen.append((await _row(db, _EXEC, execution_id))[0])
        seen.append(tuple(await _row(db, _TASK, execution_id))[:2])

    daemons[RuntimeKind.ROOTLESS].on_run = _observe
    await _worker(db, tmp_path, daemons, RuntimeKind.ROOTLESS).process_one()

    assert seen == ["rootless", ("rootless", "pending")]


async def test_recovery_uses_original_runtime_after_selection_changes(
    db: DatabaseManager, tmp_path: Path
) -> None:
    daemons = _daemons()
    execution_id = await _crash_while_running(db, tmp_path, daemons, RuntimeKind.ROOTLESS)
    rootful = daemons[RuntimeKind.ROOTFUL]

    restarted = _worker(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    assert await restarted.reconcile_interrupted_on_startup() == 1

    assert daemons[RuntimeKind.ROOTLESS].removed == [f"cs-exec-{execution_id}"]
    assert rootful.calls == 0
    assert tuple(await _row(db, _EXEC, execution_id)) == ("rootless", "failed", "verified")


async def test_unreachable_owner_stays_pending_then_retries_idempotently(
    db: DatabaseManager, tmp_path: Path
) -> None:
    daemons = _daemons()
    execution_id = await _crash_while_running(db, tmp_path, daemons, RuntimeKind.ROOTLESS)
    owner = daemons[RuntimeKind.ROOTLESS]
    foreign = f"cs-exec-{uuid4()}"
    owner.containers[foreign] = {"cybersentinel.execution_id": str(uuid4())}
    owner.down = True
    worker = _worker(db, tmp_path, daemons, RuntimeKind.ROOTFUL)

    await worker.reconcile_interrupted_on_startup()
    assert await worker.retry_outstanding_cleanups() == 0
    assert (await _row(db, _EXEC, execution_id))[2] == "failed"
    assert set((await _presented(db, execution_id)).values()) == {CleanupStatus.PENDING}
    assert (await _row(db, _TASK, execution_id))[1] == "pending"

    owner.down = False
    assert await worker.retry_outstanding_cleanups() == 1
    assert (await _row(db, _TASK, execution_id))[1] == "verified"
    # The terminal row is an immutable record; reads report the task's current state.
    assert (await _row(db, _EXEC, execution_id))[2] == "failed"
    assert set((await _presented(db, execution_id)).values()) == {CleanupStatus.VERIFIED}

    calls = owner.calls
    assert await worker.retry_outstanding_cleanups() == 0
    assert owner.calls == calls
    assert owner.removed == [f"cs-exec-{execution_id}"]
    assert list(owner.containers) == [foreign]


async def test_runtime_without_access_to_owner_never_verifies(
    db: DatabaseManager, tmp_path: Path
) -> None:
    daemons = _daemons()
    execution_id = await _crash_while_running(db, tmp_path, daemons, RuntimeKind.ROOTLESS)
    del daemons[RuntimeKind.ROOTLESS]

    worker = _worker(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    await worker.reconcile_interrupted_on_startup()

    assert (await _row(db, _EXEC, execution_id))[2] == "failed"
    assert (await _row(db, _TASK, execution_id))[1] == "pending"
    assert daemons[RuntimeKind.ROOTFUL].calls == 0


async def test_squatted_name_is_reported_and_never_removed(
    db: DatabaseManager, tmp_path: Path
) -> None:
    daemons = _daemons()
    execution_id = await _crash_while_running(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    owner = daemons[RuntimeKind.ROOTFUL]
    name = f"cs-exec-{execution_id}"
    owner.containers[name] = {}  # Same name, no ownership evidence.

    worker = _worker(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    await worker.reconcile_interrupted_on_startup()
    await worker.retry_outstanding_cleanups()

    assert (await _row(db, _TASK, execution_id))[1] == "ownership_unknown"
    assert (await _row(db, _EXEC, execution_id))[2] == "failed"
    assert set((await _presented(db, execution_id)).values()) == {CleanupStatus.FAILED}
    assert name in owner.containers and owner.removed == []


async def test_api_reports_successful_retry_as_verified(
    db: DatabaseManager, tmp_path: Path
) -> None:
    daemons = _daemons()
    execution_id = await _crash_while_running(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    daemons[RuntimeKind.ROOTFUL].down = True
    worker = _worker(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    await worker.reconcile_interrupted_on_startup()

    app = create_app(settings=_api_settings(db), db_manager=db)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test", headers=AUTH_HEADERS
    ) as client:
        url = f"/api/v1/executions/{execution_id}"
        before = (await client.get(url)).json()
        daemons[RuntimeKind.ROOTFUL].down = False
        await worker.retry_outstanding_cleanups()
        after = (await client.get(url)).json()

    assert (before["status"], before["cleanup_status"]) == ("failed", "pending")
    assert (after["status"], after["cleanup_status"]) == ("failed", "verified")
    assert (await _row(db, _EXEC, execution_id))[2] == "failed"


async def test_runtime_status_is_separate_from_readiness(db: DatabaseManager) -> None:
    app = create_app(settings=_api_settings(db), db_manager=db)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test", headers=AUTH_HEADERS
    ) as client:
        status = (await client.get("/api/v1/runtime/status")).json()
        ready = (await client.get("/api/v1/ready")).json()
    assert status["selected"] == "rootful"
    assert status["cleanup_pending"] == 0
    assert set(ready["checks"]) == {"database"}


# --- Image safety --------------------------------------------------------------


def _request(image_ref: str, digest: str | None = None) -> ContainerExecutionRequest:
    profile = ClosedScannerRegistry().resolve(tool_id="mock-scanner", tool_version="1.0.0").profile
    execution_id = str(uuid4())
    return ContainerExecutionRequest(
        execution_id=execution_id,
        container_name=f"cs-exec-{execution_id}",
        profile=profile.__class__(
            **{
                **{f: getattr(profile, f) for f in profile.__dataclass_fields__},
                "image_ref": image_ref,
            }
        ),
        env_vars={"CS_MOCK_SCENARIO": "empty"},
        timeout_seconds=20,
        expected_image_digest=digest,
    )


def _local_mock_image_id() -> str | None:
    endpoint = rootless_endpoint()
    if not endpoint.socket_path.is_socket():
        return None
    result = subprocess.run(  # noqa: S603
        endpoint.command("image", "inspect", "--format", "{{.Id}}", _MOCK_IMAGE),
        capture_output=True,
        env=endpoint.env(),
        timeout=10,
        check=False,
    )
    return result.stdout.decode().strip() if result.returncode == 0 else None


@pytest.fixture
def mock_image_id() -> str:
    """Ask the rootless daemon only when a test needs the image, never at import."""
    image_id = _local_mock_image_id()
    if image_id is None:
        pytest.skip("Rootless mock image unavailable.")
    return image_id


@pytest.mark.usefixtures("mock_image_id")
async def test_missing_image_fails_without_pulling() -> None:
    runtime = ContainerRuntimeFactory(RuntimeKind.ROOTLESS).runtime()
    request = _request(f"cybersentinel.invalid/absent-{uuid4().hex}:1")
    try:
        result = await runtime.run_scanner(await permitted(request, runtime))
        assert result.exit_code == 125
        assert b"No such image" in result.stderr
        assert b"Unable to find image" not in result.stderr  # printed when a pull starts
        assert not (await runtime.inspect_container(request.container_name)).exists
    finally:
        await runtime.stop_and_remove_container(request.container_name)


async def test_pinned_digest_must_match_local_content(mock_image_id: str) -> None:
    runtime = ContainerRuntimeFactory(RuntimeKind.ROOTLESS).runtime()
    wrong = _request(_MOCK_IMAGE, "sha256:" + "0" * 64)
    with pytest.raises(ImageVerificationError, match="does not match"):
        await runtime.run_scanner(await permitted(wrong, runtime))
    assert not (await runtime.inspect_container(wrong.container_name)).exists

    right = _request(_MOCK_IMAGE, mock_image_id)
    try:
        assert (await runtime.run_scanner(await permitted(right, runtime))).exit_code == 0
    finally:
        await runtime.stop_and_remove_container(right.container_name)


# Run in a fresh interpreter: forbids and records every Docker process or socket
# connection while pytest collects a test module. In "temporary" mode both endpoints are
# first pointed at a real Unix socket, so a socket check alone cannot explain the silence.
_COLLECTION_PROBE = """
import socket, sys
from pathlib import Path
import pytest
from app.domain.runtime import RuntimeKind
from app.services import docker_endpoint

path, module_file, sockets = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]

def endpoint(kind):
    return lambda docker_binary="docker": docker_endpoint.DockerEndpoint(kind, path, docker_binary)

if sockets == "temporary":
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(str(path))
    docker_endpoint.rootful_endpoint = endpoint(RuntimeKind.ROOTFUL)
    docker_endpoint.rootless_endpoint = endpoint(RuntimeKind.ROOTLESS)

attempts = []
def forbid(event, args):
    spawn = event in ("subprocess.Popen", "os.posix_spawn", "os.exec", "os.system")
    if (spawn or event == "socket.connect") and "docker" in repr(args):
        attempts.append(event)
        raise PermissionError("Docker access is forbidden in this probe")

sys.addaudithook(forbid)
code = pytest.main(["--collect-only", "-q", "-p", "no:cacheprovider", str(module_file)])
during_collection = len(attempts)

# Control: asked explicitly, the module's helper does reach for the CLI, and the probe sees it.
controls = {
    "test_runtime_selection_and_recovery": lambda module: module._local_mock_image_id(),
    "test_rootless_mock_integration": lambda module: module._ready(RuntimeKind.ROOTLESS),
}
if sockets == "temporary":
    try:
        controls[module_file.stem](sys.modules["tests." + module_file.stem])
    except PermissionError:
        pass
print(f"RESULT {int(code)} {during_collection} {len(attempts) - during_collection}")
"""


@pytest.mark.parametrize("sockets", ["temporary", "configured"])
@pytest.mark.parametrize(
    "module", ["test_runtime_selection_and_recovery", "test_rootless_mock_integration"]
)
def test_collection_never_invokes_docker(module: str, sockets: str) -> None:
    module_file = BACKEND_ROOT / "tests" / f"{module}.py"
    with tempfile.TemporaryDirectory(prefix="cs-t-") as name:
        socket_path = str(Path(name) / "docker.sock")
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-c", _COLLECTION_PROBE, socket_path, str(module_file), sockets],
            cwd=BACKEND_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
    # Collected cleanly, no access during collection, and one attempt from the control.
    expected = f"RESULT 0 0 {1 if sockets == 'temporary' else 0}"
    assert expected in result.stdout.splitlines(), result.stdout + result.stderr


# --- Migration 0016 ----------------------------------------------------------


async def _triggers(db: DatabaseManager) -> dict[str, str]:
    async with db.session_factory() as session:
        rows = await session.execute(
            text("SELECT name, sql FROM sqlite_master WHERE type='trigger'")
        )
        return {name: sql for name, sql in rows.all()}


async def _execute(db: DatabaseManager, sql: str, execution_id: str) -> None:
    async with db.session_factory() as session:
        await session.execute(text(sql), {"id": execution_id})
        await session.commit()


async def test_migration_preserves_triggers_and_backfills_legacy_rows(
    db: DatabaseManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _alembic_config(str(db.engine.url))
    daemons = _daemons()
    legacy_id = await _crash_while_running(db, tmp_path, daemons, RuntimeKind.ROOTFUL, bind=False)
    await db.dispose()

    with pytest.raises(DatabaseGuardError, match="have not finished"):
        await asyncio.to_thread(command.downgrade, config, "20261218_0015")
    # Only to manufacture a legacy database: the real downgrade has no way past this.
    monkeypatch.setattr(migration_guard, "require_nothing_to_lose", lambda _connection: None)
    # The worker also wrote append-only launch evidence (migration 0022), which a real downgrade
    # refuses to discard. Clear it on this temporary database so the legacy state can be built.
    async with db.session_factory() as session:
        for table in ("execution_launch_artifacts", "execution_launch_decisions"):
            await session.execute(text(f"DROP TRIGGER IF EXISTS trg_{table}_no_delete"))
        rows = await session.execute(
            text("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'trg_launch_%'")
        )
        for (name,) in rows.all():
            await session.execute(text(f"DROP TRIGGER {name}"))
        await session.execute(text("DROP TRIGGER IF EXISTS trg_executions_launch_binding_update"))
        await session.execute(text("UPDATE assessment_executions SET launch_decision_id = NULL"))
        await session.execute(text("DELETE FROM execution_launch_artifacts"))
        await session.execute(text("DELETE FROM execution_launch_decisions"))
        await session.commit()
    await db.dispose()
    await asyncio.to_thread(command.downgrade, config, "20261218_0015")
    before = await _triggers(db)
    await db.dispose()
    await asyncio.to_thread(command.upgrade, config, "20261220_0016")
    after = await _triggers(db)

    assert before and {name: after[name] for name in before} == before
    assert "trg_executions_runtime_kind_write_once" in after
    await db.dispose()
    await asyncio.to_thread(command.upgrade, config, "head")
    # A running legacy row has NULL identity, a backfilled task, and cannot be reassigned.
    assert (await _row(db, _EXEC, legacy_id))[0] is None
    assert tuple(await _row(db, _TASK, legacy_id))[:2] == ("rootful", "pending")
    with pytest.raises(Exception, match="write-once"):
        await _execute(
            db, "UPDATE assessment_executions SET runtime_kind='rootless' WHERE id=:id", legacy_id
        )

    # Legacy NULL recovers on rootful even though rootless is now selected.
    worker = _worker(db, tmp_path, daemons, RuntimeKind.ROOTLESS)
    await worker.reconcile_interrupted_on_startup()
    assert daemons[RuntimeKind.ROOTFUL].removed == [f"cs-exec-{legacy_id}"]
    assert daemons[RuntimeKind.ROOTLESS].calls == 0
    # The labelled container is removed, but with no recorded daemon that proves nothing.
    assert (await _row(db, _TASK, legacy_id))[1] == "ownership_unknown"
    assert (await _row(db, _EXEC, legacy_id))[2] == "failed"


async def test_new_constraints_hold(db: DatabaseManager, tmp_path: Path) -> None:
    daemons = _daemons()
    execution_id = await _crash_while_running(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    update = "UPDATE assessment_executions SET runtime_kind={} WHERE id=:id"
    for value in ("'rootless'", "NULL"):
        with pytest.raises(Exception, match="write-once"):
            await _execute(db, update.format(value), execution_id)

    await _worker(db, tmp_path, daemons, RuntimeKind.ROOTFUL).reconcile_interrupted_on_startup()
    with pytest.raises(Exception, match="terminal status is immutable"):
        await _execute(
            db,
            "UPDATE assessment_executions SET cleanup_status='pending' WHERE id=:id",
            execution_id,
        )
    with pytest.raises(Exception, match="final"):
        await _execute(
            db,
            "UPDATE execution_cleanup_tasks SET state='pending' WHERE execution_id=:id",
            execution_id,
        )
    with pytest.raises(Exception, match="cannot be deleted"):
        await _execute(
            db, "DELETE FROM execution_cleanup_tasks WHERE execution_id=:id", execution_id
        )
