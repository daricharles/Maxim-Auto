# ruff: noqa: F811 - the imported `db` fixture is requested by parameter name

"""Executions are frozen to a runtime kind and engine ID when they are created."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic import command
from sqlalchemy import text

from app.core.database_guard import DatabaseGuardError
from app.core.exceptions import ServiceUnavailableError
from app.db import migration_guard
from app.db.session import DatabaseManager
from app.domain.executions import CleanupStatus, ExecutionStatus
from app.domain.runtime import RuntimeBinding, RuntimeKind
from app.domain.scanners import ClosedScannerRegistry
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.schemas.executions import ExecutionRead
from app.services.docker_endpoint import rootful_endpoint, rootless_endpoint
from app.services.docker_runtime import (
    ContainerExecutionRequest,
    DockerCliRuntime,
    RuntimeUnavailableError,
)
from tests.test_runtime_selection_and_recovery import (
    _EXEC,
    _TASK,
    _bound,
    _crash_while_running,
    _daemons,
    _execute,
    _queue,
    _row,
    _triggers,
    _worker,
    db,  # noqa: F401 - fixture
)
from tests.test_scanning_engine import _alembic_config

_IDENTITY = "SELECT runtime_kind, daemon_id, status FROM assessment_executions WHERE id=:id"


async def _identity(db: DatabaseManager, execution_id: str) -> tuple[Any, ...]:
    return tuple(await _row(db, _IDENTITY, execution_id))


@pytest.mark.parametrize("kind", list(RuntimeKind))
async def test_queued_work_is_not_moved_and_does_not_block(
    kind: RuntimeKind,
    db: DatabaseManager,
    tmp_path: Path,
) -> None:
    daemons = _daemons()
    other = next(k for k in RuntimeKind if k is not kind)
    stranded = await _queue(db, _bound(daemons, kind))  # oldest
    matching = await _queue(db, _bound(daemons, other))

    restarted = _worker(db, tmp_path, daemons, other)
    first = await restarted.process_one()
    assert first is not None and first.id == matching
    assert await restarted.process_one() is None
    await restarted.reconcile_interrupted_on_startup()

    assert await _identity(db, stranded) == (kind.value, f"{kind.value}-engine", "queued")
    assert await _row(db, _TASK, stranded) is None
    assert daemons[kind].calls == 0


async def test_replaced_daemon_does_not_claim_older_work(
    db: DatabaseManager,
    tmp_path: Path,
) -> None:
    daemons = _daemons()
    stranded = await _queue(db, RuntimeBinding(RuntimeKind.ROOTFUL, "previous-engine"))
    matching = await _queue(db, _bound(daemons, RuntimeKind.ROOTFUL))
    worker = _worker(db, tmp_path, daemons, RuntimeKind.ROOTFUL)

    first = await worker.process_one()
    assert first is not None and first.id == matching
    assert await worker.process_one() is None
    assert await _identity(db, stranded) == ("rootful", "previous-engine", "queued")


async def test_legacy_queued_row_runs_only_on_rootful_and_is_then_bound(
    db: DatabaseManager,
    tmp_path: Path,
) -> None:
    daemons = _daemons()
    legacy = await _queue(db)
    assert await _worker(db, tmp_path, daemons, RuntimeKind.ROOTLESS).process_one() is None
    assert await _identity(db, legacy) == (None, None, "queued")

    result = await _worker(db, tmp_path, daemons, RuntimeKind.ROOTFUL).process_one()
    assert result is not None and result.id == legacy
    assert (await _identity(db, legacy))[:2] == ("rootful", "rootful-engine")


@pytest.mark.parametrize("change", ["replaced", "unavailable"])
async def test_cleanup_is_never_verified_against_another_daemon(
    change: str,
    db: DatabaseManager,
    tmp_path: Path,
) -> None:
    daemons = _daemons()
    execution_id = await _crash_while_running(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    daemon = daemons[RuntimeKind.ROOTFUL]
    original, containers = daemon.daemon_id, dict(daemon.containers)
    if change == "replaced":
        daemon.daemon_id, daemon.containers = "engine-z", {}  # looks clean, proves nothing
    else:
        daemon.down = True

    worker = _worker(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    await worker.reconcile_interrupted_on_startup()
    assert await worker.retry_outstanding_cleanups() == 0
    assert (await _row(db, _TASK, execution_id))[1] == "pending"
    assert (await _row(db, _EXEC, execution_id))[2] == "failed"
    assert daemon.removed == []

    daemon.daemon_id, daemon.containers, daemon.down = original, containers, False
    assert await worker.retry_outstanding_cleanups() == 1
    assert daemon.removed == [f"cs-exec-{execution_id}"]


async def test_daemon_swapped_during_cleanup_is_not_verified(
    db: DatabaseManager,
    tmp_path: Path,
) -> None:
    daemons = _daemons()
    execution_id = await _crash_while_running(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    daemon = daemons[RuntimeKind.ROOTFUL]
    remove = daemon.stop_and_remove_container

    async def _remove_then_swap(name: str) -> None:
        await remove(name)
        daemon.daemon_id = "engine-z"

    daemon.stop_and_remove_container = _remove_then_swap  # type: ignore[assignment]
    worker = _worker(db, tmp_path, daemons, RuntimeKind.ROOTFUL)
    await worker.reconcile_interrupted_on_startup()
    assert (await _row(db, _TASK, execution_id))[1] == "pending"


async def test_cancellation_uses_the_original_daemon(
    db: DatabaseManager,
    tmp_path: Path,
) -> None:
    daemons = _daemons()
    owner = daemons[RuntimeKind.ROOTLESS]
    execution_id = await _queue(db, _bound(daemons, RuntimeKind.ROOTLESS))
    cancel = asyncio.Event()

    async def _cancel(_: ContainerExecutionRequest) -> None:
        cancel.set()

    owner.on_run = _cancel
    result = await _worker(db, tmp_path, daemons, RuntimeKind.ROOTLESS).process_one(
        cancel_event=cancel
    )

    assert result is not None and result.status is ExecutionStatus.CANCELLED
    assert result.cleanup_status is CleanupStatus.VERIFIED
    assert owner.removed == [f"cs-exec-{execution_id}"]
    assert daemons[RuntimeKind.ROOTFUL].calls == 0


async def test_launch_refuses_a_daemon_other_than_the_assigned_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _identity_of_connected(_: DockerCliRuntime) -> str:
        return "engine-z"

    async def _no_process(*_: Any, **__: Any) -> Any:
        pytest.fail("nothing may be launched")

    monkeypatch.setattr(DockerCliRuntime, "verify_daemon", _identity_of_connected)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _no_process)
    execution_id = str(uuid4())
    profile = ClosedScannerRegistry().resolve(tool_id="mock-scanner", tool_version="1.0.0").profile
    request = ContainerExecutionRequest(
        execution_id=execution_id,
        container_name=f"cs-exec-{execution_id}",
        profile=profile,
        env_vars={},
        timeout_seconds=20,
        expected_daemon_id="engine-a",
    )
    with pytest.raises(RuntimeUnavailableError, match="not the one assigned"):
        await DockerCliRuntime().run_scanner(request)


async def test_nothing_is_queued_without_a_daemon_identity(
    db: DatabaseManager,
) -> None:
    with pytest.raises(ServiceUnavailableError, match="cannot be assigned"):
        await _queue(db, RuntimeBinding(RuntimeKind.ROOTLESS, None))
    async with db.session_factory() as session:
        count = await session.scalar(text("SELECT COUNT(*) FROM assessment_executions"))
    assert count == 0


async def test_creation_and_claim_are_audited_with_identity(
    db: DatabaseManager,
    tmp_path: Path,
) -> None:
    daemons = _daemons()
    execution_id = await _queue(db, _bound(daemons, RuntimeKind.ROOTLESS))
    await _worker(db, tmp_path, daemons, RuntimeKind.ROOTLESS).process_one()

    async with db.session_factory() as session:
        rows = await session.execute(
            text(
                "SELECT event_type, json_extract(metadata_json, '$.runtime_kind'), "
                "json_extract(metadata_json, '$.daemon_id') FROM audit_events "
                "WHERE resource_id=:id AND event_type IN ('execution.queued','execution.claimed')"
            ),
            {"id": execution_id},
        )
        seen = {event: (kind, daemon) for event, kind, daemon in rows.all()}
        record = await SQLAlchemyExecutionRepository(session).get_by_id(execution_id)

    expected = ("rootless", "rootless-engine")
    assert seen == {"execution.queued": expected, "execution.claimed": expected}
    assert record is not None and (record.runtime_kind, record.daemon_id) == expected


async def test_identity_is_write_once_and_migration_preserves_triggers(
    db: DatabaseManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    daemons = _daemons()
    bound = await _queue(db, _bound(daemons, RuntimeKind.ROOTFUL))
    for column in ("daemon_id", "runtime_kind"):
        for value in ("'rootless'", "NULL"):
            with pytest.raises(Exception, match=r"write-once|CHECK"):
                await _execute(
                    db,
                    f"UPDATE assessment_executions SET {column}={value} WHERE id=:id",  # noqa: S608
                    bound,
                )

    legacy = await _queue(db)
    with pytest.raises(Exception, match="CHECK"):  # an identity needs a kind
        await _execute(db, "UPDATE assessment_executions SET daemon_id='x' WHERE id=:id", legacy)

    config = _alembic_config(str(db.engine.url))
    await db.dispose()
    with pytest.raises(DatabaseGuardError, match="have not finished"):
        await asyncio.to_thread(command.downgrade, config, "20261220_0016")
    # Only to manufacture a legacy database: the real downgrade has no way past this.
    monkeypatch.setattr(migration_guard, "require_nothing_to_lose", lambda _connection: None)
    await asyncio.to_thread(command.downgrade, config, "20261220_0016")
    before = await _triggers(db)
    await db.dispose()
    await asyncio.to_thread(command.upgrade, config, "20261220_0017")
    after = await _triggers(db)

    assert before and {name: after[name] for name in before} == before
    assert set(after) - set(before) == {"trg_executions_daemon_id_write_once"}
    assert (await _row(db, _EXEC, bound))[0] == "rootful"
    assert (await _identity(db, bound))[1] is None  # never backfilled or guessed


async def test_installed_daemons_report_distinct_stable_identities() -> None:
    endpoints = [rootful_endpoint(), rootless_endpoint()]
    if not all(endpoint.socket_path.is_socket() for endpoint in endpoints):
        pytest.skip("Both daemons are needed.")
    first = [await endpoint.verify() for endpoint in endpoints]
    assert first == [await endpoint.verify() for endpoint in endpoints]
    assert len(set(first)) == 2


def test_rust_execution_payload_matches_the_api_model() -> None:
    """The desktop denies unknown fields, so any drift makes it reject every execution."""
    source = Path(__file__).parents[2] / "src-tauri/src/backend/executions.rs"
    struct = re.search(
        r"pub struct BackendExecutionPayload \{(.*?)\n\}", source.read_text(), re.DOTALL
    )
    assert struct is not None
    assert set(re.findall(r"^\s+pub (\w+):", struct[1], re.MULTILINE)) == set(
        ExecutionRead.model_fields
    )
