"""Request expiry, idempotency, session enforcement and the control routes (ADR-016)."""

from __future__ import annotations

import asyncio
import os
import signal
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings
from app.db.session import DatabaseManager
from app.main import create_app
from app.services.repository_analyzer.git_cloner import GitCloner
from app.services.repository_analyzer.workspace import RepositoryWorkspaceManager
from app.services.work_guard import EmergencyStopActiveError, WorkRegistry
from tests.conftest import AUTH_HEADERS

ENGAGEMENTS = "/api/v1/engagements"


@asynccontextmanager
async def _client(
    settings: Settings, db: DatabaseManager, **overrides: Any
) -> AsyncIterator[AsyncClient]:
    app = create_app(settings=settings.model_copy(update=overrides), db_manager=db)
    async with (
        app.router.lifespan_context(app),
        AsyncClient(
            transport=ASGITransport(app=app), base_url="http://127.0.0.1:8000", headers=AUTH_HEADERS
        ) as client,
    ):
        yield client


def _meta(key: str | None = None, *, seconds: float = 30) -> dict[str, str]:
    return {
        "Idempotency-Key": key or str(uuid4()),
        "X-Request-Expires-At": str(int((time.time() + seconds) * 1000)),
    }


async def _count(client: AsyncClient) -> int:
    return int((await client.get(ENGAGEMENTS)).json()["total"])


async def test_duplicates_never_run_twice(
    test_settings: Settings, migrated_db_manager: DatabaseManager
) -> None:
    async with _client(test_settings, migrated_db_manager) as client:
        key = str(uuid4())
        first = await client.post(ENGAGEMENTS, json={"name": "One"}, headers=_meta(key))
        again = await client.post(ENGAGEMENTS, json={"name": "One"}, headers=_meta(key))
        other = await client.post(ENGAGEMENTS, json={"name": "Two"}, headers=_meta(key))
        outcome = await client.get(f"/api/v1/control/requests/{key}")

        assert first.status_code == 201
        assert again.status_code == 409
        assert again.json()["error"]["code"] == "duplicate_request"
        assert other.status_code == 422
        assert outcome.json()["state"] == "completed"
        assert outcome.json()["resource_id"] == first.json()["id"]
        assert await _count(client) == 1


async def test_concurrent_duplicates_create_one_resource(
    test_settings: Settings, migrated_db_manager: DatabaseManager
) -> None:
    async with _client(test_settings, migrated_db_manager) as client:
        headers = _meta()
        responses = await asyncio.gather(
            *(client.post(ENGAGEMENTS, json={"name": "Once"}, headers=headers) for _ in range(5))
        )
        assert sorted(r.status_code for r in responses) == [201, 409, 409, 409, 409]
        assert await _count(client) == 1


async def test_expired_request_is_not_performed(
    test_settings: Settings, migrated_db_manager: DatabaseManager
) -> None:
    async with _client(test_settings, migrated_db_manager) as client:
        late = await client.post(ENGAGEMENTS, json={"name": "Late"}, headers=_meta(seconds=-1))
        far = await client.post(ENGAGEMENTS, json={"name": "Far"}, headers=_meta(seconds=3600))
        assert late.json()["error"]["code"] == "request_expired"
        assert far.json()["error"]["code"] == "request_metadata_invalid"
        assert await _count(client) == 0


async def test_session_is_required_in_system_mode_and_stop_is_exempt(
    test_settings: Settings, migrated_db_manager: DatabaseManager
) -> None:
    async with _client(test_settings, migrated_db_manager, require_session=True) as client:
        bare = await client.post(ENGAGEMENTS, json={"name": "x"}, headers=_meta())
        assert bare.status_code == 403

        acquired = (await client.post("/api/v1/control/session")).json()
        session = {
            "X-CS-Session-Id": acquired["session_id"],
            "X-CS-Session-Epoch": str(acquired["epoch"]),
            "X-CS-Session-Secret": acquired["secret"],
        }
        assert (await client.post("/api/v1/control/session")).status_code == 409
        assert (await client.put("/api/v1/control/session", headers=session)).status_code == 204
        no_metadata = await client.post(ENGAGEMENTS, json={"name": "x"}, headers=session)
        assert no_metadata.json()["error"]["code"] == "request_metadata_required"
        ok = await client.post(ENGAGEMENTS, json={"name": "x"}, headers=session | _meta())
        assert ok.status_code == 201

        # No session, no request ID, no expiry: a stop is always accepted.
        stopped = await client.post("/api/v1/control/emergency-stop", json={"reason": "test"})
        assert stopped.status_code == 200 and stopped.json()["state"] == "stopped"
        refused = await client.post("/api/v1/control/emergency-stop/reset", headers=_meta())
        assert refused.status_code == 403


async def test_latched_stop_refuses_new_work_until_reset(
    test_settings: Settings, migrated_db_manager: DatabaseManager
) -> None:
    async with _client(test_settings, migrated_db_manager) as client:
        await client.post("/api/v1/control/emergency-stop", json={"reason": "test"})
        refused = await client.post(
            "/api/v1/tools/import", json={"repository_url": "https://example.com/o/r"}
        )
        assert refused.status_code == 409
        assert refused.json()["error"]["code"] == "emergency_stop_active"
        reset = await client.post("/api/v1/control/emergency-stop/reset")
        assert reset.json() == {"state": "idle", "latched": False, "items": [], "active_work": 0}
        assert (await client.post("/api/v1/control/emergency-stop/reset")).status_code == 409


async def test_health_reports_the_transport_contract(
    test_settings: Settings, migrated_db_manager: DatabaseManager
) -> None:
    async with _client(test_settings, migrated_db_manager) as client:
        body = (await client.get("/api/v1/health")).json()
    assert (body["transport"], body["api_contract"]) == ("development_tcp", 1)


async def test_stop_cancels_in_process_work() -> None:
    registry = WorkRegistry()
    finished = False

    async def slow() -> None:
        nonlocal finished
        await asyncio.sleep(30)
        finished = True

    waiting = asyncio.create_task(registry.run_cancellable("llm_test", "1", slow()))
    await asyncio.sleep(0.05)
    registry.cancel_all()
    with pytest.raises(EmergencyStopActiveError):
        await waiting
    assert not finished and registry.active() == []


async def test_cancelling_git_kills_the_processes_it_started(tmp_path: Path) -> None:
    pid_file = tmp_path / "helper.pid"
    fake_git = tmp_path / "git"
    fake_git.write_text(f"#!/bin/sh\nsleep 60 &\necho $! > {pid_file}\nwait\n")
    fake_git.chmod(0o700)
    cloner = GitCloner(RepositoryWorkspaceManager(tmp_path / "work"))
    cancel = asyncio.Event()
    run = asyncio.create_task(
        cloner._run_git(
            [str(fake_git)], cwd=tmp_path, timeout_seconds=30, cancel_event=cancel, step_name="t"
        )
    )
    while not pid_file.exists() or not pid_file.read_text().strip():  # noqa: ASYNC110
        await asyncio.sleep(0.02)
    helper = int(pid_file.read_text())

    cancel.set()
    with pytest.raises(Exception, match="cancelled"):
        await run

    for _ in range(100):
        try:
            os.kill(helper, 0)
        except ProcessLookupError:
            return
        if Path(f"/proc/{helper}/stat").read_text().split()[2] == "Z":  # noqa: ASYNC240
            return
        await asyncio.sleep(0.02)
    os.kill(helper, signal.SIGKILL)
    pytest.fail("the helper process survived cancellation")
