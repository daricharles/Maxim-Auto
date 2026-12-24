"""Execution results API: findings by assessment, logs, evidence integrity and reports.

Runs the real worker with a deterministic fake container runtime (no Docker) against a real
migrated SQLite database, then exercises the read-only results endpoints.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.api.deps import get_dns_client, get_runtime_factory
from app.core.config import Settings
from app.db.session import DatabaseManager
from app.domain.executions import ExecutionStatus
from app.main import create_app
from app.repositories.finding_repository import SQLAlchemyEvidenceRepository
from app.services.evidence_store import LocalEvidenceStore
from app.services.execution_worker import LocalExecutionWorker
from tests.conftest import StubRuntimeFactory
from tests.test_scanning_engine import (
    BASE_NOW,
    _alembic_config,
    _FakeContainerRuntime,
    _FakeDNSClient,
    _seed_and_queue,
)

TOKEN = "results-test-token-0123456789abcdef"
HEADERS = {"Authorization": f"Bearer {TOKEN}"}


async def _setup(tmp_path: Path, runtime: _FakeContainerRuntime) -> dict[str, Any]:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'results.db'}"
    await asyncio.to_thread(command.upgrade, _alembic_config(db_url), "head")
    db = DatabaseManager(db_url)
    dns = _FakeDNSClient()
    async with db.session_factory() as s:
        assessment, _, _, exec_id = await _seed_and_queue(s, dns)
    worker = LocalExecutionWorker(
        db_manager=db,
        runtime=runtime,
        evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
        dns_client=dns,
        worker_id="results-worker",
        now_fn=lambda: BASE_NOW,
        monotonic_fn=lambda: 100.0,
    )
    assert await worker.claim_next_queued() is not None
    final = await worker.execute_claimed(exec_id)
    settings = Settings(
        env="testing",
        database_url=db_url,
        work_dir=tmp_path,
        api_token=SecretStr(TOKEN),
    )
    app = create_app(settings=settings, db_manager=db, enable_execution_worker=False)
    app.dependency_overrides[get_dns_client] = lambda: dns
    app.dependency_overrides[get_runtime_factory] = StubRuntimeFactory
    return {"db": db, "app": app, "assessment": assessment, "exec_id": exec_id, "final": final}


@pytest.mark.asyncio
async def test_completed_mock_run_results_logs_integrity_and_report(tmp_path: Path) -> None:
    ctx = await _setup(tmp_path, _FakeContainerRuntime(stderr=b"mock warning"))
    db: DatabaseManager = ctx["db"]
    aid, eid = ctx["assessment"].id, ctx["exec_id"]
    assert ctx["final"].status is ExecutionStatus.COMPLETED
    try:
        async with AsyncClient(transport=ASGITransport(app=ctx["app"]), base_url="http://t") as c:
            # Authentication is mandatory on every new route.
            for path in (
                f"/api/v1/assessments/{aid}/executions",
                f"/api/v1/assessments/{aid}/findings",
                f"/api/v1/assessments/{aid}/report",
                f"/api/v1/executions/{eid}/logs",
            ):
                assert (await c.get(path)).status_code == 401

            runs = (await c.get(f"/api/v1/assessments/{aid}/executions", headers=HEADERS)).json()
            assert runs["total"] == 1 and runs["items"][0]["status"] == "completed"

            found = (await c.get(f"/api/v1/assessments/{aid}/findings", headers=HEADERS)).json()
            assert found["total"] == 2
            assert all(f["is_simulated"] and f["assessment_id"] == aid for f in found["items"])
            assert all(f["execution_id"] == eid for f in found["items"])

            logs = (await c.get(f"/api/v1/executions/{eid}/logs", headers=HEADERS)).json()
            streams = {s["kind"]: s for s in logs["streams"]}
            assert set(streams) == {"structured_output", "stderr_raw"}
            assert streams["stderr_raw"]["content"] == "mock warning"
            assert all(s["integrity_verified"] for s in streams.values())
            assert json.loads(streams["structured_output"]["content"])  # real captured output
            assert "storage" not in json.dumps(logs)

            ev_id = streams["structured_output"]["evidence_id"]
            ok = (
                await c.get(f"/api/v1/executions/{eid}/evidence/{ev_id}/verify", headers=HEADERS)
            ).json()
            assert ok["verified"] is True

            report = (await c.get(f"/api/v1/assessments/{aid}/report", headers=HEADERS)).json()[
                "report"
            ]
            assert report["overview"]["finding_total"] == 2
            assert report["overview"]["latest_outcome"] == "completed"
            assert report["target_and_scope"]["target_value"] == "app.example.com"
            assert report["authorization_and_policy"]["checkpoint_a_outcome"] == "allow"
            assert report["tools"] == [{"tool_id": "mock-scanner", "tool_version": "1.0.0"}]
            assert sum(report["severity_counts"].values()) == 2
            grouped = sum(len(v) for v in report["findings_by_severity"].values())
            assert grouped == 2 and report["notice"] and "mock scanner" in report["notice"]
            assert all(e["integrity_verified"] for e in report["evidence"])
            rendered = json.dumps(report)
            for forbidden in ("tool_config", "container_id", "daemon_id", TOKEN, "storage_relpath"):
                assert forbidden not in rendered

            # Tamper with stored bytes: integrity must fail closed everywhere.
            async with db.session_factory() as s:
                rec = await SQLAlchemyEvidenceRepository(s).get_by_id(ev_id)
            assert rec is not None
            (tmp_path / "evidence" / rec.storage_relpath).write_bytes(b"tampered")

            bad = (
                await c.get(f"/api/v1/executions/{eid}/evidence/{ev_id}/verify", headers=HEADERS)
            ).json()
            assert bad["verified"] is False
            logs2 = (await c.get(f"/api/v1/executions/{eid}/logs", headers=HEADERS)).json()
            tampered = next(s for s in logs2["streams"] if s["evidence_id"] == ev_id)
            assert tampered["integrity_verified"] is False and tampered["content"] is None
            report2 = (await c.get(f"/api/v1/assessments/{aid}/report", headers=HEADERS)).json()[
                "report"
            ]
            assert [e["integrity_verified"] for e in report2["evidence"]].count(False) == 1
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_failed_run_reports_failure_without_fabricated_findings(tmp_path: Path) -> None:
    ctx = await _setup(tmp_path, _FakeContainerRuntime(exit_code=3, stdout=b"not json"))
    db: DatabaseManager = ctx["db"]
    aid = ctx["assessment"].id
    try:
        async with AsyncClient(transport=ASGITransport(app=ctx["app"]), base_url="http://t") as c:
            assert ctx["final"].status is ExecutionStatus.FAILED
            found = (await c.get(f"/api/v1/assessments/{aid}/findings", headers=HEADERS)).json()
            assert found["total"] == 0
            report = (await c.get(f"/api/v1/assessments/{aid}/report", headers=HEADERS)).json()[
                "report"
            ]
            assert report["overview"]["latest_outcome"] == "failed"
            assert report["overview"]["finding_total"] == 0
            # The class comes from the persisted execution, so a zero-finding simulation is
            # still labelled simulated (ADR-020 section 11), with no fabricated findings.
            assert report["overview"]["simulated"] is True
            assert report["notice"] is not None
            assert report["executions"][0]["exit_code"] == 3
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_unknown_and_mismatched_ids_return_404(tmp_path: Path) -> None:
    ctx = await _setup(tmp_path, _FakeContainerRuntime())
    db: DatabaseManager = ctx["db"]
    missing = "00000000-0000-4000-8000-000000000000"
    eid = ctx["exec_id"]
    try:
        async with AsyncClient(transport=ASGITransport(app=ctx["app"]), base_url="http://t") as c:
            for path in (
                f"/api/v1/assessments/{missing}/executions",
                f"/api/v1/assessments/{missing}/findings",
                f"/api/v1/assessments/{missing}/report",
                f"/api/v1/executions/{missing}/logs",
                f"/api/v1/executions/{eid}/evidence/{missing}/verify",
            ):
                assert (await c.get(path, headers=HEADERS)).status_code == 404, path
            assert (
                await c.get("/api/v1/executions/not-a-uuid/logs", headers=HEADERS)
            ).status_code == 422
    finally:
        await db.dispose()
