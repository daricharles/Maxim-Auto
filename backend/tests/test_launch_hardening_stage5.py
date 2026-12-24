"""ADR-020 Stage 5: evaluator/trigger agreement, permit revocation, orphan reporting.

Temporary databases only. No Docker, no network.
"""

from __future__ import annotations

import json
import random
import sqlite3
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from app.domain.launch_decision import canonical_json, fence_row_not_wider, sha256_hex
from app.services.audit_service import AuditService  # noqa: F401
from app.services.authority import AuthorityClock
from app.services.control_service import ControlPlane
from app.services.execution_worker import LocalExecutionWorker
from app.services.launch_permit import process_permit_authority
from app.services.tool_library_service import ToolImportCoordinator
from app.services.work_guard import WorkRegistry
from tests.test_launch_decisions_stage3 import (
    _claimed,
    _db_file,
    _decide,
    _decision_row,
    _insert,
    _rows,
)
from tests.test_launch_fence_stage4 import _fence_service
from tests.test_scanning_engine import BASE_NOW


def _prelaunch_and_artifact(path: Path, exec_id: str) -> tuple[dict[str, Any], sqlite3.Connection]:
    prelaunch = _decision_row(path, exec_id)
    spec_text = canonical_json({"final": "spec"})
    artifact = dict(_rows(path, "SELECT * FROM execution_launch_artifacts")[0])
    artifact.update(
        id=str(uuid4()),
        kind="final_spec",
        canonical_json=spec_text,
        sha256=sha256_hex(spec_text),
    )
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    _insert(conn, "execution_launch_artifacts", artifact)
    conn.commit()
    return prelaunch, conn


@pytest.mark.asyncio
async def test_the_domain_predicate_and_the_trigger_agree_on_non_widening(tmp_path: Path) -> None:
    """Generated fence rows are accepted by the trigger exactly when the predicate says so."""
    db, _, _, _, exec_id = await _claimed(tmp_path, "s5_prop.db")
    path = _db_file(tmp_path, "s5_prop.db")
    try:
        assert (await _decide(db, exec_id)).allowed
        prelaunch, conn = _prelaunch_and_artifact(path, exec_id)
        auth = prelaunch["authority_valid_until_boot_ns"]
        life = prelaunch["lifetime_deadline_boot_ns"]
        spec_hash = sha256_hex(canonical_json({"final": "spec"}))
        catalog: dict[str, list[Any]] = {
            "authority_valid_until_boot_ns": [auth - 1, auth, auth + 1, 0],
            "engagement_permitted_classes_json": [
                json.dumps(v)
                for v in (["simulation"], [], ["real"], ["real", "simulation"], ["simulation"] * 2)
            ],
            "lifetime_deadline_boot_ns": [life - 1, life + 1],
            "pins_valid_until_boot_ns": [5],
            "pinned_target_set_hash": ["a" * 64],
            "run_id": [str(uuid4())],
            "policy_snapshot_id": [None, str(uuid4())],
            "deployment_fingerprint": ["0" * 64],
            "controls_manifest_hash": ["0" * 64],
            "boot_id": ["other-boot"],
            "hostname_scope_basis": ["not_enforced", "http_host_header"],
            "provision_request_hash": ["0" * 64],
            "envelope_hash": ["0" * 64, None],
            "resource_requirements_hash": ["0" * 64],
            "adapter_id": ["other-tool"],
            "adapter_version": ["9.9.9"],
            "daemon_id": ["someone-else"],
            "runtime_kind": ["rootless" if prelaunch["runtime_kind"] != "rootless" else "rootful"],
            "network_mode": ["internal_only"],
            "execution_class": ["real"],
            "provision_decision_id": [None, str(uuid4())],
        }
        rng = random.Random(20261224)  # noqa: S311 - a seeded test generator, not cryptography
        accepted = rejected = 0
        for _ in range(400):
            row = dict(prelaunch)
            row.update(
                id=str(uuid4()),
                stage="fence",
                outcome="launch_permitted",
                provision_decision_id=prelaunch["id"],
                final_spec_hash=spec_hash,
            )
            for field in rng.sample(sorted(catalog), rng.randint(0, 3)):
                row[field] = rng.choice(catalog[field])
            expected = fence_row_not_wider(prelaunch, row)
            try:
                _insert(conn, "execution_launch_decisions", row)
                got = True
            except sqlite3.IntegrityError:
                got = False
            finally:
                conn.rollback()
            assert got == expected, (
                expected,
                {k: row[k] for k in catalog if row[k] != prelaunch[k]},
            )
            accepted += got
            rejected += not got
        assert accepted >= 20 and rejected >= 200  # both sides were genuinely exercised
        conn.close()
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_rows_the_fence_writes_always_satisfy_the_predicate(tmp_path: Path) -> None:
    db, _, _, _, exec_id = await _claimed(tmp_path, "s5_real_rows.db")
    path = _db_file(tmp_path, "s5_real_rows.db")
    try:
        assert (await _decide(db, exec_id)).allowed
        async with db.session_factory() as s:
            assert (
                await _fence_service(s, authority_s=1010.0).fence_and_start(
                    execution_id=exec_id, actor="t"
                )
            ).permitted
        rows = {
            r["stage"]: dict(r) for r in _rows(path, "SELECT * FROM execution_launch_decisions")
        }
        assert fence_row_not_wider(rows["prelaunch"], rows["fence"])
        assert (
            rows["fence"]["authority_valid_until_boot_ns"]
            < rows["prelaunch"]["authority_valid_until_boot_ns"]
        )
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_emergency_stop_makes_every_earlier_permit_unusable_but_not_later_ones(
    tmp_path: Path,
) -> None:
    from app.services.launch_permit import PermitError
    from tests.test_launch_decisions_stage3 import _make_env

    db, _, _ = await _make_env(tmp_path, "s5_stop.db")
    try:
        control = ControlPlane(
            db_manager=db,
            registry=WorkRegistry(),
            coordinator=ToolImportCoordinator(),
            broker=None,
            session_required=False,
            authority=AuthorityClock(boot_fn=lambda: 1000.0),
        )
        authority = process_permit_authority()

        def issue() -> Any:
            return authority.issue(
                execution_id="e-stop",
                fence_decision_id="d",
                final_spec_hash="0" * 64,
                execution_class="simulation",
                adapter_id="mock-scanner",
                adapter_version="1.0.0",
                runtime_kind="rootless",
                daemon_id="daemon-1",
                deployment_fingerprint="f" * 64,
                timeout_seconds=30,
            )

        before = issue()
        await control.emergency_stop("test")
        with pytest.raises(PermitError, match="revoked"):
            authority.verify_and_consume(
                before,
                execution_id="e-stop",
                adapter_id="mock-scanner",
                daemon_id="daemon-1",
                timeout_seconds=30,
            )
        # The latch, not a dead authority, blocks new launches; a later permit still verifies.
        authority.verify_and_consume(
            issue(),
            execution_id="e-stop",
            adapter_id="mock-scanner",
            daemon_id="daemon-1",
            timeout_seconds=30,
        )
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_cancelling_an_execution_revokes_its_permit(tmp_path: Path) -> None:
    from sqlalchemy import text

    from app.services.launch_permit import PermitError
    from tests.launch_helpers import seed_fence_decision
    from tests.test_run_lifecycle_integrity import _build_run_service  # noqa: F401

    db, dns, _, _, exec_id = await _claimed(tmp_path, "s5_cancel.db")
    try:
        async with db.session_factory() as s:
            ld = await seed_fence_decision(s, exec_id)
            await s.execute(
                text(
                    "UPDATE assessment_executions SET status='running', launch_decision_id=:ld, "
                    "container_id='cs-x', started_at=updated_at WHERE id=:i"
                ),
                {"ld": ld, "i": exec_id},
            )
            await s.commit()
        authority = process_permit_authority()
        permit = authority.issue(
            execution_id=exec_id,
            fence_decision_id=ld,
            final_spec_hash="0" * 64,
            execution_class="simulation",
            adapter_id="mock-scanner",
            adapter_version="1.0.0",
            runtime_kind="rootless",
            daemon_id="daemon-1",
            deployment_fingerprint="f" * 64,
            timeout_seconds=30,
        )
        from app.services.execution_worker import LocalExecutionWorker as W  # noqa: F401
        from tests.test_launch_fence_stage4 import _fence_service as _unused  # noqa: F401
        from tests.test_scanning_engine import _FakeContainerRuntime

        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=None,  # type: ignore[arg-type]
            dns_client=dns,
            worker_id="w5",
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        await worker._handle_runtime_cancellation(exec_id)
        with pytest.raises(PermitError, match="revoked"):
            authority.verify_and_consume(
                permit,
                execution_id=exec_id,
                adapter_id="mock-scanner",
                daemon_id="daemon-1",
                timeout_seconds=30,
            )
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_an_orphaned_permitting_decision_is_reported_once_and_authorizes_nothing(
    tmp_path: Path,
) -> None:
    from tests.launch_helpers import seed_fence_decision
    from tests.test_scanning_engine import _FakeContainerRuntime

    db, dns, _, _, exec_id = await _claimed(tmp_path, "s5_orphan.db")
    path = _db_file(tmp_path, "s5_orphan.db")
    try:
        async with db.session_factory() as s:
            ld = await seed_fence_decision(s, exec_id)  # permitting row, execution NOT bound
            await s.commit()
        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=_FakeContainerRuntime(),
            evidence_store=None,  # type: ignore[arg-type]
            dns_client=dns,
            worker_id="w5",
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        assert await worker._report_orphaned_launch_decisions() == 1
        assert await worker._report_orphaned_launch_decisions() == 0  # once per decision
        (event,) = _rows(
            path,
            "SELECT metadata_json FROM audit_events "
            "WHERE event_type='execution.launch_decision_orphaned'",
        )
        assert json.loads(event["metadata_json"])["decision_id"] == ld
        (row,) = _rows(path, "SELECT status, launch_decision_id FROM assessment_executions")
        assert (row["status"], row["launch_decision_id"]) == ("preparing", None)
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_an_unrecorded_prelaunch_denial_is_audited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.exc import OperationalError

    from tests.test_launch_decisions_stage3 import _service

    db, _, _, _, exec_id = await _claimed(tmp_path, "s5_audit.db")
    path = _db_file(tmp_path, "s5_audit.db")
    try:
        async with db.session_factory() as s:
            service = _service(s)
            real_flush = s.flush
            calls = {"n": 0}

            async def flaky(*a: object, **k: object) -> None:
                calls["n"] += 1
                if calls["n"] == 1:
                    raise OperationalError("flush", {}, Exception("database is locked"))
                await real_flush(*a, **k)

            monkeypatch.setattr(s, "flush", flaky)
            result = await service.decide_prelaunch(
                execution_id=exec_id,
                policy_snapshot_id="00000000-0000-4000-8000-000000000001",
                checkpoint_allowed=True,
                authority_deadline_boot_s=5000.0,
                actor="t",
            )
        assert not result.allowed and result.decision_id is None
        assert _rows(path, "SELECT 1 FROM execution_launch_decisions") == []
        events = _rows(
            path,
            "SELECT metadata_json FROM audit_events WHERE event_type='execution.launch_denied' "
            "AND resource_id=?",
            exec_id,
        )
        assert events and json.loads(events[0]["metadata_json"])["decision_recorded"] is False
    finally:
        await db.dispose()
