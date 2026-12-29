"""ADR-020 Stage 3: evaluator, canonical request, decision records, migration 0022.

Temporary databases only. No Docker, no network. `provision_authorized` is never launch
authority, and `real` is denied regardless of settings, permissions or controls input.
"""

from __future__ import annotations

import asyncio
import dataclasses
import sqlite3
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command

from app.core.database_guard import DatabaseGuardError
from app.db.session import DatabaseManager
from app.domain.controls_manifest import (
    REAL_REQUIRED_CONTROLS,
    controls_manifest_hash,
    real_controls_satisfied,
    unmet_real_controls,
)
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.domain.executions import ExecutionStatus
from app.domain.launch_decision import (
    R_BASIS_INVALID,
    R_CANCELLED,
    R_CHECKPOINT_NOT_ALLOW,
    R_CLASS_MISMATCH,
    R_CONTROLS_UNMET,
    R_NETWORK_NOT_NONE,
    R_NO_AUTHORITY,
    R_NO_TIME,
    R_NOT_PREPARING,
    R_REAL_NOT_SUPPORTED,
    R_REQUEST_HASH,
    R_RUN_BINDING,
    R_RUNTIME_IDENTITY,
    R_STAGE_NOT_AVAILABLE,
    R_STOP_LATCHED,
    HostnameScopeBasis,
    LaunchOutcome,
    LaunchStage,
    PrelaunchFacts,
    ProvisionRequest,
    evaluate,
    sha256_hex,
    simulation_resource_requirements,
)
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION
from app.services.execution_worker import LocalExecutionWorker
from app.services.launch_permission import LaunchPermissionService
from tests.conftest import BACKEND_ROOT  # noqa: F401
from tests.test_run_lifecycle_integrity import _make_env
from tests.test_scanning_engine import (
    BASE_NOW,
    _alembic_config,
    _FakeContainerRuntime,
    _seed_and_queue,
)

NOW_NS = 1_000_000_000_000
SECOND = 1_000_000_000
UUID = "00000000-0000-4000-8000-000000000001"


def _request(**overrides: object) -> ProvisionRequest:
    base: dict[str, object] = {
        "execution_id": UUID,
        "assessment_id": UUID,
        "engagement_id": UUID,
        "target_id": UUID,
        "run_id": None,
        "execution_class": ExecutionClass.SIMULATION,
        "adapter_id": MOCK_SCANNER_ID,
        "adapter_version": MOCK_SCANNER_VERSION,
        "network_mode": RecordedNetworkMode.NONE,
        "runtime_kind": "rootless",
        "daemon_id": "daemon-0001",
        "deployment_fingerprint": "f" * 64,
        "controls_manifest_hash": controls_manifest_hash(),
        "pinned_target_set_hash": None,
        "lifetime_deadline_boot_ns": NOW_NS + 60 * SECOND,
        "hostname_scope_basis": HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK,
        "boot_id": "boot-1",
        "resource_requirements": simulation_resource_requirements(
            adapter_id=MOCK_SCANNER_ID, adapter_version=MOCK_SCANNER_VERSION, timeout_seconds=60
        ),
    }
    base.update(overrides)
    return ProvisionRequest(**base)  # type: ignore[arg-type]


def _facts(request: ProvisionRequest | None = None, **overrides: object) -> PrelaunchFacts:
    request = request or _request()
    base: dict[str, object] = {
        "request": request,
        "claimed_request_hash": request.request_hash,
        "registry_class": request.execution_class,
        "persisted_class": request.execution_class,
        "engagement_permitted_classes": (ExecutionClass.SIMULATION,),
        "execution_status": "preparing",
        "checkpoint_b_allow": True,
        "policy_snapshot_id": UUID,
        "stop_latched": False,
        "cancellation_requested": False,
        "run_binding_ok": True,
        "authority_valid_until_boot_ns": NOW_NS + 3600 * SECOND,
        "now_boot_ns": NOW_NS,
    }
    base.update(overrides)
    return PrelaunchFacts(**base)  # type: ignore[arg-type]


def _reasons(facts: PrelaunchFacts) -> tuple[str, ...]:
    result = evaluate(LaunchStage.PRELAUNCH, facts)
    assert result.outcome is LaunchOutcome.DENIED
    return result.reason_codes


# --- controls manifest ------------------------------------------------------------------


def test_every_control_is_true_and_real_is_still_denied_by_the_other_gates() -> None:
    # Item 2: C-LLMBROKER flipped with the production dispatcher, so all 23 are True. The manifest
    # is necessary, not sufficient: the launch decision still answers real_launch_not_supported.
    assert {k for k, v in REAL_REQUIRED_CONTROLS.items() if not v} == set()
    assert real_controls_satisfied()
    assert unmet_real_controls() == ()
    assert len(controls_manifest_hash()) == 64
    with pytest.raises(TypeError):
        REAL_REQUIRED_CONTROLS["C-FENCE"] = True  # type: ignore[index]


# --- canonical request and hashing -------------------------------------------------------


def test_request_hash_is_deterministic_and_covers_every_field() -> None:
    a, b = _request(), _request()
    assert a.request_hash == b.request_hash == sha256_hex(a.canonical())
    assert a.canonical() == b.canonical()
    changes = {
        "execution_id": "00000000-0000-4000-8000-000000000002",
        "adapter_version": "9.9.9",
        "daemon_id": "daemon-0002",
        "deployment_fingerprint": "e" * 64,
        "lifetime_deadline_boot_ns": NOW_NS + 61 * SECOND,
        "boot_id": "boot-2",
        "run_id": "00000000-0000-4000-8000-000000000003",
    }
    for field, value in changes.items():
        assert _request(**{field: value}).request_hash != a.request_hash, field
    other = simulation_resource_requirements(
        adapter_id=MOCK_SCANNER_ID, adapter_version=MOCK_SCANNER_VERSION, timeout_seconds=61
    )
    changed = _request(resource_requirements=other)
    assert changed.resource_requirements_hash != a.resource_requirements_hash
    assert changed.envelope_hash != a.envelope_hash
    assert changed.request_hash != a.request_hash


def test_simulation_requirements_are_closed_and_networkless() -> None:
    (slot,) = _request().resource_requirements
    assert slot["kind"] == "scanner_container" and slot["network"] == "none"
    assert slot["privileged"] is False and slot["capabilities"] == [] and slot["mounts"] == []


def test_request_rejects_an_unclassified_or_inconsistent_class() -> None:
    with pytest.raises(Exception):  # noqa: B017
        _request(
            execution_class=ExecutionClass.UNCLASSIFIED, network_mode=RecordedNetworkMode.UNRECORDED
        )
    with pytest.raises(Exception):  # noqa: B017
        _request(network_mode=RecordedNetworkMode.RESTRICTED_EGRESS)


# --- evaluator ---------------------------------------------------------------------------


def test_complete_simulation_facts_authorize_provisioning_only() -> None:
    result = evaluate(LaunchStage.PRELAUNCH, _facts())
    assert result.outcome is LaunchOutcome.PROVISION_AUTHORIZED
    assert result.reason_codes == ()
    assert result.outcome is not LaunchOutcome.LAUNCH_PERMITTED


@pytest.mark.parametrize(
    "missing",
    [
        "request",
        "registry_class",
        "persisted_class",
        "execution_status",
        "checkpoint_b_allow",
        "policy_snapshot_id",
        "stop_latched",
        "cancellation_requested",
        "run_binding_ok",
        "authority_valid_until_boot_ns",
        "now_boot_ns",
        "claimed_request_hash",
    ],
)
def test_a_missing_required_fact_is_a_denial_never_a_skip(missing: str) -> None:
    facts = dataclasses.replace(_facts(), **{missing: None})
    assert f"missing_fact:{missing}" in _reasons(facts)


def test_the_fence_stage_never_authorizes_in_this_stage() -> None:
    result = evaluate(LaunchStage.FENCE, _facts())
    assert result.outcome is LaunchOutcome.DENIED
    assert result.reason_codes == (R_STAGE_NOT_AVAILABLE,)


def test_denial_conditions() -> None:
    assert R_STOP_LATCHED in _reasons(_facts(stop_latched=True))
    assert R_CANCELLED in _reasons(_facts(cancellation_requested=True))
    assert R_NOT_PREPARING in _reasons(_facts(execution_status="queued"))
    assert R_CHECKPOINT_NOT_ALLOW in _reasons(_facts(checkpoint_b_allow=False))
    assert R_CHECKPOINT_NOT_ALLOW in _reasons(_facts(policy_snapshot_id=""))
    assert R_RUN_BINDING in _reasons(_facts(run_binding_ok=False))
    assert R_CLASS_MISMATCH in _reasons(_facts(registry_class=ExecutionClass.REAL))
    assert R_REQUEST_HASH in _reasons(_facts(claimed_request_hash="0" * 64))
    assert R_RUNTIME_IDENTITY in _reasons(_facts(_request(daemon_id="")))
    assert R_RUNTIME_IDENTITY in _reasons(_facts(_request(runtime_kind="")))
    assert R_BASIS_INVALID in _reasons(
        _facts(_request(hostname_scope_basis=HostnameScopeBasis.NOT_ENFORCED))
    )
    assert "execution_class_not_permitted_by_engagement" in _reasons(
        _facts(engagement_permitted_classes=())
    )
    assert "engagement_permissions_invalid" in _reasons(_facts(engagement_permitted_classes=None))


def test_authority_expiry_and_time_budget() -> None:
    expired = _facts(authority_valid_until_boot_ns=NOW_NS)
    assert R_NO_AUTHORITY in _reasons(expired)
    past = _facts(authority_valid_until_boot_ns=NOW_NS - SECOND)
    assert R_NO_AUTHORITY in _reasons(past)
    # Lifetime already elapsed.
    assert R_NO_TIME in _reasons(_facts(_request(lifetime_deadline_boot_ns=NOW_NS)))
    # A short simulation is fine (the 30 s minimum applies to real only).
    short = _facts(_request(lifetime_deadline_boot_ns=NOW_NS + 2 * SECOND))
    assert evaluate(LaunchStage.PRELAUNCH, short).outcome is LaunchOutcome.PROVISION_AUTHORIZED


def test_real_is_denied_regardless_of_permissions_settings_or_facts() -> None:
    real = _request(
        execution_class=ExecutionClass.REAL,
        network_mode=RecordedNetworkMode.RESTRICTED_EGRESS,
        hostname_scope_basis=HostnameScopeBasis.NOT_ENFORCED,
        pinned_target_set_hash="a" * 64,
    )
    facts = _facts(
        real, engagement_permitted_classes=(ExecutionClass.SIMULATION, ExecutionClass.REAL)
    )
    reasons = _reasons(facts)
    assert "execution_class_not_eligible" in reasons
    assert (
        R_REAL_NOT_SUPPORTED not in reasons
    )  # no blanket denial (ADR-020 §32); the class gate denies
    assert R_CONTROLS_UNMET not in reasons  # all 23 controls are True (Item 2); real stays denied
    assert R_NETWORK_NOT_NONE not in reasons  # that rule is for simulation only


# --- service, worker integration and database records -----------------------------------


async def _claimed(tmp_path: Path, name: str):  # type: ignore[no-untyped-def]
    db, dns, _ = await _make_env(tmp_path, name)
    async with db.session_factory() as s:
        _, _, _, exec_id = await _seed_and_queue(s, dns)
    runtime = _FakeContainerRuntime()
    worker = LocalExecutionWorker(
        db_manager=db,
        runtime=runtime,
        evidence_store=None,  # type: ignore[arg-type]
        dns_client=dns,
        worker_id="w-stage3",
        now_fn=lambda: BASE_NOW,
        monotonic_fn=lambda: 100.0,
    )
    claimed = await worker.claim_next_queued()
    assert claimed is not None and claimed.status is ExecutionStatus.PREPARING
    return db, dns, worker, runtime, exec_id


def _service(session, **kw):  # type: ignore[no-untyped-def]
    return LaunchPermissionService(
        session,
        now_boot_fn=kw.pop("now_boot_fn", lambda: 1000.0),
        now_fn=lambda: BASE_NOW,
        boot_id_fn=lambda: "boot-test-1",
        **kw,
    )


async def _decide(db: DatabaseManager, exec_id: str, **kw):  # type: ignore[no-untyped-def]
    async with db.session_factory() as s:
        snap = (
            await s.execute(
                __import__("sqlalchemy").text(
                    "SELECT checkpoint_b_snapshot_id FROM assessment_executions WHERE id=:i"
                ),
                {"i": exec_id},
            )
        ).scalar_one()
        return await _service(s).decide_prelaunch(
            execution_id=exec_id,
            policy_snapshot_id=kw.get("snapshot", snap),
            checkpoint_allowed=kw.get("allowed", True),
            authority_deadline_boot_s=kw.get("authority", 5000.0),
            actor="test",
        )


def _db_file(tmp_path: Path, name: str) -> Path:
    return tmp_path / name


def _rows(path: Path, sql: str, *params: object) -> list[sqlite3.Row]:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_simulation_prelaunch_is_recorded_with_artifact_audit_and_no_launch(
    tmp_path: Path,
) -> None:
    db, _, _, runtime, exec_id = await _claimed(tmp_path, "s3_ok.db")
    try:
        result = await _decide(db, exec_id)
        assert result.allowed and result.decision_id is not None
        path = _db_file(tmp_path, "s3_ok.db")
        (decision,) = _rows(path, "SELECT * FROM execution_launch_decisions")
        (artifact,) = _rows(path, "SELECT * FROM execution_launch_artifacts")
        assert decision["stage"] == "prelaunch" and decision["outcome"] == "provision_authorized"
        assert decision["execution_class"] == "simulation" and decision["network_mode"] == "none"
        assert decision["hostname_scope_basis"] == "not_applicable_no_network"
        assert decision["controls_manifest_hash"] == controls_manifest_hash()
        assert artifact["kind"] == "provision_request"
        assert decision["provision_request_hash"] == artifact["sha256"] == result.request_hash
        assert sha256_hex(artifact["canonical_json"]) == artifact["sha256"]
        assert decision["lifetime_deadline_boot_ns"] <= decision["authority_valid_until_boot_ns"]
        events = {
            r["event_type"]
            for r in _rows(path, "SELECT event_type FROM audit_events WHERE resource_id=?", exec_id)
        }
        assert {"execution.provision_requested", "execution.provision_authorized"} <= events
        # Not launch authority: the execution is still preparing and nothing was started.
        (state,) = _rows(path, "SELECT status, allows_execution FROM assessment_executions")
        assert (state["status"], state["allows_execution"]) == ("preparing", 0)
        assert runtime.run_requests == []
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_a_stop_latch_denies_and_records_a_denied_decision(tmp_path: Path) -> None:
    db, _, _, runtime, exec_id = await _claimed(tmp_path, "s3_stop.db")
    try:
        path = _db_file(tmp_path, "s3_stop.db")
        conn = sqlite3.connect(path)
        conn.execute("INSERT OR REPLACE INTO control_state (id, stop_latched) VALUES (1, 1)")
        conn.commit()
        conn.close()
        result = await _decide(db, exec_id)
        assert not result.allowed and R_STOP_LATCHED in result.evaluation.reason_codes
        (decision,) = _rows(
            path, "SELECT outcome, reason_codes_json FROM execution_launch_decisions"
        )
        assert decision["outcome"] == "denied" and R_STOP_LATCHED in decision["reason_codes_json"]
        events = {
            r["event_type"]
            for r in _rows(path, "SELECT event_type FROM audit_events WHERE resource_id=?", exec_id)
        }
        assert "execution.launch_denied" in events
        assert runtime.run_requests == []
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_expired_authority_and_failed_checkpoint_deny(tmp_path: Path) -> None:
    db, _, _, _, exec_id = await _claimed(tmp_path, "s3_auth.db")
    try:
        result = await _decide(db, exec_id, authority=500.0)  # before "now" (1000 s)
        assert not result.allowed and R_NO_AUTHORITY in result.evaluation.reason_codes
    finally:
        await db.dispose()
    db, _, _, _, exec_id = await _claimed(tmp_path, "s3_cp.db")
    try:
        result = await _decide(db, exec_id, allowed=False)
        assert not result.allowed and R_CHECKPOINT_NOT_ALLOW in result.evaluation.reason_codes
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_a_real_row_is_denied_even_with_real_permitted_and_is_recorded(
    tmp_path: Path,
) -> None:
    db, _, _, runtime, exec_id = await _claimed(tmp_path, "s3_real.db")
    try:
        path = _db_file(tmp_path, "s3_real.db")
        # Make the row `real` on this temporary database only (the class is immutable in
        # production) and permit `real` on its engagement. It must still be denied.
        conn = sqlite3.connect(path)
        conn.execute("DROP TRIGGER trg_executions_class_immutable_update")
        conn.execute(
            "UPDATE assessment_executions SET tool_id='shannon', tool_version='0.0.0-ccd96a28', "
            "execution_class='real', network_mode='restricted_egress'"
        ) if False else conn.execute(
            "UPDATE assessment_executions SET execution_class='real', "
            "network_mode='restricted_egress'"
        )
        conn.execute(
            'UPDATE engagements SET permitted_execution_classes_json=\'["simulation","real"]\''
        )
        conn.commit()
        conn.close()
        result = await _decide(db, exec_id)
        assert not result.allowed
        reasons = set(result.evaluation.reason_codes)
        assert {"execution_class_not_eligible", R_CLASS_MISMATCH} <= reasons
        (decision,) = _rows(path, "SELECT outcome, execution_class FROM execution_launch_decisions")
        assert (decision["outcome"], decision["execution_class"]) == ("denied", "real")
        assert runtime.run_requests == []
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_worker_records_the_decision_before_running_and_denial_blocks_launch(
    tmp_path: Path,
) -> None:
    from app.services.evidence_store import LocalEvidenceStore

    # Allowed: the normal simulation path completes and has exactly one prelaunch decision.
    db, dns, _ = await _make_env(tmp_path, "s3_worker.db")
    try:
        async with db.session_factory() as s:
            _, _, _, exec_id = await _seed_and_queue(s, dns)
        runtime = _FakeContainerRuntime()
        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=runtime,
            evidence_store=LocalEvidenceStore(tmp_path / "evidence"),
            dns_client=dns,
            worker_id="w-s3",
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        claimed = await worker.claim_next_queued()
        assert claimed is not None
        final = await worker.execute_claimed(exec_id)
        assert final.status is ExecutionStatus.COMPLETED and len(runtime.run_requests) == 1
        path = _db_file(tmp_path, "s3_worker.db")
        decisions = _rows(
            path, "SELECT stage, outcome FROM execution_launch_decisions ORDER BY stage DESC"
        )
        assert [(d["stage"], d["outcome"]) for d in decisions] == [
            ("prelaunch", "provision_authorized"),
            ("fence", "launch_permitted"),
        ]
    finally:
        await db.dispose()

    # Denied (stop latched after the claim): the execution fails and nothing is started.
    db, dns, _ = await _make_env(tmp_path, "s3_worker_deny.db")
    try:
        async with db.session_factory() as s:
            _, _, _, exec_id = await _seed_and_queue(s, dns)
        runtime = _FakeContainerRuntime()
        worker = LocalExecutionWorker(
            db_manager=db,
            runtime=runtime,
            evidence_store=LocalEvidenceStore(tmp_path / "evidence2"),
            dns_client=dns,
            worker_id="w-s3b",
            now_fn=lambda: BASE_NOW,
            monotonic_fn=lambda: 100.0,
        )
        assert await worker.claim_next_queued() is not None
        path = _db_file(tmp_path, "s3_worker_deny.db")
        conn = sqlite3.connect(path)
        conn.execute("INSERT OR REPLACE INTO control_state (id, stop_latched) VALUES (1, 1)")
        conn.commit()
        conn.close()
        final = await worker.execute_claimed(exec_id)
        assert final.status is ExecutionStatus.FAILED
        assert runtime.run_requests == []
        (decision,) = _rows(
            path, "SELECT outcome, reason_codes_json FROM execution_launch_decisions"
        )
        assert decision["outcome"] == "denied" and R_STOP_LATCHED in decision["reason_codes_json"]
    finally:
        await db.dispose()


# --- migration 0022 triggers ------------------------------------------------------------


def _decision_row(path: Path, exec_id: str) -> dict[str, object]:
    (row,) = _rows(path, "SELECT * FROM execution_launch_decisions WHERE execution_id=?", exec_id)
    return dict(row)


def _insert(conn: sqlite3.Connection, table: str, row: dict[str, object]) -> None:
    cols = ", ".join(row)
    marks = ", ".join(f":{c}" for c in row)
    conn.execute(f"INSERT INTO {table} ({cols}) VALUES ({marks})", row)  # noqa: S608


@pytest.mark.asyncio
async def test_decision_and_artifact_triggers(tmp_path: Path) -> None:
    db, _, _, _, exec_id = await _claimed(tmp_path, "s3_trg.db")
    try:
        result = await _decide(db, exec_id)
        assert result.allowed
        path = _db_file(tmp_path, "s3_trg.db")
        base = _decision_row(path, exec_id)
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")

        # Append-only.
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE execution_launch_decisions SET outcome='denied'")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM execution_launch_decisions")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE execution_launch_artifacts SET sha256=sha256")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM execution_launch_artifacts")

        def fence(**over: object) -> dict[str, object]:
            row = dict(base)
            row.update(id=str(uuid4()), stage="fence", outcome="denied")
            row.update(over)
            return row

        # A matching denied fence row is accepted, so each failure below is the named rule.
        ok = fence()
        _insert(conn, "execution_launch_decisions", ok)
        conn.rollback()
        for over in (
            {"execution_class": "real"},
            {"network_mode": "restricted_egress"},
            {"adapter_id": "other-tool"},
            {"adapter_version": "9.9.9"},
            {"daemon_id": "someone-else"},
            {"runtime_kind": "rootless"},
            {"run_id": str(uuid4())},
            {"assessment_id": str(uuid4())},
            {"engagement_id": str(uuid4())},
            {"target_id": str(uuid4())},
        ):
            with pytest.raises(
                sqlite3.IntegrityError,
                match=r"must match its preparing execution|snapshot must belong",
            ):
                _insert(conn, "execution_launch_decisions", fence(**over))
            conn.rollback()
        with pytest.raises(sqlite3.IntegrityError, match="snapshot must belong"):
            _insert(conn, "execution_launch_decisions", fence(policy_snapshot_id=str(uuid4())))
        conn.rollback()
        # One decision per execution and stage.
        with pytest.raises(sqlite3.IntegrityError):
            _insert(conn, "execution_launch_decisions", {**base, "id": str(uuid4())})
        conn.rollback()
        # Stage/outcome pairing.
        with pytest.raises(sqlite3.IntegrityError):
            _insert(
                conn,
                "execution_launch_decisions",
                fence(outcome="provision_authorized"),
            )
        conn.rollback()
        # A permitting fence row must not widen its prelaunch decision (here: no final spec).
        bogus = fence(
            outcome="launch_permitted", provision_request_hash=base["provision_request_hash"]
        )
        with pytest.raises(
            sqlite3.IntegrityError,
            match=r"must not widen its prelaunch|must bind its stored final spec",
        ):
            _insert(conn, "execution_launch_decisions", bogus)
        conn.rollback()

        # Artifacts: only for a matching preparing execution; one per kind; bounded; JSON.
        art = dict(_rows(path, "SELECT * FROM execution_launch_artifacts")[0])
        art.update(id=str(uuid4()), kind="final_spec")
        _insert(conn, "execution_launch_artifacts", art)
        conn.rollback()
        for over in ({"assessment_id": str(uuid4())}, {"target_id": str(uuid4())}):
            with pytest.raises(sqlite3.IntegrityError, match="must match its preparing execution"):
                _insert(conn, "execution_launch_artifacts", {**art, **over})
            conn.rollback()
        with pytest.raises(sqlite3.IntegrityError):  # duplicate kind
            _insert(conn, "execution_launch_artifacts", {**art, "kind": "provision_request"})
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            _insert(conn, "execution_launch_artifacts", {**art, "canonical_json": "not json"})
        conn.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            _insert(conn, "execution_launch_artifacts", {**art, "kind": "bogus"})
        conn.rollback()
        conn.close()
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_records_cannot_be_written_for_a_queued_execution(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "s3_queued.db")
    try:
        async with db.session_factory() as s:
            _, _, _, exec_id = await _seed_and_queue(s, dns)
        path = _db_file(tmp_path, "s3_queued.db")
        ex = _rows(
            path, "SELECT assessment_id, engagement_id, target_id FROM assessment_executions"
        )[0]
        conn = sqlite3.connect(path)
        with pytest.raises(sqlite3.IntegrityError, match="must match its preparing execution"):
            conn.execute(
                "INSERT INTO execution_launch_artifacts (id, execution_id, assessment_id, "
                "engagement_id, target_id, kind, canonical_json, sha256, boot_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, 'provision_request', '{}', ?, 'b', '2026-12-24')",
                (
                    str(uuid4()),
                    exec_id,
                    ex["assessment_id"],
                    ex["engagement_id"],
                    ex["target_id"],
                    "a" * 64,
                ),
            )
        conn.close()
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_0022_downgrade_refuses_with_rows_and_roundtrips_when_empty(tmp_path: Path) -> None:
    db, _, _, _, exec_id = await _claimed(tmp_path, "s3_down.db")
    cfg = _alembic_config(f"sqlite+aiosqlite:///{tmp_path / 's3_down.db'}")
    try:
        await _decide(db, exec_id)
    finally:
        await db.dispose()
    # An active execution is refused by the shared guard first.
    with pytest.raises(DatabaseGuardError, match="Downgrade refused"):
        await asyncio.to_thread(command.downgrade, cfg, "20261224_0021")

    # With rows present on a finished execution it is still refused, naming the evidence.
    path = tmp_path / "s3_down.db"
    conn = sqlite3.connect(path)
    conn.execute("DROP TRIGGER trg_executions_class_immutable_update")  # temp DB only
    conn.execute(
        "UPDATE assessment_executions SET status='failed', cleanup_status='verified', "
        "finished_at=created_at"
    )
    for (trigger,) in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='execution_cleanup_tasks'"
    ).fetchall():
        conn.execute(f"DROP TRIGGER {trigger}")
    conn.execute(
        "UPDATE execution_cleanup_tasks SET state='verified'"
    )  # temp DB only: isolate the 0022 refusal
    conn.commit()
    conn.close()
    with pytest.raises(DatabaseGuardError, match="launch decisions or artifacts exist"):
        await asyncio.to_thread(command.downgrade, cfg, "20261224_0021")

    # A fresh database with no rows downgrades and upgrades cleanly.
    fresh = tmp_path / "s3_fresh.db"
    fcfg = _alembic_config(f"sqlite+aiosqlite:///{fresh}")
    await asyncio.to_thread(command.upgrade, fcfg, "head")
    await asyncio.to_thread(command.downgrade, fcfg, "20261224_0021")
    names = {r[0] for r in _rows(fresh, "SELECT name FROM sqlite_master")}
    assert "execution_launch_decisions" not in names
    assert not {n for n in names if n.startswith("trg_launch_")}
    await asyncio.to_thread(command.upgrade, fcfg, "head")
    names = {r[0] for r in _rows(fresh, "SELECT name FROM sqlite_master")}
    assert {"execution_launch_decisions", "execution_launch_artifacts"} <= names


@pytest.mark.asyncio
async def test_any_database_failure_while_recording_is_a_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.exc import OperationalError

    db, _, _, runtime, exec_id = await _claimed(tmp_path, "s3_dbfail.db")
    try:
        async with db.session_factory() as s:
            service = _service(s)

            async def broken_flush(*_a: object, **_k: object) -> None:
                raise OperationalError("flush", {}, Exception("database is locked"))

            monkeypatch.setattr(s, "flush", broken_flush)
            result = await service.decide_prelaunch(
                execution_id=exec_id,
                policy_snapshot_id=UUID,
                checkpoint_allowed=True,
                authority_deadline_boot_s=5000.0,
                actor="test",
            )
        assert not result.allowed and result.decision_id is None
        assert "decision_record_failed" in result.evaluation.reason_codes
        assert (
            _rows(_db_file(tmp_path, "s3_dbfail.db"), "SELECT 1 FROM execution_launch_decisions")
            == []
        )
        assert runtime.run_requests == []
    finally:
        await db.dispose()
