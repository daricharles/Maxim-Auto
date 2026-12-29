"""ADR-020 section 27: `real` is *creatable* for the HTTP probe alone, and still not launchable.

Temporary databases only. No Docker, no network, no flag is flipped, shipped `accepted_classes`
stays empty and nothing here starts a process.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text

from app.core.exceptions import ValidationAppError
from app.db.session import DatabaseManager
from app.domain import controls_manifest as manifest
from app.domain.execution_adapters import (
    HTTP_PROBE_ADAPTER_VERSION,
    HTTP_PROBE_TOOL_ID,
    SHANNON_ADAPTER_VERSION,
    SHANNON_TOOL_ID,
    ExecutionAdapterRegistry,
    HttpProbeExecutionAdapter,
)
from app.domain.execution_classification import (
    ELIGIBLE_EXECUTION_CLASSES,
    REAL_CREATABLE_ADAPTERS,
    REASON_ADAPTER_NOT_REGISTERED,
    REASON_CLASS_NOT_ELIGIBLE,
    REASON_ENGAGEMENT_PERMISSIONS_INVALID,
    REASON_MIXED_CLASS_RUN,
    REASON_NOT_PERMITTED_BY_ENGAGEMENT,
    ExecutionClass,
    ExecutionCreationDeniedError,
    RecordedNetworkMode,
    creation_denial_reasons,
    is_class_eligible,
)
from app.domain.launch_decision import R_CONTROLS_UNMET, R_REAL_NOT_SUPPORTED
from app.domain.runs import ToolSlotPlan
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION
from app.services.real_launch import http_probe
from tests.test_run_lifecycle_integrity import (
    _build_run_service,
    _make_env,
    _seed_clean_assessment,
)

PROBE = (HTTP_PROBE_TOOL_ID, HTTP_PROBE_ADAPTER_VERSION)
SIM = (ExecutionClass.SIMULATION,)
BOTH = (ExecutionClass.SIMULATION, ExecutionClass.REAL)
APP = Path(__file__).resolve().parent.parent / "app"


# -- the pure rule ---------------------------------------------------------------------------------


def test_the_creatable_set_is_exactly_the_probe_and_matches_its_own_identity() -> None:
    assert REAL_CREATABLE_ADAPTERS == frozenset({PROBE})
    assert (http_probe.TOOL_ID, http_probe.ADAPTER_VERSION) == PROBE
    assert http_probe.CAPABILITIES.resource_limits.max_output_bytes == http_probe.MAX_OUTPUT_BYTES
    assert HttpProbeExecutionAdapter().capabilities is http_probe.CAPABILITIES


def test_real_for_the_probe_is_creatable_when_the_engagement_permits_it() -> None:
    assert creation_denial_reasons(ExecutionClass.REAL, BOTH, adapter=PROBE) == ()


def test_the_engagement_must_still_permit_real() -> None:
    assert creation_denial_reasons(ExecutionClass.REAL, SIM, adapter=PROBE) == (
        REASON_NOT_PERMITTED_BY_ENGAGEMENT,
    )
    assert creation_denial_reasons(ExecutionClass.REAL, None, adapter=PROBE) == (
        REASON_ENGAGEMENT_PERMISSIONS_INVALID,
    )


@pytest.mark.parametrize(
    "adapter",
    [
        None,  # no adapter named: the old unconditional denial
        (SHANNON_TOOL_ID, SHANNON_ADAPTER_VERSION),  # a sidecar adapter
        ("nuclei", "3.11.1"),  # the parked scanner
        (MOCK_SCANNER_ID, MOCK_SCANNER_VERSION),  # the mock is simulation, never real
        (HTTP_PROBE_TOOL_ID, "1.0.1"),  # the right id, another version
        (HTTP_PROBE_TOOL_ID, ""),
        ("cs-http-probe", HTTP_PROBE_ADAPTER_VERSION),  # a lookalike id: exact match only
        ("HTTP-PROBE", HTTP_PROBE_ADAPTER_VERSION),
        ("", ""),
    ],
)
def test_real_is_refused_for_every_other_adapter_with_the_named_reason(
    adapter: tuple[str, str] | None,
) -> None:
    assert creation_denial_reasons(ExecutionClass.REAL, BOTH, adapter=adapter) == (
        REASON_CLASS_NOT_ELIGIBLE,
    )


def test_an_unclassified_class_is_never_creatable_even_for_the_probe() -> None:
    assert REASON_CLASS_NOT_ELIGIBLE in creation_denial_reasons(
        ExecutionClass.UNCLASSIFIED, BOTH, adapter=PROBE
    )


def test_simulation_creation_is_unchanged() -> None:
    assert creation_denial_reasons(ExecutionClass.SIMULATION, SIM) == ()
    assert creation_denial_reasons(ExecutionClass.SIMULATION, SIM, adapter=PROBE) == ()


def test_the_adapter_less_eligibility_is_still_simulation_only() -> None:
    assert ELIGIBLE_EXECUTION_CLASSES == frozenset({ExecutionClass.SIMULATION})
    assert not is_class_eligible(ExecutionClass.REAL)
    # ADR-020 §33: the launch-gate evaluators now pass the request's adapter, so `real` is
    # eligible there for the probe pair only; without an adapter it is still denied
    tree = ast.parse((APP / "domain" / "launch_decision.py").read_text())
    calls = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "creation_denial_reasons"
    ]
    assert len(calls) == 2 and all([k.arg for k in c.keywords] == ["adapter"] for c in calls)
    assert creation_denial_reasons(ExecutionClass.REAL, BOTH) == (REASON_CLASS_NOT_ELIGIBLE,)


# -- the registry ----------------------------------------------------------------------------------


def test_the_registry_classifies_the_probe_as_real_and_everything_else_as_before() -> None:
    registry = ExecutionAdapterRegistry.default()
    probe = registry.classify(tool_id=HTTP_PROBE_TOOL_ID, tool_version=HTTP_PROBE_ADAPTER_VERSION)
    assert probe.execution_class is ExecutionClass.REAL
    assert probe.network_mode is RecordedNetworkMode.INTERNAL_ONLY
    mock = registry.classify(tool_id=MOCK_SCANNER_ID, tool_version=MOCK_SCANNER_VERSION)
    assert mock.execution_class is ExecutionClass.SIMULATION
    shannon = registry.classify(tool_id=SHANNON_TOOL_ID, tool_version=SHANNON_ADAPTER_VERSION)
    assert shannon.execution_class is ExecutionClass.REAL
    ids = {c.tool_id for c in registry.list_capabilities()}
    assert ids == {MOCK_SCANNER_ID, SHANNON_TOOL_ID, HTTP_PROBE_TOOL_ID}  # no scanner added


def test_registration_gives_the_probe_no_launch_path(tmp_path: Path) -> None:
    adapter = HttpProbeExecutionAdapter()
    assert adapter.verify_readiness(image_present=True, rootless_available=True).ready is False
    with pytest.raises(ValidationAppError):
        adapter.build_execution_plan(
            execution_id="e",
            target_value="http://10.0.0.5:80",
            validated_config={},
            timeout_seconds=30,
            output_dir_host=tmp_path,
        )
    with pytest.raises(ValidationAppError):
        adapter.parse_output(stdout=b"", stderr=b"", target_value="x")
    assert adapter.validate_config({}) == {}
    with pytest.raises(ValidationAppError):
        adapter.validate_config({"args": ["--anything"]})


def test_a_real_probe_request_is_still_denied_at_the_launch_gate() -> None:
    from app.domain.launch_decision import HostnameScopeBasis
    from tests.test_launch_decisions_stage3 import _facts, _reasons, _request

    request = _request(
        execution_class=ExecutionClass.REAL,
        network_mode=RecordedNetworkMode.INTERNAL_ONLY,
        hostname_scope_basis=HostnameScopeBasis.NOT_ENFORCED,
        pinned_target_set_hash="a" * 64,
    )
    reasons = _reasons(_facts(request, engagement_permitted_classes=BOTH))
    # creatable is not launchable: the launch gate does not know the adapter and denies `real`
    assert REASON_CLASS_NOT_ELIGIBLE in reasons
    assert R_REAL_NOT_SUPPORTED not in reasons and R_CONTROLS_UNMET not in reasons


def test_the_launch_decision_still_denies_real_and_no_flag_moved() -> None:
    assert (
        R_REAL_NOT_SUPPORTED == "real_launch_not_supported" and R_CONTROLS_UNMET
    )  # constants stay
    assert manifest.real_controls_satisfied()  # all 23 True; the other gates still deny real
    false_flags = {k for k, v in manifest.REAL_REQUIRED_CONTROLS.items() if not v}
    assert false_flags == set()
    assert len(manifest.REAL_REQUIRED_CONTROLS) == 23


def test_the_shipped_reaper_accepts_no_class_and_no_image_is_approved() -> None:
    assert http_probe.APPROVED_IMAGES == ()
    text_ = (APP / "reaper" / "engine.py").read_text()
    assert "accepted_classes: frozenset[str] = frozenset()" in text_


# -- creation through the services (temporary databases) -------------------------------------------


async def _permit(db: DatabaseManager, classes: str) -> None:
    async with db.session_factory() as s:
        await s.execute(
            text("UPDATE engagements SET permitted_execution_classes_json=:v"), {"v": classes}
        )
        await s.commit()


async def _count(db: DatabaseManager, sql: str) -> int:
    async with db.session_factory() as s:
        return int((await s.execute(text(sql))).scalar_one())


async def _prepare(db: DatabaseManager, dns: Any, aid: str, tool: str, version: str) -> Any:
    async with db.session_factory() as s:
        service = _build_run_service(s, dns)._execution_service
        return await service.prepare_execution(
            assessment_id=aid, tool_id=tool, tool_version=version
        )


@pytest.mark.asyncio
async def test_a_real_probe_execution_is_created_and_recorded_as_real_not_simulation(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "probe_real.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        await _permit(db, '["simulation","real"]')
        before = await _count(db, "SELECT COUNT(*) FROM assessment_executions")
        await _prepare(db, dns, aid, HTTP_PROBE_TOOL_ID, HTTP_PROBE_ADAPTER_VERSION)
        assert await _count(db, "SELECT COUNT(*) FROM assessment_executions") == before + 1
        async with db.session_factory() as s:
            row = (
                await s.execute(
                    text(
                        "SELECT execution_class, network_mode, status, tool_id "
                        "FROM assessment_executions ORDER BY created_at DESC LIMIT 1"
                    )
                )
            ).one()
        assert tuple(row) == ("real", "internal_only", "queued", HTTP_PROBE_TOOL_ID)
        # Creation granted nothing else: no launch decision, no running state, no receipt.
        assert await _count(db, "SELECT COUNT(*) FROM execution_launch_decisions") == 0
        assert (
            await _count(db, "SELECT COUNT(*) FROM assessment_executions WHERE status='running'")
            == 0
        )
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_a_simulation_record_stays_simulation_beside_a_real_one(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "probe_vs_sim.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        await _permit(db, '["simulation","real"]')
        await _prepare(db, dns, aid, MOCK_SCANNER_ID, MOCK_SCANNER_VERSION)
        async with db.session_factory() as s:
            sims = (
                await s.execute(
                    text(
                        "SELECT execution_class, network_mode FROM assessment_executions "
                        "WHERE tool_id=:t"
                    ),
                    {"t": MOCK_SCANNER_ID},
                )
            ).all()
        assert sims and all(tuple(r) == ("simulation", "none") for r in sims)
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_the_probe_is_refused_when_the_engagement_does_not_permit_real(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "probe_unpermitted.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)  # the default permits simulation only
        before = await _count(db, "SELECT COUNT(*) FROM assessment_executions")
        with pytest.raises(ExecutionCreationDeniedError) as exc:
            await _prepare(db, dns, aid, HTTP_PROBE_TOOL_ID, HTTP_PROBE_ADAPTER_VERSION)
        assert exc.value.reason_codes == (REASON_NOT_PERMITTED_BY_ENGAGEMENT,)
        assert await _count(db, "SELECT COUNT(*) FROM assessment_executions") == before
    finally:
        await db.dispose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool", "version", "reasons", "status"),
    [
        (SHANNON_TOOL_ID, SHANNON_ADAPTER_VERSION, (REASON_CLASS_NOT_ELIGIBLE,), 409),
        (HTTP_PROBE_TOOL_ID, "9.9.9", (REASON_ADAPTER_NOT_REGISTERED,), 422),  # unknown version
        ("nuclei", "3.11.1", (REASON_ADAPTER_NOT_REGISTERED,), 422),  # not registered at all
        ("cs-http-probe", HTTP_PROBE_ADAPTER_VERSION, (REASON_ADAPTER_NOT_REGISTERED,), 422),
        ("", "", (REASON_ADAPTER_NOT_REGISTERED,), 422),
    ],
)
async def test_every_other_or_malformed_adapter_is_refused_even_when_real_is_permitted(
    tmp_path: Path, tool: str, version: str, reasons: tuple[str, ...], status: int
) -> None:
    db, dns, _ = await _make_env(tmp_path, "other_adapters.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        await _permit(db, '["simulation","real"]')
        before = await _count(db, "SELECT COUNT(*) FROM assessment_executions")
        with pytest.raises((ExecutionCreationDeniedError, ValidationAppError)) as exc:
            await _prepare(db, dns, aid, tool, version)
        if isinstance(exc.value, ExecutionCreationDeniedError):
            assert exc.value.reason_codes == reasons and exc.value.status_code in (status, None)
        assert await _count(db, "SELECT COUNT(*) FROM assessment_executions") == before
    finally:
        await db.dispose()


@pytest.mark.asyncio
async def test_a_run_may_not_mix_the_probe_with_simulation_and_other_real_tools_stay_refused(
    tmp_path: Path,
) -> None:
    db, dns, _ = await _make_env(tmp_path, "run_slots.db")
    try:
        aid, _, _ = await _seed_clean_assessment(db, dns)
        await _permit(db, '["simulation","real"]')

        def slot(i: int, tool: str, version: str) -> ToolSlotPlan:
            return ToolSlotPlan(slot_index=i, tool_id=tool, tool_version=version, tool_config={})

        async with db.session_factory() as s:
            runs = _build_run_service(s, dns)
            with pytest.raises(ExecutionCreationDeniedError) as mixed:
                await runs._require_creation_eligibility(
                    assessment_id=aid,
                    engagement_id=await _engagement_id(db),
                    tool_slots=[
                        slot(0, HTTP_PROBE_TOOL_ID, HTTP_PROBE_ADAPTER_VERSION),
                        slot(1, MOCK_SCANNER_ID, MOCK_SCANNER_VERSION),
                    ],
                    actor="t",
                    source="t",
                )
            assert REASON_MIXED_CLASS_RUN in mixed.value.reason_codes
            with pytest.raises(ExecutionCreationDeniedError) as other:
                await runs._require_creation_eligibility(
                    assessment_id=aid,
                    engagement_id=await _engagement_id(db),
                    tool_slots=[slot(0, SHANNON_TOOL_ID, SHANNON_ADAPTER_VERSION)],
                    actor="t",
                    source="t",
                )
            assert other.value.reason_codes == (REASON_CLASS_NOT_ELIGIBLE,)
            # the probe alone passes creation eligibility (no exception)
            await runs._require_creation_eligibility(
                assessment_id=aid,
                engagement_id=await _engagement_id(db),
                tool_slots=[slot(0, HTTP_PROBE_TOOL_ID, HTTP_PROBE_ADAPTER_VERSION)],
                actor="t",
                source="t",
            )
    finally:
        await db.dispose()


async def _engagement_id(db: DatabaseManager) -> str:
    async with db.session_factory() as s:
        return str((await s.execute(text("SELECT id FROM engagements LIMIT 1"))).scalar_one())
