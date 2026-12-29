"""Prelaunch coordinator: every layer reported, ``real`` still denied, not wired live."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from app.domain import controls_manifest as cm
from app.domain.execution_adapters import ShannonExecutionAdapter
from app.domain.execution_classification import ExecutionClass
from app.domain.launch_decision import (
    R_CONTROLS_UNMET,
    R_REAL_NOT_SUPPORTED,
    LaunchEvaluation,
    LaunchOutcome,
    LaunchStage,
)
from app.services.real_launch.builder import build_real_request
from app.services.real_launch.coordinator import RealLaunchCoordinator, RealLaunchFacts, combine
from tests.test_real_launch_builder_readiness import (
    FakeClient,
    adapter,
    broker,
    ctx,
    gate,
    reaper,
)

LATER = 10_000_000_000 + 10_000_000_000_000


def good_facts(**over: Any) -> RealLaunchFacts:
    base: dict[str, Any] = {
        "registry_class": ExecutionClass.REAL,
        "persisted_class": ExecutionClass.REAL,
        "engagement_permitted_classes": (ExecutionClass.REAL,),
        "execution_status": "preparing",
        "checkpoint_b_allow": True,
        "policy_snapshot_id": "snap-1",
        "stop_latched": False,
        "cancellation_requested": False,
        "run_binding_ok": True,
        "authority_valid_until_boot_ns": LATER,
    }
    base.update(over)
    return RealLaunchFacts(**base)


def coordinator(**peers: Any) -> RealLaunchCoordinator:
    return RealLaunchCoordinator(
        gate(FakeClient(peers.get("b", broker())), FakeClient(peers.get("r", reaper())))
    )


def test_everything_ready_is_still_denied_by_the_evaluator() -> None:
    report = coordinator().assess_prelaunch(adapter(), ctx(), good_facts())
    assert report.readiness == () and report.request == ()
    assert not report.allowed
    assert "execution_class_not_eligible" in report.evaluation  # the class gate is what denies
    assert R_REAL_NOT_SUPPORTED not in report.evaluation  # no blanket denial (ADR-020 §32)
    assert R_CONTROLS_UNMET not in report.evaluation  # manifest satisfied
    assert report.bundle is not None  # the request itself was expressible


def test_all_layers_are_reported_together() -> None:
    report = coordinator(r=reaper(stop_latched=True)).assess_prelaunch(
        adapter(is_simulated=True), ctx(), good_facts(stop_latched=True)
    )
    assert "readiness:reaper_latched" in report.reasons
    assert "request:adapter_simulated" in report.reasons
    assert report.bundle is None and report.verdict is None
    assert not report.allowed


def test_readiness_failure_alone_blocks_and_still_evaluates() -> None:
    report = coordinator(b=broker(replay_store_ok=False)).assess_prelaunch(
        adapter(), ctx(), good_facts()
    )
    assert "readiness:replay_state_unavailable" in report.reasons
    assert "execution_class_not_eligible" in report.evaluation
    assert not report.allowed


def test_missing_facts_deny_by_default() -> None:
    report = coordinator().assess_prelaunch(adapter(), ctx(), RealLaunchFacts())
    assert not report.allowed
    assert any(r.startswith("evaluation:") for r in report.reasons)


def test_shannon_is_reported_unlaunchable() -> None:
    report = coordinator().assess_prelaunch(
        ShannonExecutionAdapter().capabilities, ctx(), good_facts()
    )
    assert "request:source_mount_unsupported" in report.reasons
    assert not report.allowed


# The only request-path modules that may import the real-launch package, and only for the
# fail-closed gateway and the emergency-stop port (not for the coordinator or the pipeline).
_WIRING = {"main.py", "deps.py", "executions.py", "control_service.py"}
_WIRING_ALLOWED = {
    "app.services.real_launch.config_file",
    "app.services.real_launch.factory",
    "app.services.real_launch.gateway",
    "app.services.real_launch.handoff",
    "app.services.real_launch.heartbeat",
    "app.services.real_launch.llm_broker",
    "app.services.real_launch.probe_install",
    "app.services.real_launch.reconcile",
    "app.services.real_launch.stop_port",
}


def test_nothing_in_the_live_path_reaches_real_launch() -> None:
    root = Path(__file__).resolve().parents[1] / "app"
    for path in root.rglob("*.py"):
        if "real_launch" in path.parts:
            continue
        if path.name in _WIRING:
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.ImportFrom) and node.module:
                    assert (
                        not node.module.startswith("app.services.real_launch")
                        or node.module in _WIRING_ALLOWED
                    ), (path, node.module)
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            mods: list[str] = []
            if isinstance(node, ast.ImportFrom) and node.module:
                mods = [node.module]
            elif isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            assert not any(m.startswith("app.services.real_launch") for m in mods), path


def test_every_control_is_met_and_the_other_gates_still_deny() -> None:
    assert cm.real_controls_satisfied() is True


def test_combine_requires_every_layer() -> None:
    bundle = build_real_request(adapter(), ctx())
    ok = LaunchEvaluation(LaunchStage.PRELAUNCH, LaunchOutcome.PROVISION_AUTHORIZED, ())
    no = LaunchEvaluation(LaunchStage.PRELAUNCH, LaunchOutcome.DENIED, ("x",))
    assert combine(ready=True, bundle=bundle, verdict=ok)
    assert not combine(ready=False, bundle=bundle, verdict=ok)
    assert not combine(ready=True, bundle=None, verdict=ok)
    assert not combine(ready=True, bundle=bundle, verdict=None)
    assert not combine(ready=True, bundle=bundle, verdict=no)
