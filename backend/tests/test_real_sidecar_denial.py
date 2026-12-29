"""ADR-020 §25: no sidecar adapter can launch as ``real`` (the proof behind ``C-SIDECAR``).

The control is satisfied by denial, in three independent layers, each tested here: the builder
refuses to express the launch, the planner's environment policy names it, and the broker (the
independent party) refuses a sidecar container whatever the backend sends. Host-free.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker import config as broker_config
from app.creation_broker.policy import BrokerPolicy, slot_policy_reason
from app.creation_broker.records import ContainerSlot
from app.domain.controls_manifest import REAL_REQUIRED_CONTROLS
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.services.real_launch import builder as b
from app.services.real_launch import http_probe as hp
from app.services.real_launch.builder import LlmGrant, RealRequestDenied, build_real_request
from tests.creation_broker_helpers import container, policy, request
from tests.test_real_launch_builder_readiness import adapter, ctx


def _with_sidecar(**over: Any) -> Any:
    """A request whose only unusual part is a sidecar container beside the scanner."""
    base = request(mode="none")
    side = container(kind="sidecar_container", slot_id="side", role="sidecar", **over)
    slots = (*base.slots[:-1], side, base.slots[-1])
    return base.model_copy(update={"slots": slots})


# -- layer 1: the builder never expresses a sidecar launch ----------------------------------------


def test_every_registered_adapter_that_needs_a_sidecar_is_refused_by_the_builder() -> None:
    caps = [c for c in ExecutionAdapterRegistry.default().list_capabilities()]
    needing = [c for c in caps if c.requires_temporal_sidecar]
    assert needing, "the registry has no sidecar adapter, so this proof would be vacuous"
    for cap in needing:
        with pytest.raises(RealRequestDenied) as exc:
            build_real_request(
                cap, ctx(llm=LlmGrant("p", "m") if cap.requires_llm_broker else None)
            )
        assert exc.value.reason in {"sidecar_unsupported", "source_mount_unsupported"}, cap.tool_id


def test_a_sidecar_only_adapter_is_refused_for_the_sidecar_itself() -> None:
    with pytest.raises(RealRequestDenied) as exc:
        build_real_request(adapter(requires_temporal_sidecar=True), ctx())
    assert exc.value.reason == "sidecar_unsupported"


def test_no_request_the_builder_makes_ever_contains_a_sidecar_slot() -> None:
    for adapter_ in (adapter(), adapter(requires_llm_broker=True)):
        bundle = build_real_request(
            adapter_, ctx(llm=LlmGrant("p", "m") if adapter_.requires_llm_broker else None)
        )
        kinds = {s.kind for s in bundle.broker_request.slots}
        assert "sidecar_container" not in kinds
        assert "sidecar_container" not in json.dumps(
            [s.canonical() for s in bundle.broker_request.slots]
        )
    assert b.SCANNER_SECURITY_PROFILE == "scanner-v1"  # the builder has only the scanner shape


# -- layer 2: the planner's environment policy names it ------------------------------------------


def test_the_probe_environment_policy_reports_a_declared_sidecar() -> None:
    from tests.test_real_launch_http_probe import image

    problems = hp.environment_violations(adapter(requires_temporal_sidecar=True), image(), None)
    assert "sidecar_declared" in problems


# -- layer 3: the broker, independent of the backend ----------------------------------------------


def test_the_broker_refuses_a_sidecar_container_by_default() -> None:
    assert BrokerPolicy().allow_sidecars is False
    req = _with_sidecar()
    assert slot_policy_reason(req, policy()) == "sidecar_denied"
    kinds = [s.kind for s in req.slots if isinstance(s, ContainerSlot)]
    assert "sidecar_container" in kinds  # the refusal is about the sidecar, not another defect
    # and the same request without the sidecar is fine, so the denial is attributable to it
    plain = request(mode="none")
    assert slot_policy_reason(plain, policy()) is None


def test_only_a_policy_object_built_in_code_can_allow_a_sidecar() -> None:
    allowed = dataclasses.replace(policy(), allow_sidecars=True)
    assert slot_policy_reason(_with_sidecar(), allowed) != "sidecar_denied"


def test_no_deployment_file_can_enable_sidecars() -> None:
    assert "allow_sidecars" not in broker_config._OPTIONAL
    assert "allow_sidecars" not in broker_config._REQUIRED
    src = Path(broker_config.__file__).read_text(encoding="utf-8")
    assert "allow_sidecars" not in src


def test_the_control_is_true_only_because_these_denials_exist() -> None:
    assert REAL_REQUIRED_CONTROLS["C-SIDECAR"] is True
    # C-SIDECAR flipped on the strength of these denials; C-LLMBROKER is the one still False
    assert [k for k, v in REAL_REQUIRED_CONTROLS.items() if not v] == ["C-LLMBROKER"]
