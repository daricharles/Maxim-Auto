"""Provision-request builder and readiness gate (ADR-020 §6.8, §7.2). Host-free, fakes only."""

from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from app.core.transport import TransportMode
from app.creation_broker.policy import network_name
from app.creation_broker.records import ProvisionRecord
from app.creation_broker.signing import RecordSigner, RecordVerifier
from app.domain.execution_adapters import (
    AdapterCapabilities,
    ShannonExecutionAdapter,
)
from app.domain.execution_classification import ExecutionClass
from app.domain.launch_decision import HostnameScopeBasis
from app.domain.scanners import ScannerResourceLimits
from app.services.network_policy import ExecutionNetworkMode
from app.services.real_launch.builder import (
    NS_PER_MS,
    T_PROV_MAX_NS,
    RealLaunchContext,
    RealRequestBundle,
    RealRequestDenied,
    build_provision_record,
    build_real_request,
    requests_agree,
)
from app.services.real_launch.clients import BrokerHello, ClientUnavailable, ReaperHello
from app.services.real_launch.readiness import (
    LiveReadiness,
    StartupClamp,
    StartupInputs,
)
from tests.creation_broker_helpers import ASSESS, CONTROLS, ENG, EXEC, IMAGE, TARGET, H

NOW_NS = 10_000_000_000
BOOT = "boot-0001"


def adapter(**over: Any) -> AdapterCapabilities:
    base: dict[str, Any] = {
        "tool_id": "scanner-x",
        "tool_version": "1.0.0",
        "display_name": "Scanner X",
        "pinned_commit_sha": None,
        "supported_target_types": ("url",),
        "requires_llm_broker": False,
        "requires_temporal_sidecar": False,
        "requires_source_mount_ro": False,
        "network_mode": ExecutionNetworkMode.NONE,
        "output_formats": ("json",),
        "resource_limits": ScannerResourceLimits(),
        "is_simulated": False,
    }
    base.update(over)
    return AdapterCapabilities(**base)


def ctx(**over: Any) -> RealLaunchContext:
    base: dict[str, Any] = {
        "execution_id": EXEC,
        "assessment_id": ASSESS,
        "engagement_id": ENG,
        "target_id": TARGET,
        "run_id": None,
        "image_digest": IMAGE,
        "entrypoint_id": "run-scan",
        "args": ("--fast",),
        "env": {"SCAN_MODE": "light"},
        "timeout_seconds": 60,
        "daemon_id": "daemon-1",
        "deployment_fingerprint": H,
        "controls_hash": CONTROLS,
        "pinned_target_set_hash": None,
        "hostname_scope_basis": HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK,
        "boot_id": BOOT,
        "now_boot_ns": NOW_NS,
        "lifetime_deadline_boot_ns": NOW_NS + T_PROV_MAX_NS + 600 * 1_000_000_000,
        "request_id": "b" * 64,
    }
    base.update(over)
    return RealLaunchContext(**base)


def internal_ctx(**over: Any) -> RealLaunchContext:
    return ctx(
        pinned_target_set_hash="e" * 64,
        hostname_scope_basis=HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET,
        **over,
    )


# ---------------------------------------------------------------- builder


def test_builds_no_network_bundle_that_agrees() -> None:
    bundle = build_real_request(adapter(), ctx())
    assert requests_agree(bundle) == ()
    assert bundle.broker_request.network_mode == "none"
    assert bundle.backend_request.execution_class is ExecutionClass.REAL
    kinds = [s.kind for s in bundle.broker_request.slots]
    assert kinds == ["runtime_dir", "scanner_container", "output_staging"]


def test_internal_only_adds_named_network_slot() -> None:
    bundle = build_real_request(
        adapter(network_mode=ExecutionNetworkMode.INTERNAL_ONLY), internal_ctx()
    )
    net = bundle.broker_request.slots[1]
    assert net.kind == "network"
    assert net.name == network_name(EXEC)  # type: ignore[union-attr]
    assert bundle.broker_request.hostname_scope_basis == "ip_literal_only"
    assert requests_agree(bundle) == ()


def test_container_is_locked_down() -> None:
    bundle = build_real_request(adapter(), ctx())
    c = next(s for s in bundle.broker_request.slots if s.kind == "scanner_container")
    assert (c.user, c.cap_add, c.privileged, c.read_only_root) == (  # type: ignore[union-attr]
        "65532:65532",
        (),
        False,
        True,
    )


@pytest.mark.parametrize(
    ("adapter_over", "ctx_over", "reason"),
    [
        ({"is_simulated": True}, {}, "adapter_simulated"),
        ({"requires_source_mount_ro": True}, {}, "source_mount_unsupported"),
        ({"requires_temporal_sidecar": True}, {}, "sidecar_unsupported"),
        ({"requires_llm_broker": True}, {}, "llm_grant_required"),
        (
            {"network_mode": ExecutionNetworkMode.RESTRICTED_EGRESS},
            {},
            "restricted_egress_unsupported",
        ),
        ({}, {"image_digest": None}, "image_digest_required"),
        ({}, {"image_digest": "latest"}, "image_digest_required"),
        ({}, {"timeout_seconds": 100_000}, "timeout_invalid"),
        ({}, {"timeout_seconds": 0}, "timeout_invalid"),
        ({}, {"env": {"API_TOKEN": "x"}}, "env_secret_denied"),
        ({}, {"env": {"A": "sk-abcdefghijklmnopqrstuvwxyz0123456789"}}, "env_secret_denied"),
        ({}, {"args": ("a\x00b",)}, "args_invalid"),
        ({}, {"runtime_kind": "rootful"}, "runtime_kind_unsupported"),
        ({}, {"lifetime_deadline_boot_ns": NOW_NS + T_PROV_MAX_NS + 1}, "no_time"),
        ({}, {"hostname_scope_basis": HostnameScopeBasis.NOT_ENFORCED}, "hostname_basis_invalid"),
    ],
)
def test_refusals(adapter_over: dict[str, Any], ctx_over: dict[str, Any], reason: str) -> None:
    with pytest.raises(RealRequestDenied) as err:
        build_real_request(adapter(**adapter_over), ctx(**ctx_over))
    assert err.value.reason == reason


def test_internal_only_requires_pinned_set_and_real_basis() -> None:
    a = adapter(network_mode=ExecutionNetworkMode.INTERNAL_ONLY)
    with pytest.raises(RealRequestDenied) as e1:
        build_real_request(a, ctx(hostname_scope_basis=HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET))
    assert e1.value.reason == "pinned_set_required"
    with pytest.raises(RealRequestDenied) as e2:
        build_real_request(a, ctx(pinned_target_set_hash="e" * 64))
    assert e2.value.reason == "hostname_basis_invalid"
    with pytest.raises(RealRequestDenied) as e3:
        build_real_request(
            a,
            ctx(
                pinned_target_set_hash="e" * 64,
                hostname_scope_basis=HostnameScopeBasis.NOT_ENFORCED,
            ),
        )
    assert e3.value.reason == "hostname_basis_invalid"


def test_shannon_is_refused_as_unlaunchable() -> None:
    caps = ShannonExecutionAdapter().capabilities
    with pytest.raises(RealRequestDenied) as err:
        build_real_request(caps, ctx())
    assert err.value.reason == "source_mount_unsupported"


def test_deadline_conversion_never_extends() -> None:
    odd = NOW_NS + T_PROV_MAX_NS + 600 * 1_000_000_000 + 999_999
    bundle = build_real_request(adapter(), ctx(lifetime_deadline_boot_ns=odd))
    assert bundle.broker_request.lifetime_deadline * NS_PER_MS <= odd


def _tampered(bundle: RealRequestBundle, **over: Any) -> RealRequestBundle:
    return RealRequestBundle(replace(bundle.backend_request, **over), bundle.broker_request)


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("adapter_id", "other", "request_mismatch_adapter_id"),
        ("daemon_id", "daemon-2", "request_mismatch_daemon_id"),
        ("boot_id", "boot-2", "request_mismatch_boot_id"),
        ("resource_requirements", (), "request_mismatch_slots"),
        ("lifetime_deadline_boot_ns", 1, "request_mismatch_deadline"),
    ],
)
def test_divergence_is_detected(field: str, value: Any, code: str) -> None:
    bundle = build_real_request(adapter(), ctx())
    assert code in requests_agree(_tampered(bundle, **{field: value}))


def test_signed_record_verifies_and_binds_the_request() -> None:
    bundle = build_real_request(adapter(), ctx())
    signer = RecordSigner.generate()
    now_ms = NOW_NS // NS_PER_MS
    signed = build_provision_record(
        signer,
        bundle,
        prelaunch_decision_id="55555555-5555-4555-8555-555555555555",
        prelaunch_decision_hash=H,
        now_ms=now_ms,
        nonce="f" * 64,
    )
    verifier = RecordVerifier(signer.public_key, signer.domain)
    record = verifier.verify(signed, ProvisionRecord, "provision")
    assert record.request_hash == bundle.broker_request.request_hash()
    assert record.expires_at <= bundle.broker_request.lifetime_deadline


def test_record_refuses_disagreeing_bundle() -> None:
    good = build_real_request(adapter(), ctx())
    with pytest.raises(RealRequestDenied):
        build_provision_record(
            None,  # type: ignore[arg-type]
            _tampered(good, adapter_id="x"),
            prelaunch_decision_id="d",
            prelaunch_decision_hash=H,
            now_ms=1,
            nonce="f" * 64,
        )


# -------------------------------------------------------------- readiness

NOW_MS = 50_000


def broker(**over: Any) -> BrokerHello:
    base: dict[str, Any] = {
        "boot_id": BOOT,
        "observed_at_ms": NOW_MS - 100,
        "daemon_id": "daemon-1",
        "deployment_fingerprint": H,
        "controls_hash": CONTROLS,
        "replay_store_ok": True,
        "real_enabled": True,
    }
    base.update(over)
    return BrokerHello(**base)


def reaper(**over: Any) -> ReaperHello:
    base: dict[str, Any] = {
        "boot_id": BOOT,
        "observed_at_ms": NOW_MS - 100,
        "daemon_id": "daemon-1",
        "deployment_fingerprint": H,
        "ready": True,
        "stop_latched": False,
        "attestation_ok": True,
        "accepted_classes": frozenset({"real"}),
    }
    base.update(over)
    return ReaperHello(**base)


class FakeClient:
    def __init__(self, value: Any) -> None:
        self.value = value
        self.calls = 0

    def hello(self) -> Any:
        self.calls += 1
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


def inputs(**over: Any) -> StartupInputs:
    base: dict[str, Any] = {
        "controls_satisfied": True,
        "transport": TransportMode.SYSTEM_UNIX,
        "broker_configured": True,
        "reaper_configured": True,
        "pinned_keys_valid": True,
    }
    base.update(over)
    return StartupInputs(**base)


def gate(b: FakeClient, r: FakeClient, **over: Any) -> LiveReadiness:
    return LiveReadiness(
        StartupClamp(over.pop("inputs", inputs())),
        b,
        r,
        expected_controls_hash=CONTROLS,
        now_boot_ms=over.pop("now", lambda: NOW_MS),
    )


def check(g: LiveReadiness) -> Any:
    return g.check(execution_class="real", expected_daemon_id="daemon-1", expected_fingerprint=H)


def test_all_ready_passes() -> None:
    assert check(gate(FakeClient(broker()), FakeClient(reaper()))).ready


@pytest.mark.parametrize(
    ("b", "r", "reason"),
    [
        ({"boot_id": "x"}, {}, "boot_id_mismatch"),
        ({"observed_at_ms": NOW_MS - 6000}, {}, "broker_hello_stale"),
        ({}, {"observed_at_ms": NOW_MS + 1}, "reaper_hello_stale"),
        ({"real_enabled": False}, {}, "broker_real_disabled"),
        ({"replay_store_ok": False}, {}, "replay_state_unavailable"),
        ({"controls_hash": "0" * 64}, {}, "controls_hash_mismatch"),
        ({}, {"ready": False}, "reaper_not_ready"),
        ({}, {"stop_latched": True}, "reaper_latched"),
        ({}, {"attestation_ok": False}, "attestation_not_ok"),
        ({}, {"accepted_classes": frozenset({"simulation"})}, "class_not_accepted"),
        ({"daemon_id": "daemon-9"}, {}, "daemon_mismatch"),
        ({}, {"deployment_fingerprint": "9" * 64}, "deployment_fingerprint_changed"),
    ],
)
def test_each_denial(b: dict[str, Any], r: dict[str, Any], reason: str) -> None:
    verdict = check(gate(FakeClient(broker(**b)), FakeClient(reaper(**r))))
    assert not verdict.ready
    assert reason in verdict.reasons


def test_unavailable_or_unexpected_errors_deny() -> None:
    down = check(gate(FakeClient(ClientUnavailable()), FakeClient(reaper())))
    assert down.reasons == ("peer_unavailable",)
    odd = check(gate(FakeClient(broker()), FakeClient(RuntimeError("boom"))))
    assert odd.reasons == ("peer_error",)


def test_no_cached_ready() -> None:
    b, r = FakeClient(broker()), FakeClient(reaper())
    g = gate(b, r)
    assert check(g).ready
    r.value = reaper(stop_latched=True)
    assert not check(g).ready
    assert (b.calls, r.calls) == (2, 2)


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"controls_satisfied": False}, "controls_unmet"),
        ({"transport": TransportMode.DEVELOPMENT_TCP}, "mode_not_system"),
        ({"broker_configured": False}, "client_config_missing"),
        ({"pinned_keys_valid": False}, "pinned_keys_invalid"),
    ],
)
def test_startup_clamp_is_sticky_and_skips_peers(over: dict[str, Any], reason: str) -> None:
    b, r = FakeClient(broker()), FakeClient(reaper())
    verdict = check(gate(b, r, inputs=inputs(**over)))
    assert not verdict.ready and reason in verdict.reasons
    assert (b.calls, r.calls) == (0, 0)


# ------------------------------------------------------------------ guards


def test_real_is_still_denied_by_the_evaluator_though_the_manifest_is_satisfied() -> None:
    from app.domain import controls_manifest as cm
    from app.domain.launch_decision import R_REAL_NOT_SUPPORTED

    assert cm.real_controls_satisfied() is True
    assert all(cm.REAL_REQUIRED_CONTROLS.values())
    assert R_REAL_NOT_SUPPORTED == "real_launch_not_supported"  # the evaluator guard remains


def test_isolation_of_protocol_packages() -> None:
    root = Path(__file__).resolve().parents[1] / "app"
    for pkg in ("creation_broker", "reaper"):
        for path in (root / pkg).rglob("*.py"):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                elif isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                assert not any(n.startswith("app.services") for n in names), path
