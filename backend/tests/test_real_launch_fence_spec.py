"""Real final-spec derivation and fence assessment (ADR-020 §7.2.6, §7.8.4, §8.2)."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.host_class import BOUNDARY_ATTESTED, HostClass
from app.creation_broker.receipt import bound_slots, expected_binding_digest, issue_receipt
from app.creation_broker.records import EntrySlot, ProvisionReceipt, SlotBinding
from app.creation_broker.signing import RecordSigner, SignedRecord
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.domain.launch_decision import (
    R_CONTROLS_UNMET,
    R_REAL_NOT_SUPPORTED,
    FenceFacts,
    PrelaunchRecord,
)
from app.services.real_launch import fence as fence_mod
from app.services.real_launch.builder import (
    NS_PER_MS,
    RealRequestBundle,
    build_real_request,
)
from app.services.real_launch.fence import (
    RealFenceFacts,
    assess_real_fence,
    combine_fence,
)
from app.services.real_launch.final_spec import (
    EntryEvidence,
    HostBinding,
    RealFinalLaunchSpec,
    RealSpecDenied,
    derive_real_final_spec,
)
from app.services.real_launch.launch_record import FenceDecisionRef, build_launch_record
from app.services.real_launch.readiness import READY, Verdict
from tests.creation_broker_helpers import BOOT, EXEC, Env, H
from tests.test_real_launch_builder_readiness import adapter, ctx

NOW_MS = 10_000
NOW_NS = NOW_MS * NS_PER_MS
POLICY = {"owner": "backend", "mode": "0660"}


def bundle_with_entry(**adapter_over: Any) -> RealRequestBundle:
    base = build_real_request(adapter(**adapter_over), ctx())
    entry = EntrySlot(
        slot_id="sock",
        name="egress.sock",
        entry_kind="socket",
        permission_profile_id="sock-0660",
        policy=POLICY,
    )
    slots = (base.broker_request.slots[0], entry, *base.broker_request.slots[1:])
    broker = base.broker_request.model_copy(update={"slots": slots})
    backend = replace(
        base.backend_request, resource_requirements=tuple(s.canonical() for s in slots)
    )
    return RealRequestBundle(backend, broker)


def receipt_for(
    signer: RecordSigner, bundle: RealRequestBundle
) -> tuple[ProvisionReceipt, SignedRecord]:
    req = bundle.broker_request
    bindings = tuple(
        SlotBinding(
            slot_id=s.slot_id,
            object_kind="container" if s.kind.endswith("container") else s.kind,  # type: ignore[arg-type]
            object_id=f"{i:064x}",
            name=s.slot_id,
            labels_digest=H,
            config_digest=expected_binding_digest(s),
        )
        for i, s in enumerate(bound_slots(req))
    )
    return issue_receipt(
        signer,
        req,
        bindings=bindings,
        daemon_id=req.daemon_id,
        boot_id=BOOT,
        now_ms=NOW_MS,
        nonce="7" * 64,
        ack_id="ack-1",
        ack_hash=H,
    )


def evidence(**over: Any) -> EntryEvidence:
    base: dict[str, Any] = {
        "name": "egress.sock",
        "entry_kind": "socket",
        "permission_profile_id": "sock-0660",
        "observed_policy": dict(POLICY),
        "verifier_id": "broker-readdir-v1",
        "identity_digest": "9" * 64,
    }
    base.update(over)
    return EntryEvidence(**base)


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


HOST = HostBinding("operator_attested_lab", "d" * 64, True)
ATTESTED = HostClass(BOUNDARY_ATTESTED, "ok", "d" * 64, 4_000_000_000, "operator")


def derive(env: Env, bundle: RealRequestBundle | None = None, ev: Any = None, **over: Any) -> Any:
    bundle = bundle or bundle_with_entry()
    receipt, _ = receipt_for(env.signer, bundle)
    kw: dict[str, Any] = {
        "now_boot_ns": NOW_NS,
        "effective_deadline_boot_ns": bundle.backend_request.lifetime_deadline_boot_ns,
        "host": HOST,
    }
    kw.update(over)
    return derive_real_final_spec(bundle, receipt, (evidence(),) if ev is None else ev, **kw)


# ----------------------------------------------------------------- derivation


def test_spec_is_derived_from_request_receipt_and_evidence(env: Env) -> None:
    bundle = bundle_with_entry()
    receipt, _ = receipt_for(env.signer, bundle)
    spec = derive(env, bundle)
    assert spec.provision_receipt_hash == receipt.receipt_hash()
    assert spec.request_hash == bundle.backend_request.request_hash
    assert spec.broker_envelope_hash == bundle.broker_request.envelope_hash()
    assert spec.execution_class is ExecutionClass.REAL
    assert spec.network_mode is RecordedNetworkMode.NONE
    assert [b.slot_id for b in spec.slot_bindings] == sorted(b.slot_id for b in receipt.bindings)
    assert [e.name for e in spec.entry_bindings] == ["egress.sock"]
    assert spec.mounts == ("scanner:output:rw",)
    assert spec.final_spec_hash == derive(env, bundle).final_spec_hash  # deterministic


def test_spec_without_entries_is_valid(env: Env) -> None:
    bundle = build_real_request(adapter(), ctx())
    assert derive(env, bundle, ev=()).entry_bindings == ()


def test_spec_hash_covers_the_evidence(env: Env) -> None:
    a = derive(env).final_spec_hash
    assert derive(env, ev=(evidence(identity_digest="8" * 64),)).final_spec_hash != a
    assert derive(env, ev=(evidence(verifier_id="reaper-verify-v1"),)).final_spec_hash != a


@pytest.mark.parametrize(
    ("ev", "reason"),
    [
        ((), "entry_evidence_missing"),
        ((evidence(), evidence()), "entry_duplicate"),
        ((evidence(), evidence(name="other.sock")), "entry_undeclared"),
        ((evidence(permission_profile_id="file"),), "entry_profile_mismatch"),
        ((evidence(entry_kind="file"),), "entry_kind_mismatch"),
        (
            (evidence(observed_policy={"owner": "backend", "mode": "0666"}),),
            "entry_permission_mismatch",
        ),
        ((evidence(observed_policy={"owner": "backend"}),), "entry_permission_mismatch"),
        (
            (evidence(observed_policy={**POLICY, "acl": "other:rw"}),),
            "entry_permission_mismatch",
        ),
        ((evidence(verifier_id="backend"),), "entry_verifier_not_independent"),
        ((evidence(verifier_id=""),), "entry_verifier_not_independent"),
    ],
)
def test_entry_defects_are_each_refused(env: Env, ev: Any, reason: str) -> None:
    with pytest.raises(RealSpecDenied) as err:
        derive(env, ev=ev)
    assert err.value.reason == reason


def test_deadline_can_only_narrow_and_needs_runtime(env: Env) -> None:
    bundle = bundle_with_entry()
    wide = bundle.backend_request.lifetime_deadline_boot_ns + 10 * NS_PER_MS
    with pytest.raises(RealSpecDenied) as e1:
        derive(env, bundle, effective_deadline_boot_ns=wide)
    assert e1.value.reason == "deadline_widens"
    with pytest.raises(RealSpecDenied) as e2:
        derive(env, bundle, effective_deadline_boot_ns=NOW_NS + 1_000_000_000)
    assert e2.value.reason == "no_time"
    narrow = derive(env, bundle, effective_deadline_boot_ns=NOW_NS + 45_000_000_000)
    assert narrow.timeout_seconds == 45


def test_receipt_defects_are_refused(env: Env) -> None:
    bundle = bundle_with_entry()
    receipt, _ = receipt_for(env.signer, bundle)
    cases: list[tuple[ProvisionReceipt, str]] = [
        (receipt.model_copy(update={"request_hash": "0" * 64}), "receipt_request_mismatch"),
        (receipt.model_copy(update={"daemon_id": "other"}), "receipt_identity_mismatch"),
        (receipt.model_copy(update={"all_slots_bound": False}), "receipt_not_all_slots_bound"),
        (
            receipt.model_copy(update={"bindings": receipt.bindings[:-1]}),
            "receipt_slot_mismatch",
        ),
        (
            receipt.model_copy(
                update={
                    "bindings": (
                        receipt.bindings[0].model_copy(update={"config_digest": "0" * 64}),
                        *receipt.bindings[1:],
                    )
                }
            ),
            "receipt_binding_mismatch",
        ),
    ]
    for bad, reason in cases:
        with pytest.raises(RealSpecDenied) as err:
            derive_real_final_spec(
                bundle,
                bad,
                (evidence(),),
                now_boot_ns=NOW_NS,
                effective_deadline_boot_ns=bundle.backend_request.lifetime_deadline_boot_ns,
                host=HOST,
            )
        assert err.value.reason == reason, reason


def test_derived_spec_feeds_the_launch_record_builder(env: Env) -> None:
    from tests.test_real_launch_record import FENCE_ID

    bundle = bundle_with_entry()
    receipt, signed = receipt_for(env.signer, bundle)
    spec = derive(env, bundle)
    from app.services.real_launch.builder import make_provision_record

    prov = make_provision_record(
        bundle,
        prelaunch_decision_id=FENCE_ID,
        prelaunch_decision_hash=H,
        now_ms=NOW_MS,
        nonce="e" * 64,
    )
    fence = FenceDecisionRef(
        decision_id=FENCE_ID,
        execution_id=EXEC,
        provision_request_hash=bundle.broker_request.request_hash(),
        provision_receipt_hash=receipt.receipt_hash(),
        final_spec_hash=spec.final_spec_hash,
    )
    built = build_launch_record(
        RecordSigner.generate(),
        bundle,
        spec=spec,
        fence=fence,
        provision_record=prov,
        signed_receipt=signed,
        receipt_verifier=env.verifier,
        now_ms=NOW_MS + 100,
        nonce="f" * 64,
    )
    assert built.record.final_spec_hash == spec.final_spec_hash


# ---------------------------------------------------------------------- fence


def prelaunch_record(bundle: RealRequestBundle, **over: Any) -> PrelaunchRecord:
    b = bundle.backend_request
    base: dict[str, Any] = {
        "decision_id": "55555555-5555-4555-8555-555555555555",
        "stage": "prelaunch",
        "outcome": "provision_authorized",
        "execution_class": ExecutionClass.REAL,
        "adapter_id": b.adapter_id,
        "adapter_version": b.adapter_version,
        "network_mode": b.network_mode,
        "runtime_kind": b.runtime_kind,
        "daemon_id": b.daemon_id,
        "deployment_fingerprint": b.deployment_fingerprint,
        "controls_manifest_hash": b.controls_manifest_hash,
        "boot_id": b.boot_id,
        "permitted_classes": (ExecutionClass.REAL,),
        "policy_snapshot_id": "snap-1",
        "pinned_target_set_hash": b.pinned_target_set_hash,
        "pins_valid_until_boot_ns": None,
        "lifetime_deadline_boot_ns": b.lifetime_deadline_boot_ns,
        "authority_valid_until_boot_ns": b.lifetime_deadline_boot_ns,
        "hostname_scope_basis": b.hostname_scope_basis.value,
        "request_hash": b.request_hash,
        "envelope_hash": b.envelope_hash,
        "resource_requirements_hash": b.resource_requirements_hash,
        "run_id": b.run_id,
    }
    base.update(over)
    return PrelaunchRecord(**base)


def fence_facts(
    env: Env, adapter_over: dict[str, Any] | None = None, **over: Any
) -> RealFenceFacts:
    bundle = bundle_with_entry(**(adapter_over or {}))
    b = bundle.backend_request
    _, signed = receipt_for(env.signer, bundle)
    base_facts = FenceFacts(
        prelaunch=prelaunch_record(bundle),
        stored_request_sha256=b.request_hash,
        stored_request=b,
        execution_status="preparing",
        persisted_class=ExecutionClass.REAL,
        registry_class=ExecutionClass.REAL,
        execution_network_mode=b.network_mode,
        execution_adapter_id=b.adapter_id,
        execution_adapter_version=b.adapter_version,
        execution_runtime_kind=b.runtime_kind,
        execution_daemon_id=b.daemon_id,
        execution_run_id=b.run_id,
        engagement_permitted_classes=(ExecutionClass.REAL,),
        authority_live_boot_ns=b.lifetime_deadline_boot_ns,
        stop_latched=False,
        cancellation_requested=False,
        run_binding_ok=True,
        snapshot_valid=True,
        current_deployment_fingerprint=b.deployment_fingerprint,
        current_controls_manifest_hash=b.controls_manifest_hash,
        current_boot_id=b.boot_id,
        receipt_present=True,
        now_boot_ns=NOW_NS,
    )
    base: dict[str, Any] = {
        "base": base_facts,
        "bundle": bundle,
        "signed_receipt": signed,
        "receipt_verifier": env.verifier,
        "entry_evidence": (evidence(),),
        "now_ms": NOW_MS + 1,
        "host": ATTESTED,
        "engagement_lab_flag": True,
    }
    base.update(over)
    return RealFenceFacts(**base)


def test_fully_valid_real_fence_is_still_denied_only_by_execution_class_not_eligible(
    env: Env,
) -> None:
    report = assess_real_fence(fence_facts(env), readiness=READY)
    assert report.real == ()  # every real-specific layer passed
    assert report.readiness == ()  # ... and readiness
    assert report.domain == ("execution_class_not_eligible",)  # the only remaining denial
    assert R_REAL_NOT_SUPPORTED not in report.domain and R_CONTROLS_UNMET not in report.domain
    assert not report.allowed and report.spec is None
    assert report.reasons == ("domain:execution_class_not_eligible",)


def test_layers_are_reported_together(env: Env) -> None:
    facts = fence_facts(env, entry_evidence=())
    report = assess_real_fence(facts, readiness=Verdict.deny("reaper_latched"))
    assert "readiness:reaper_latched" in report.reasons
    assert "real:entry_evidence_missing" in report.reasons
    assert "domain:execution_class_not_eligible" in report.reasons
    assert "domain:" + R_REAL_NOT_SUPPORTED not in report.reasons


def test_forged_or_foreign_receipt_is_reported(env: Env) -> None:
    bundle = bundle_with_entry()
    forged = RecordSigner.generate()
    _, bad = receipt_for(forged, bundle)
    report = assess_real_fence(fence_facts(env, signed_receipt=bad), readiness=READY)
    assert "receipt_signature_invalid" in report.real


def test_stale_request_artifact_is_reported(env: Env) -> None:
    facts = fence_facts(env)
    stale = replace(facts.base, prelaunch=prelaunch_record(facts.bundle, request_hash="0" * 64))  # type: ignore[arg-type]
    report = assess_real_fence(replace(facts, base=stale), readiness=READY)
    assert "request_artifact_mismatch" in report.real


def test_missing_facts_deny(env: Env) -> None:
    report = assess_real_fence(fence_facts(env, bundle=None), readiness=READY)
    assert "facts_missing" in report.real and not report.allowed


def test_domain_evaluator_failure_denies(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(_: Any) -> Any:
        raise KeyError("timeout_seconds")

    monkeypatch.setattr(fence_mod, "evaluate_fence", boom)
    report = assess_real_fence(fence_facts(env), readiness=READY)
    assert report.domain == ("domain_evaluation_error",) and not report.allowed


def test_combine_fence_requires_every_layer() -> None:
    ok = {"ready": True, "domain_allowed": True, "real_reasons": (), "spec_present": True}
    assert combine_fence(**ok)
    for key, bad in (
        ("ready", False),
        ("domain_allowed", False),
        ("real_reasons", ("x",)),
        ("spec_present", False),
    ):
        assert not combine_fence(**{**ok, key: bad})


def test_spec_type_is_distinct_from_the_simulation_spec() -> None:
    from app.domain.launch_decision import FinalLaunchSpec

    assert RealFinalLaunchSpec is not FinalLaunchSpec


@pytest.mark.parametrize(
    ("over", "reasons"),
    [
        ({"host": None, "engagement_lab_flag": True}, ["host_class_unavailable"]),
        ({"host": None, "engagement_lab_flag": None}, ["host_class_unavailable", "lab_flag_unset"]),
        ({"engagement_lab_flag": None}, ["lab_flag_unset"]),
        ({"engagement_lab_flag": False}, ["engagement_not_lab"]),
        (
            {"host": HostClass("none", "host_class_expired"), "engagement_lab_flag": True},
            ["host_class_expired"],
        ),
    ],
)
def test_lab_gate_denies_and_attaches_no_spec(env: Env, over: Any, reasons: list[str]) -> None:
    report = assess_real_fence(fence_facts(env, **over), readiness=READY)
    assert not report.allowed and report.spec is None
    assert all(r in report.real for r in reasons)
    assert "host_boundary_missing" in report.real  # the spec itself refuses without a binding


def test_lab_gate_open_derives_a_spec_carrying_the_host_binding(env: Env) -> None:
    report = assess_real_fence(fence_facts(env), readiness=READY)
    assert not any(r.startswith(("host_", "lab_", "engagement_")) for r in report.real)
    d = derive(env).to_dict()
    assert d["host_boundary_class"] == "operator_attested_lab"
    assert d["host_class_digest"] == "d" * 64 and d["engagement_lab_flag"] is True
    other = derive(env, host=HostBinding("operator_attested_lab", "e" * 64, True))
    assert other.final_spec_hash != derive(env).final_spec_hash  # the host is part of the hash
