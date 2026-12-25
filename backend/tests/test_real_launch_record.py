"""Launch-record builder (ADR-020 §6.5, §7.2.6). Host-free; the broker side is the real
protocol code from ``app.creation_broker`` with a temporary replay store."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.receipt import bound_slots, expected_binding_digest, issue_receipt
from app.creation_broker.records import ProvisionRecord, SlotBinding
from app.creation_broker.signing import RecordSigner, RecordVerifier, SignedRecord
from app.creation_broker.validator import accept_launch_binding
from app.domain.launch_decision import FinalLaunchSpec
from app.services.real_launch.builder import (
    NS_PER_MS,
    RealLaunchContext,
    RealRequestBundle,
    RealRequestDenied,
    build_real_request,
    make_provision_record,
)
from app.services.real_launch.launch_record import (
    LAUNCH_VALIDITY_MS,
    FenceDecisionRef,
    build_launch_record,
)
from tests.creation_broker_helpers import BOOT, CONTROLS, EXEC, Env, H, facts, policy
from tests.test_real_launch_builder_readiness import adapter, ctx

NOW_MS = 10_000
FENCE_ID = "66666666-6666-4666-8666-666666666666"


class Rig:
    def __init__(self, tmp_path: Path) -> None:
        self.env = Env(tmp_path)
        self.backend_signer = RecordSigner.generate()
        self.bundle: RealRequestBundle = build_real_request(adapter(), ctx())
        self.prov: ProvisionRecord = make_provision_record(
            self.bundle,
            prelaunch_decision_id=FENCE_ID,
            prelaunch_decision_hash=H,
            now_ms=NOW_MS,
            nonce="e" * 64,
        )
        req = self.bundle.broker_request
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
        self.receipt, self.signed_receipt = issue_receipt(
            self.env.signer,
            req,
            bindings=bindings,
            daemon_id="daemon-1",
            boot_id=BOOT,
            now_ms=NOW_MS,
            nonce="7" * 64,
            ack_id="ack-1",
            ack_hash=H,
        )
        b = self.bundle.backend_request
        self.spec = FinalLaunchSpec(
            request_hash=b.request_hash,
            envelope_hash=b.envelope_hash,
            execution_id=b.execution_id,
            execution_class=b.execution_class,
            adapter_id=b.adapter_id,
            adapter_version=b.adapter_version,
            network_mode=b.network_mode,
            runtime_kind=b.runtime_kind,
            daemon_id=b.daemon_id,
            boot_id=b.boot_id,
            container_name="cs-scan",
            mounts=("output",),
            entries=(),
            timeout_seconds=60,
            effective_deadline_boot_ns=b.lifetime_deadline_boot_ns,
        )
        self.fence = self.fence_for(self.spec)

    def fence_for(self, spec: FinalLaunchSpec) -> FenceDecisionRef:
        return FenceDecisionRef(
            decision_id=FENCE_ID,
            execution_id=EXEC,
            provision_request_hash=self.bundle.broker_request.request_hash(),
            provision_receipt_hash=self.receipt.receipt_hash(),
            final_spec_hash=spec.final_spec_hash,
        )

    def build(self, **over: Any) -> Any:
        kw: dict[str, Any] = {
            "spec": self.spec,
            "fence": self.fence,
            "provision_record": self.prov,
            "signed_receipt": self.signed_receipt,
            "receipt_verifier": self.env.verifier,
            "now_ms": NOW_MS + 100,
            "nonce": "f" * 64,
        }
        kw.update(over)
        bundle = kw.pop("bundle", self.bundle)
        return build_launch_record(self.backend_signer, bundle, **kw)


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def test_record_binds_exactly_the_verified_artifacts(rig: Rig) -> None:
    built = rig.build()
    r = built.record
    assert r.final_spec_hash == rig.spec.final_spec_hash
    assert r.provision_receipt_hash == rig.receipt.receipt_hash()
    assert r.provision_record_hash == rig.prov.digest()
    assert r.fence_decision_hash == rig.fence.decision_hash()
    assert r.execution_class == "real"
    assert built.record_hash == r.digest()
    verifier = RecordVerifier(rig.backend_signer.public_key)
    assert verifier.verify(built.signed, type(r), "launch") == r


def test_lifetime_never_exceeds_deadline_receipt_or_launch_validity(rig: Rig) -> None:
    r = rig.build().record
    assert r.expires_at - r.issued_at <= LAUNCH_VALIDITY_MS
    assert r.expires_at <= rig.receipt.expires_at
    assert r.expires_at <= r.lifetime_deadline


def test_narrowed_deadline_is_honoured_and_widening_is_refused(rig: Rig) -> None:
    narrow = FinalLaunchSpec(
        **{
            **{f: getattr(rig.spec, f) for f in rig.spec.__slots__},  # type: ignore[attr-defined]
            "effective_deadline_boot_ns": (NOW_MS + 5_000) * NS_PER_MS,
        }
    )
    built = rig.build(spec=narrow, fence=rig.fence_for(narrow))
    assert built.record.lifetime_deadline == NOW_MS + 5_000
    assert built.record.expires_at == NOW_MS + 5_000
    wide = FinalLaunchSpec(
        **{
            **{f: getattr(rig.spec, f) for f in rig.spec.__slots__},  # type: ignore[attr-defined]
            "effective_deadline_boot_ns": rig.spec.effective_deadline_boot_ns + 10 * NS_PER_MS,
        }
    )
    with pytest.raises(RealRequestDenied) as err:
        rig.build(spec=wide, fence=rig.fence_for(wide))
    assert err.value.reason == "spec_exceeds_request"


def test_record_is_accepted_once_by_the_real_broker_protocol(rig: Rig) -> None:
    built = rig.build()
    store = rig.env.store
    store.consume_provision(
        execution_id=EXEC,
        nonce=rig.prov.nonce,
        boot_id=BOOT,
        request_hash=rig.bundle.broker_request.request_hash(),
        provision_record_hash=rig.prov.digest(),
    )
    store.mark_provisioned(
        execution_id=EXEC, receipt_hash=rig.receipt.receipt_hash(), ack_id="ack-1"
    )
    f = facts(now_ms=NOW_MS + 101)
    decision, record = accept_launch_binding(
        built.signed, verifier=RecordVerifier(rig.backend_signer.public_key),
        policy=policy(), facts=f, store=store,
    )  # fmt: skip
    assert decision.accepted and record is not None
    assert store.state(EXEC) == "launch_consumed"
    again, _ = accept_launch_binding(
        built.signed, verifier=RecordVerifier(rig.backend_signer.public_key),
        policy=policy(), facts=f, store=store,
    )  # fmt: skip
    assert not again.accepted


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"nonce": "e" * 64}, "nonce_reused"),
        ({"now_ms": NOW_MS + 61_000}, "receipt_expired"),
    ],
)
def test_refusals(rig: Rig, over: dict[str, Any], reason: str) -> None:
    with pytest.raises(RealRequestDenied) as err:
        rig.build(**over)
    assert err.value.reason == reason


def test_receipt_from_another_signer_or_request_is_refused(rig: Rig) -> None:
    forged = RecordSigner.generate().sign(rig.receipt)
    with pytest.raises(RealRequestDenied) as e1:
        rig.build(signed_receipt=forged)
    assert e1.value.reason == "receipt_signature_invalid"
    other = build_real_request(adapter(), ctx(args=("--other",)))
    with pytest.raises(RealRequestDenied) as e2:
        rig.build(bundle=other)
    assert e2.value.reason in {"receipt_request_hash_mismatch", "spec_request_mismatch"}


def test_mismatched_spec_fence_or_provision_record_is_refused(rig: Rig) -> None:
    other_spec = FinalLaunchSpec(
        **{
            **{f: getattr(rig.spec, f) for f in rig.spec.__slots__},  # type: ignore[attr-defined]
            "container_name": "different",
        }
    )
    with pytest.raises(RealRequestDenied) as e1:
        rig.build(spec=other_spec)  # fence still names the original spec
    assert e1.value.reason == "fence_mismatch"
    bad_fence = FenceDecisionRef(
        decision_id=FENCE_ID,
        execution_id=EXEC,
        provision_request_hash="0" * 64,
        provision_receipt_hash=rig.receipt.receipt_hash(),
        final_spec_hash=rig.spec.final_spec_hash,
    )
    with pytest.raises(RealRequestDenied) as e2:
        rig.build(fence=bad_fence)
    assert e2.value.reason == "fence_mismatch"
    other_prov = rig.prov.model_copy(update={"request_hash": "0" * 64})
    with pytest.raises(RealRequestDenied) as e3:
        rig.build(provision_record=other_prov)
    assert e3.value.reason == "provision_record_mismatch"


def test_simulation_class_or_foreign_spec_is_refused(rig: Rig) -> None:
    from app.domain.execution_classification import ExecutionClass

    sim = FinalLaunchSpec(
        **{
            **{f: getattr(rig.spec, f) for f in rig.spec.__slots__},  # type: ignore[attr-defined]
            "execution_class": ExecutionClass.SIMULATION,
        }
    )
    with pytest.raises(RealRequestDenied) as err:
        rig.build(spec=sim, fence=rig.fence_for(sim))
    assert err.value.reason == "spec_class_not_real"


def test_disagreeing_bundle_is_refused(rig: Rig) -> None:
    from dataclasses import replace

    bad = RealRequestBundle(
        replace(rig.bundle.backend_request, daemon_id="daemon-9"), rig.bundle.broker_request
    )
    with pytest.raises(RealRequestDenied) as err:
        rig.build(bundle=bad)
    assert err.value.reason == "request_mismatch_daemon_id"


def test_controls_and_context_constants_line_up() -> None:
    assert isinstance(ctx(), RealLaunchContext) and CONTROLS
    assert SignedRecord  # imported for typing parity with the broker tests


def test_record_never_outlives_the_receipt(rig: Rig) -> None:
    late = NOW_MS + 50_000  # 10 s of receipt validity left, 30 s of launch validity allowed
    r = rig.build(now_ms=late).record
    assert r.expires_at == rig.receipt.expires_at == NOW_MS + 60_000
