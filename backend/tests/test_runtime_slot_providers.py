"""Runtime-directory and output-staging slot providers (ADR-020 §7.2.3, §7.8). Host-free."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.ports import IntentAck, NoSlotProvider, PortError
from app.creation_broker.receipt import verify_receipt
from app.creation_broker.records import OutputStagingSlot, ProvisionReceipt, RuntimeDirSlot
from app.creation_broker.signing import RecordVerifier
from app.creation_broker.slots import NoOutputCustody, RuntimeSlotProvider
from tests.broker_service_helpers import Service, plain_request
from tests.creation_broker_helpers import BOOT, EXEC, NOW, H, request
from tests.phase_helpers import INSTALL

pytestmark = pytest.mark.filterwarnings("ignore")
GRANT = (64768, 123456)


class Custody:
    def __init__(self, identity: Any = (64769, 777)) -> None:
        self.identity, self.calls = identity, 0

    def stage(self, request: Any, slot: OutputStagingSlot, ack: Any) -> tuple[int, int]:
        self.calls += 1
        if isinstance(self.identity, Exception):
            raise self.identity
        return self.identity  # type: ignore[no-any-return]


def ack(runtime_dir: Any = GRANT) -> IntentAck:
    return IntentAck("ack-1", H, BOOT, NOW + 60_000, runtime_dir)


def wired(tmp: Path, custody: Any = None, grant: Any = GRANT) -> Service:
    svc = Service(tmp)
    svc.reaper.register_intent = lambda req: ack(grant)  # type: ignore[method-assign,assignment]
    svc.broker = svc.make_broker(slots=RuntimeSlotProvider(INSTALL, custody or Custody()))
    return svc


def test_a_full_request_gets_a_receipt_binding_every_declared_slot(tmp_path: Path) -> None:
    svc = wired(tmp_path)
    req = request(mode="none")
    kinds = {type(s).__name__ for s in req.slots}
    assert {"RuntimeDirSlot", "OutputStagingSlot"} <= kinds
    reply, _, _ = svc.prepare(req)
    assert reply.status == "ok", reply.reason
    receipt = verify_receipt(
        reply.receipt, req, verifier=RecordVerifier(svc.k5.public_key), boot_id=BOOT,
        now_ms=NOW + 1, daemon_id="daemon-1",
    )  # fmt: skip
    by = {b.slot_id: b for b in receipt.bindings}
    assert (
        by["rtdir"].object_kind == "runtime_dir" and by["outstage"].object_kind == "output_staging"
    )
    assert receipt.all_slots_bound and svc.daemon.started == []
    assert by["rtdir"].name == EXEC


def test_a_binding_is_derived_from_the_grant_only(tmp_path: Path) -> None:
    prov = RuntimeSlotProvider(INSTALL, Custody())
    req = request(mode="none")
    a = prov.bind(req, ack())
    assert a == prov.bind(req, ack())
    other = prov.bind(req, ack((64768, 123457)))

    def rt(bs: Any) -> Any:
        return next(b for b in bs if b.slot_id == "rtdir")

    assert rt(a).object_id != rt(other).object_id
    assert RuntimeSlotProvider("other-install", Custody()).bind(req, ack()) != a


def test_without_the_reapers_grant_nothing_is_created(tmp_path: Path) -> None:
    svc = wired(tmp_path, grant=None)
    reply, _, _ = svc.prepare(request(mode="none"))
    assert reply.status == "refused" and reply.reason == "runtime_dir_grant_missing"
    assert svc.daemon.containers == {} and svc.daemon.networks == {}


@pytest.mark.parametrize("bad", [(0, 0), (-1, 5), (1,), (True, 5), (1.5, 2), "ab"])
def test_a_malformed_grant_is_refused(bad: Any) -> None:
    with pytest.raises(PortError, match="runtime_dir_grant_missing"):
        RuntimeSlotProvider(INSTALL, Custody()).bind(request(mode="none"), ack(bad))


def test_the_default_custody_refuses_output_staging_before_anything_is_created(
    tmp_path: Path,
) -> None:
    svc = wired(tmp_path, custody=NoOutputCustody())
    reply, _, _ = svc.prepare(request(mode="none"))
    assert reply.status == "refused" and reply.reason == "output_custody_unavailable"
    assert svc.daemon.containers == {}


@pytest.mark.parametrize("identity", [(0, 0), (-3, 1), None, (1, 2, 3)])
def test_a_custody_that_returns_junk_is_refused(identity: Any) -> None:
    with pytest.raises(PortError, match="output_custody_invalid"):
        RuntimeSlotProvider(INSTALL, Custody(identity)).bind(request(mode="none"), ack())


def test_a_custody_refusal_propagates_unchanged() -> None:
    with pytest.raises(PortError, match="no_space"):
        RuntimeSlotProvider(INSTALL, Custody(PortError("no_space"))).bind(
            request(mode="none"), ack()
        )


def test_repeated_slots_are_refused() -> None:
    prov = RuntimeSlotProvider(INSTALL, Custody())
    req = request(slots=(RuntimeDirSlot(slot_id="a"), RuntimeDirSlot(slot_id="b")), mode="none")
    with pytest.raises(PortError, match="runtime_dir_slot_repeated"):
        prov.bind(req, ack())
    req = request(
        slots=(
            OutputStagingSlot(slot_id="a", handle_id="out1"),
            OutputStagingSlot(slot_id="b", handle_id="out2"),
        ),
        mode="none",
    )
    with pytest.raises(PortError, match="output_staging_slot_repeated"):
        prov.bind(req, ack())


def test_a_request_with_neither_slot_needs_no_grant_and_no_custody() -> None:
    custody = Custody()
    assert RuntimeSlotProvider(INSTALL, custody).bind(plain_request("none"), ack(None)) == ()
    assert custody.calls == 0
    assert NoSlotProvider().bind(plain_request("none"), ack(None)) == ()


def test_the_broker_service_is_built_with_the_real_provider_and_a_refusing_custody() -> None:
    import inspect

    from app.creation_broker import main

    src = inspect.getsource(main.build)
    assert "RuntimeSlotProvider" in src and "NoOutputCustody" in src and "NoSlotProvider" not in src


def test_the_reaper_client_carries_the_signed_runtime_directory_grant(tmp_path: Path) -> None:
    from tests.test_reaper_clients import Rig

    rig = Rig(tmp_path)
    got = rig.client.register_intent(plain_request())
    assert got.runtime_dir is not None and len(got.runtime_dir) == 2
    assert all(isinstance(v, int) and v >= 0 for v in got.runtime_dir)
    assert rig.client.register_intent(plain_request()).runtime_dir == got.runtime_dir


def test_receipt_model_round_trips_the_new_kinds(tmp_path: Path) -> None:
    svc = wired(tmp_path)
    reply, _, _ = svc.prepare(request(mode="none"))
    receipt = ProvisionReceipt.model_validate_json(reply.receipt.record_json)
    assert {b.object_kind for b in receipt.bindings} == {
        "container",
        "runtime_dir",
        "output_staging",
    }
