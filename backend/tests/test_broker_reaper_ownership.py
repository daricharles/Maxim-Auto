"""The reaper must recognise and clean up what the creation broker creates (ADR-017 §3)."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from app.creation_broker.build import LABEL_OWNER, LABEL_RUNTIME, OWNER_BROKER, labels_for
from app.reaper import models as reaper_models
from app.reaper.engine import Role
from app.reaper.models import Resource
from app.reaper.ownership import ownership_problem
from tests.broker_service_helpers import BUILD, plain_request
from tests.reaper_helpers import INSTALL, NOW_NS, World, intent


def _broker_labels() -> tuple[str, dict[str, str]]:
    request = plain_request()
    cfg = replace(BUILD, installation_id=INSTALL)
    scanner = next(s for s in request.slots if s.kind == "scanner_container")
    return request.execution_id, labels_for(cfg, request, scanner.slot_id, kind=scanner.kind)


def test_label_names_match_the_reaper_constants() -> None:
    assert LABEL_OWNER == reaper_models.LABEL_OWNER
    assert LABEL_RUNTIME == reaper_models.LABEL_RUNTIME
    assert OWNER_BROKER == reaper_models.OWNER_BROKER


def test_every_broker_label_set_carries_owner_and_runtime_kind() -> None:
    request = plain_request()
    cfg = replace(BUILD, installation_id=INSTALL)
    for slot in request.slots:
        labels = labels_for(cfg, request, slot.slot_id, kind=slot.kind)
        assert labels[LABEL_OWNER] == "creation-broker"
        assert labels[LABEL_RUNTIME] == request.runtime_kind


def test_ownership_check_accepts_a_broker_created_container() -> None:
    execution_id, labels = _broker_labels()
    res = Resource(id="a" * 64, kind="container", name="cs-scan", labels=labels)
    row = {
        "execution_id": execution_id,
        "installation_id": INSTALL,
        "runtime_kind": "rootless",
    }
    assert ownership_problem(res, row) is None


def test_reaper_removes_a_broker_created_container(tmp_path: Path) -> None:
    w = World(tmp_path)
    execution_id, labels = _broker_labels()
    ack = w.reaper.register_intent(
        Role.BROKER,
        intent(execution_id).model_dump_json(),
        now_boot_ns=NOW_NS,
    )
    assert ack.ok
    res = Resource(id="b" * 64, kind="container", name="cs-scan", labels=labels)
    w.daemon.resources[res.id] = res
    w.reaper.execution_finished(Role.BACKEND, execution_id)
    out = w.reaper.run_cleanup_pass(execution_id, now_ns=NOW_NS)
    assert res.id in w.daemon.removed
    assert out.state != "ownership_unknown"


def test_a_resource_without_the_broker_labels_is_not_owned() -> None:
    execution_id, labels = _broker_labels()
    labels.pop(LABEL_OWNER)
    res = Resource(id="c" * 64, kind="container", name="x", labels=labels)
    row = {"execution_id": execution_id, "installation_id": INSTALL, "runtime_kind": "rootless"}
    assert ownership_problem(res, row) == "owner_not_broker"


@pytest.mark.parametrize("accepted", [frozenset(), frozenset({"simulation"})])
def test_reaper_refuses_intents_unless_real_is_accepted(
    tmp_path: Path, accepted: frozenset[str]
) -> None:
    w = World(tmp_path)
    w.reaper._accepted_classes = accepted
    reply = w.register()
    assert not reply.ok
    assert reply.reason == "class_not_accepted"
    assert w.ledger.get_intent(intent().execution_id) is None
    assert not w.dirs.state  # no runtime directory was created for a refused intent


def test_reaper_accepts_intents_when_real_is_accepted(tmp_path: Path) -> None:
    w = World(tmp_path)
    assert w.register().ok


def test_the_default_reaper_accepts_nothing(tmp_path: Path) -> None:
    from app.reaper.engine import Reaper

    w = World(tmp_path)
    bare = Reaper(
        ledger=w.ledger, signer=w.signer, installation_id=INSTALL, boot_id=w.reaper.boot_id,
        daemon=w.daemon, dirs=w.dirs,
    )  # fmt: skip
    reply = bare.register_intent(Role.BROKER, intent().model_dump_json(), now_boot_ns=NOW_NS)
    assert reply.reason == "class_not_accepted"
