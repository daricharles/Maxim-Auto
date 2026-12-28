"""ForwarderDaemonPort against the in-process forwarder core (spec §9). Host-free."""

from __future__ import annotations

import json
from collections.abc import Sequence

import pytest

from app.forwarder.core import Forwarder
from app.reaper.forwarder_port import (
    ForwarderDaemonPort,
    ForwarderRefused,
    TransportReply,
    VolatileSnapshotSeq,
)
from app.reaper.models import LABEL_EXECUTION, Resource
from app.reaper.ports import DaemonPort, PortUnavailable
from tests.forwarder_helpers import (
    CID,
    ENGINE,
    EPOCH,
    NID,
    REAPER_UID,
    Rig,
    container_doc,
    network_doc,
)
from tests.reaper_helpers import EXEC, EXEC2, INSTALL


class InProcess:
    """Hands raw bytes to the forwarder core, as the socket will in C-4."""

    def __init__(self, fw: Forwarder) -> None:
        self.fw = fw
        self.raw: list[bytes] = []
        self.down = False

    def exchange(self, raw: bytes) -> TransportReply:
        if self.down:
            raise ConnectionRefusedError("forwarder down")
        self.raw.append(raw)
        r = self.fw.handle(raw, REAPER_UID)
        return TransportReply(r.status, r.body)


class Setup:
    def __init__(self, active: Sequence[str] = (EXEC,)) -> None:
        self.rig = Rig()
        self.rig.past_holdoff()
        self.t = InProcess(self.rig.fw)
        self.source = VolatileSnapshotSeq(active)
        self.port = ForwarderDaemonPort(
            transport=self.t,
            signer=self.rig.signer,
            clock=self.rig.clock,
            source=self.source,
            installation_id=INSTALL,
            ledger_epoch=EPOCH,
        )

    def acts(self) -> list[tuple[str, str]]:
        return [(m, t.split("/v1.57", 1)[1]) for m, t in self.rig.daemon.acts()]

    def snapshots(self) -> int:
        return sum(1 for r in self.t.raw if r.startswith(b"POST /_cs/snapshot"))


@pytest.fixture
def s() -> Setup:
    return Setup()


def test_is_a_daemon_port(s: Setup) -> None:
    port: DaemonPort = s.port
    assert port.engine_id() == ENGINE


def test_list_by_execution_and_all(s: Setup) -> None:
    s.rig.daemon.list_body = json.dumps(
        [{"Id": CID, "Names": ["/cs-test"], "Labels": container_doc()["Config"]["Labels"]}]
    ).encode()
    found = s.port.list_by_execution(EXEC)
    # one container list and one network list; the fake returns the same body for both
    assert {r.id for r in found} == {CID}
    assert all(r.labels[LABEL_EXECUTION] == EXEC for r in found)
    assert s.port.list_all_labeled()
    lists = [t for _, t in s.rig.daemon.calls if "filters=" in t]
    assert lists and all(
        INSTALL in __import__("urllib.parse", fromlist=["x"]).unquote(t) for t in lists
    )


def test_list_items_without_a_usable_id_are_dropped_and_non_objects_are_refused(
    s: Setup,
) -> None:
    s.rig.daemon.list_body = json.dumps(
        [{"Id": "short"}, {"Id": CID, "Names": ["/a"], "Labels": {"cybersentinel.x": "y"}}]
    ).encode()
    assert [r.id for r in s.port.list_all_labeled()] == [CID, CID]
    s.rig.daemon.list_body = json.dumps(["x"]).encode()
    with pytest.raises(PortUnavailable):
        s.port.list_all_labeled()


def test_inspect_container_network_and_missing(s: Setup) -> None:
    c = s.port.inspect(CID)
    assert c is not None and c.kind == "container" and c.labels[LABEL_EXECUTION] == EXEC
    n = s.port.inspect(NID)
    assert n is not None and n.kind == "network"
    assert s.port.inspect("c" * 64) is None
    assert s.port.inspect("not-an-id") is None


def test_remove_running_container_is_kill_then_remove(s: Setup) -> None:
    c = s.port.inspect(CID)
    assert c is not None
    s.port.remove(c)
    assert s.acts() == [
        ("POST", f"/containers/{CID}/kill?signal=SIGKILL"),
        ("DELETE", f"/containers/{CID}?force=1"),
    ]


def test_remove_stopped_container_is_one_request(s: Setup) -> None:
    doc = container_doc()
    doc["State"]["Running"] = False
    s.rig.daemon.add(CID, "container", doc)
    c = s.port.inspect(CID)
    assert c is not None
    s.port.remove(c)
    assert s.acts() == [("DELETE", f"/containers/{CID}?force=1")]


def test_a_created_but_never_started_container_is_not_reported_as_stopped(s: Setup) -> None:
    """``scan_state`` must not read "never started" as "exited" (running is None, not False)."""
    doc = container_doc()
    doc["State"] = {"Running": False, "Status": "created"}
    s.rig.daemon.add(CID, "container", doc)
    created = s.port.inspect(CID)
    assert created is not None and created.running is None
    doc["State"] = {"Running": False, "Status": "exited"}
    s.rig.daemon.add(CID, "container", doc)
    exited = s.port.inspect(CID)
    assert exited is not None and exited.running is False
    doc["State"] = {"Running": True, "Status": "running"}
    s.rig.daemon.add(CID, "container", doc)
    running = s.port.inspect(CID)
    assert running is not None and running.running is True


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ("running", True),
        ("exited", False),
        ("dead", False),
        ("paused", None),
        ("restarting", None),
        ("removing", None),
        ("created", None),
        ("something-new", None),
        ("", None),
    ],
)
def test_only_exited_or_dead_reads_as_stopped_in_the_list_form(
    state: str, expected: bool | None
) -> None:
    doc = {"Id": CID, "Names": ["/c"], "Labels": {}, "State": state}
    got = ForwarderDaemonPort._resource("container", doc)
    assert got is not None and got.running is expected


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ({"Running": True, "Status": "running"}, True),
        ({"Running": True, "Paused": True, "Status": "paused"}, True),  # alive, never a stop
        ({"Running": False, "Status": "exited"}, False),
        ({"Running": False, "Status": "dead"}, False),
        ({"Running": False, "Status": "created"}, None),
        ({"Running": False, "Status": "restarting"}, None),
        ({"Running": False, "Status": "removing"}, None),
        ({"Running": False}, None),  # no status: unknown, not stopped
    ],
)
def test_only_exited_or_dead_reads_as_stopped_in_the_inspect_form(
    state: dict[str, object], expected: bool | None
) -> None:
    doc = {"Id": CID, "Name": "/c", "Config": {"Labels": {}}, "State": state}
    got = ForwarderDaemonPort._resource("container", doc)
    assert got is not None and got.running is expected


def test_a_created_container_is_still_removed_without_a_kill(s: Setup) -> None:
    doc = container_doc()
    doc["State"] = {"Running": False, "Status": "created"}
    s.rig.daemon.add(CID, "container", doc)
    c = s.port.inspect(CID)
    assert c is not None
    s.port.remove(c)
    assert s.acts() == [("DELETE", f"/containers/{CID}?force=1")]


def test_remove_network(s: Setup) -> None:
    n = s.port.inspect(NID)
    assert n is not None
    s.port.remove(n)
    assert s.acts() == [("DELETE", f"/networks/{NID}")]


def test_every_authorization_is_fresh(s: Setup) -> None:
    c = s.port.inspect(CID)
    assert c is not None
    s.port.remove(c)
    headers = [r for r in s.t.raw if b"X-CS-Authorization" in r]
    assert len(headers) == 2 and headers[0] != headers[1]
    assert s.rig.fw.counters.by_reason.get("auth_replayed", 0) == 0


def test_remove_of_a_vanished_object_is_quiet(s: Setup) -> None:
    c = s.port.inspect(CID)
    assert c is not None
    s.rig.daemon.objects.pop(CID)
    s.port.remove(c)
    assert s.acts() == []


def test_remove_without_execution_label_is_refused_locally(s: Setup) -> None:
    with pytest.raises(ForwarderRefused):
        s.port.remove(Resource(id=CID, kind="container", name="x", labels={}))
    assert s.acts() == []


def test_remove_with_wrong_kind_is_refused_locally(s: Setup) -> None:
    with pytest.raises(ForwarderRefused):
        s.port.remove(Resource(id=CID, kind="network", name="x", labels={LABEL_EXECUTION: EXEC}))
    assert s.acts() == []


def test_execution_not_in_active_set_is_a_refusal(s: Setup) -> None:
    s.source.active = [EXEC2]
    c = s.port.inspect(CID)
    assert c is not None
    with pytest.raises(ForwarderRefused) as ei:
        s.port.remove(c)
    assert ei.value.status == 403
    assert s.acts() == []


# -- snapshots


def test_snapshot_republished_on_change_and_after_30s_only(s: Setup) -> None:
    s.port.publish_snapshot()
    s.port.publish_snapshot()
    assert s.snapshots() == 1
    s.rig.clock.advance(29_000_000_000)
    s.port.publish_snapshot()
    assert s.snapshots() == 1
    s.rig.clock.advance(1_000_000_000)
    s.port.publish_snapshot()
    assert s.snapshots() == 2
    s.source.active = [EXEC, EXEC2]
    s.port.publish_snapshot()
    assert s.snapshots() == 3
    s.port.publish_snapshot(force=True)
    assert s.snapshots() == 4


def test_snapshot_seq_is_strictly_increasing_on_the_wire(s: Setup) -> None:
    for _ in range(3):
        s.port.publish_snapshot(force=True)
    assert s.rig.fw.counters.by_reason.get("snapshot_regressed", 0) == 0


def test_regressed_seq_surfaces_as_a_refusal(s: Setup) -> None:
    s.port.publish_snapshot(force=True)
    s.source._seq = 0  # what a non-durable counter does after a reaper restart
    with pytest.raises(ForwarderRefused):
        s.port.publish_snapshot(force=True)


def test_forwarder_restart_is_recovered_with_one_republish(s: Setup) -> None:
    c = s.port.inspect(CID)
    assert c is not None
    s.port.publish_snapshot()
    s.rig.restart()
    s.t.fw = s.rig.fw
    s.rig.past_holdoff()
    s.port.remove(c)  # first attempt: no snapshot, retried once with a new nonce
    assert [a for a in s.acts() if a[0] == "DELETE"] == [("DELETE", f"/containers/{CID}?force=1")]


def test_holdoff_after_restart_is_a_refusal_not_an_action(s: Setup) -> None:
    c = s.port.inspect(CID)
    assert c is not None
    s.rig.restart()
    s.t.fw = s.rig.fw
    with pytest.raises(ForwarderRefused):
        s.port.remove(c)
    assert s.acts() == []


# -- failure mapping


def test_forwarder_unreachable_maps_to_port_unavailable(s: Setup) -> None:
    s.t.down = True
    for call in (s.port.engine_id, s.port.list_all_labeled, lambda: s.port.inspect(CID)):
        with pytest.raises(PortUnavailable):
            call()
    with pytest.raises(PortUnavailable):
        s.port.remove(Resource(id=CID, kind="container", name="x", labels={LABEL_EXECUTION: EXEC}))


def test_daemon_unavailable_maps_to_port_unavailable(s: Setup) -> None:
    s.rig.daemon.unavailable = True
    with pytest.raises(PortUnavailable):
        s.port.engine_id()
    with pytest.raises(PortUnavailable):
        s.port.inspect(CID)


def test_unreadable_or_foreign_replies(s: Setup) -> None:
    s.rig.daemon.info_override = b"not json"
    with pytest.raises(PortUnavailable):
        s.port.engine_id()
    s.rig.daemon.info_override = b'{"ID": ""}'
    with pytest.raises(PortUnavailable):
        s.port.engine_id()
    s.rig.daemon.info_override = None
    s.rig.daemon.list_body = b'{"not": "a list"}'
    with pytest.raises(PortUnavailable):
        s.port.list_all_labeled()


def test_refusals_are_port_unavailable_for_the_engine(s: Setup) -> None:
    assert issubclass(ForwarderRefused, PortUnavailable)


def test_a_mid_remove_daemon_failure_leaves_no_action_claimed(s: Setup) -> None:
    c = s.port.inspect(CID)
    assert c is not None
    s.rig.daemon.act_status = 500
    with pytest.raises(PortUnavailable):
        s.port.remove(c)


def test_network_inspect_labels_come_from_the_network(s: Setup) -> None:
    s.rig.daemon.add(NID, "network", network_doc(execution=EXEC2))
    n = s.port.inspect(NID)
    assert n is not None and n.labels[LABEL_EXECUTION] == EXEC2
