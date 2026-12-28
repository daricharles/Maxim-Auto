"""Independent runtime-directory entry verification (ADR-020 §7.8.4). Host-free."""

from __future__ import annotations

import errno
import os
import socket
import tempfile
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.entries import (
    ObservationError,
    ReaperEntryVerifier,
    identity_digest,
    observed_policy,
    parse_observation,
)
from app.creation_broker.ports import NoEntryVerifier, PortError
from app.creation_broker.posix_acl import RT_DIR_ACL_V1, RT_PARENT_ACL_V1
from app.creation_broker.records import EntrySlot
from app.reaper.models import EntryObservation, ObservedEntry
from app.reaper.ports import PortUnavailable
from app.reaper_service.dirs import FsRuntimeDirs
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.entry_evidence import ReaperEntryEvidence
from app.services.real_launch.final_spec import HostBinding, RealSpecDenied, derive_real_final_spec
from app.services.real_launch.pipeline import EvidenceUnavailable
from tests.creation_broker_helpers import EXEC, Env
from tests.test_real_launch_fence_spec import (
    NOW_NS,
    POLICY,
    bundle_with_entry,
    receipt_for,
)
from tests.test_reaper_clients import Rig

pytestmark = pytest.mark.filterwarnings("ignore")


def obs(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": "egress.sock", "kind": "socket", "owner": "backend", "mode": 0o660,
        "nlink": 1, "size": 0, "has_acl": False, "acl": "",
    }  # fmt: skip
    base.update(over)
    return base


def wire(
    *entries: dict[str, Any],
    ok: bool = True,
    dir_acl: str = RT_DIR_ACL_V1,
    parent_acl: str = RT_PARENT_ACL_V1,
) -> dict[str, Any]:
    return {
        "identity_matches": ok,
        "entries": list(entries),
        "dir_acl": dir_acl,
        "parent_acl": parent_acl,
    }


# --- the pure mapping ------------------------------------------------------------------------


def test_an_observation_maps_to_the_declared_policy_vocabulary() -> None:
    assert observed_policy(obs()) == POLICY
    assert observed_policy(obs(mode=0o600)) == {"owner": "backend", "mode": "0600"}
    assert observed_policy(obs(nlink=2))["nlink"] == "2"
    assert observed_policy(obs(has_acl=True))["acl"] == "present"
    assert observed_policy(obs(owner="uid:5"))["owner"] == "uid:5"


@pytest.mark.parametrize(
    "bad",
    [
        None,
        {},
        {**wire(), "identity_matches": 1},
        {**wire(), "entries": "x"},
        {**wire(), "entries": [{}]},
        {**wire(), "entries": [{**obs(), "extra": 1}]},
        {**wire(), "entries": [obs(name="Bad Name")]},
        {**wire(), "entries": [obs(kind="fifo")]},
        {**wire(), "entries": [obs(owner="root")]},
        {**wire(), "entries": [obs(mode=True)]},
        {**wire(), "entries": [obs(mode=0o10000)]},
        {**wire(), "entries": [obs(has_acl="no")]},
        {**wire(), "entries": [obs(), obs()]},
        {**wire(), "entries": [obs(name=f"e{i}") for i in range(65)]},
    ],
)
def test_a_malformed_observation_is_rejected(bad: Any) -> None:
    with pytest.raises(ObservationError):
        parse_observation(bad)


def test_the_identity_digest_covers_everything_observed() -> None:
    base = identity_digest(EXEC, obs())
    assert base == identity_digest(EXEC, obs())
    for change in (
        {"size": 1},
        {"mode": 0o600},
        {"owner": "reaper"},
        {"nlink": 2},
        {"kind": "file"},
    ):
        assert identity_digest(EXEC, obs(**change)) != base
    assert identity_digest("other", obs()) != base


# --- the filesystem observer -----------------------------------------------------------------


@pytest.fixture
def fs() -> Any:
    root = Path(tempfile.mkdtemp(prefix="rt"))
    root.chmod(0o700)
    ids: dict[str, tuple[int, int]] = {}

    class Dirs(FsRuntimeDirs):
        pass

    d = Dirs(root, ids.get)
    ids[EXEC] = d.create(EXEC)
    yield d, root / EXEC, ids
    import shutil

    shutil.rmtree(root, ignore_errors=True)


def test_the_observer_reports_type_owner_mode_links_and_size(fs: Any) -> None:
    d, path, _ = fs
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(str(path / "egress.sock"))
    (path / "egress.sock").chmod(0o660)
    f = path / "secret"
    f.write_bytes(b"abcd")
    f.chmod(0o440)
    os.link(f, path / "twin")
    os.symlink("secret", path / "ln")
    try:
        seen = {e.name: e for e in d.observe_entries(EXEC).entries}
    finally:
        sock.close()
    assert seen["egress.sock"].kind == "socket" and seen["egress.sock"].mode == 0o660
    assert seen["egress.sock"].owner == "reaper" and seen["egress.sock"].nlink == 1
    assert seen["secret"].size == 4 and seen["secret"].nlink == 2 and seen["twin"].nlink == 2
    assert seen["ln"].kind == "symlink"  # never followed
    assert all(not e.has_acl for e in seen.values())


def test_a_replaced_directory_is_not_observed(fs: Any) -> None:
    d, _, ids = fs
    ids[EXEC] = (ids[EXEC][0], ids[EXEC][1] + 1)
    assert d.observe_entries(EXEC) == EntryObservation(identity_matches=False)


def test_the_owner_class_follows_the_configured_backend_uid(fs: Any, monkeypatch: Any) -> None:
    d, path, ids = fs
    (path / "x").write_text("")
    mine = os.geteuid()
    other = FsRuntimeDirs(d._root, ids.get, backend_uid=mine)
    monkeypatch.setattr(os, "geteuid", lambda: mine + 1)  # we are "not" the reaper now
    assert other._owner(mine) == "backend"
    assert other._owner(mine + 5) == "uid:" + str(mine + 5)


def test_acl_xattrs_are_detected_and_other_errors_fail_closed(fs: Any, monkeypatch: Any) -> None:
    d, path, _ = fs
    (path / "x").write_text("")
    real = os.listxattr
    monkeypatch.setattr(os, "listxattr", lambda p: ["system.posix_acl_access"])
    assert d.observe_entries(EXEC).entries[0].has_acl is True
    monkeypatch.setattr(os, "listxattr", lambda p: ["user.note"])
    assert d.observe_entries(EXEC).entries[0].has_acl is False

    def no_xattr(p: str) -> Any:
        raise OSError(errno.ENOTSUP, "no")

    monkeypatch.setattr(os, "listxattr", no_xattr)
    assert d.observe_entries(EXEC).entries[0].has_acl is False

    def broken(p: str) -> Any:
        raise OSError(errno.EIO, "io")

    monkeypatch.setattr(os, "listxattr", broken)
    with pytest.raises(PortUnavailable):
        d.observe_entries(EXEC)
    monkeypatch.setattr(os, "listxattr", real)


def test_a_flooded_directory_is_refused(fs: Any) -> None:
    d, path, _ = fs
    for i in range(65):
        (path / f"e{i}").write_text("")
    with pytest.raises(PortUnavailable):
        d.observe_entries(EXEC)


# --- the reaper verb and both clients --------------------------------------------------------


def seen(name: str = "egress.sock", **over: Any) -> ObservedEntry:
    base: dict[str, Any] = {
        "name": name, "kind": "socket", "owner": "backend", "mode": 0o660, "nlink": 1,
        "size": 0, "has_acl": False,
    }  # fmt: skip
    base.update(over)
    return ObservedEntry(**base)


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def test_both_peers_can_observe_an_open_execution_and_nothing_else(rig: Rig) -> None:
    from tests.test_reaper_clients import plain_request

    rig.client.register_intent(plain_request())
    rig.w.dirs.state[EXEC]["observed"] = [seen()]
    via_broker = rig.client.observe_entries(EXEC)
    via_backend = rig.backend().observe_entries(EXEC)
    assert (
        via_broker == via_backend and parse_observation(via_broker)[1][0]["name"] == "egress.sock"
    )
    # the verbs are role-bound: the other socket's verb is refused
    assert rig.backend_rpc.call({"verb": "verify_entries", "execution_id": EXEC})["ok"] is False
    assert rig.broker_rpc.call({"verb": "observe_entries", "execution_id": EXEC})["ok"] is False


def test_an_unknown_or_closed_execution_is_refused(rig: Rig) -> None:
    from tests.test_reaper_clients import plain_request

    with pytest.raises(PortError):
        rig.client.observe_entries(EXEC)
    with pytest.raises(ClientUnavailable):
        rig.backend().observe_entries(EXEC)
    rig.client.register_intent(plain_request())
    rig.w.ledger.transition(EXEC, "pending", "test")
    with pytest.raises(PortError, match="not_open"):
        rig.client.observe_entries(EXEC)


def test_a_malformed_execution_id_or_unreachable_directory_is_refused(rig: Rig) -> None:
    from tests.test_reaper_clients import plain_request

    assert rig.backend_rpc.call({"verb": "observe_entries", "execution_id": "x"})["ok"] is False
    rig.client.register_intent(plain_request())
    rig.w.dirs.unavailable = True
    with pytest.raises(PortError, match="port_unavailable"):
        rig.client.observe_entries(EXEC)


# --- evidence -> final spec ------------------------------------------------------------------


def derived(env: Env, evidence: Any) -> Any:
    bundle = bundle_with_entry()
    receipt, _ = receipt_for(env.signer, bundle)
    return bundle, receipt, evidence


def collect(observation: Any, bundle: Any = None) -> Any:
    bundle = bundle or bundle_with_entry()
    return ReaperEntryEvidence(lambda _eid: observation).collect(bundle.broker_request)


def spec_for(env: Env, evidence: Any) -> Any:
    bundle = bundle_with_entry()
    receipt, _ = receipt_for(env.signer, bundle)
    return derive_real_final_spec(
        bundle, receipt, evidence, now_boot_ns=NOW_NS,
        effective_deadline_boot_ns=bundle.backend_request.lifetime_deadline_boot_ns,
        host=HostBinding("operator_attested_lab", "d" * 64, True),
    )  # fmt: skip


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


def test_matching_observations_become_independent_evidence_for_the_spec(env: Env) -> None:
    ev = collect(wire(obs()))
    assert ev[0].verifier_id == "reaper" and ev[0].observed_policy == POLICY
    spec = spec_for(env, ev)
    assert spec.entry_bindings[0].verifier_id == "reaper"


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        (obs(mode=0o666), "entry_permission_mismatch"),  # wider
        (obs(mode=0o600), "entry_permission_mismatch"),  # silently narrower
        (obs(owner="uid:42"), "entry_permission_mismatch"),
        (obs(nlink=2), "entry_permission_mismatch"),
        (obs(has_acl=True), "entry_permission_mismatch"),
        (obs(kind="file"), "entry_kind_mismatch"),
    ],
)
def test_any_difference_between_observed_and_declared_denies(
    env: Env, entry: dict[str, Any], reason: str
) -> None:
    with pytest.raises(RealSpecDenied) as exc:
        spec_for(env, collect(wire(entry)))
    assert exc.value.reason == reason


def test_a_missing_or_extra_entry_denies(env: Env) -> None:
    with pytest.raises(RealSpecDenied, match="entry_evidence_missing"):
        spec_for(env, collect(wire()))
    with pytest.raises(RealSpecDenied, match="entry_undeclared"):
        spec_for(env, collect(wire(obs(), obs(name="extra"))))


def test_the_source_fails_closed_when_the_reaper_cannot_say() -> None:
    def down(_eid: str) -> Any:
        raise ClientUnavailable("down")

    bundle = bundle_with_entry()
    with pytest.raises(EvidenceUnavailable):
        ReaperEntryEvidence(down).collect(bundle.broker_request)
    with pytest.raises(EvidenceUnavailable):
        collect(wire(obs(), ok=False))
    with pytest.raises(EvidenceUnavailable):
        collect({"nope": 1})


def test_a_request_without_entries_asks_nobody() -> None:
    from tests.creation_broker_helpers import container, request

    def never(_eid: str) -> Any:
        raise AssertionError("must not be asked")

    assert ReaperEntryEvidence(never).collect(request(mode="none", slots=(container(),))) == ()


# --- broker re-verification at start ---------------------------------------------------------


def bindings(env: Env, observation: Any = None) -> tuple[Any, list[Any]]:
    bundle = bundle_with_entry()
    spec = spec_for(env, collect(observation or wire(obs())))
    return bundle, spec.to_dict()["entry_bindings"]


def verify(bundle: Any, bound: list[Any], observation: Any) -> str | None:
    def observe(_eid: str) -> Any:
        if isinstance(observation, Exception):
            raise observation
        return observation

    return ReaperEntryVerifier(observe).verify(bundle.broker_request, bound)


def test_the_broker_accepts_what_it_sees_again(env: Env) -> None:
    bundle, bound = bindings(env)
    assert verify(bundle, bound, wire(obs())) is None


@pytest.mark.parametrize(
    ("after", "reason"),
    [
        (wire(obs(mode=0o666)), "entry_permission_mismatch"),
        (wire(obs(has_acl=True)), "entry_permission_mismatch"),
        (wire(obs(size=9)), "entry_changed"),  # same policy, different object
        (wire(), "entry_set_mismatch"),
        (wire(obs(), obs(name="extra")), "entry_set_mismatch"),
        (wire(obs(), ok=False), "runtime_dir_replaced"),
        (PortError("reaper_unavailable"), "entry_verifier_unavailable"),
        ({"junk": 1}, "entry_verifier_unavailable"),
    ],
)
def test_any_change_between_the_fence_and_start_denies(env: Env, after: Any, reason: str) -> None:
    bundle, bound = bindings(env)
    assert verify(bundle, bound, after) == reason


def test_forged_or_malformed_bindings_are_refused(env: Env) -> None:
    bundle, bound = bindings(env)
    forged = [[*bound[0][:4], "backend", bound[0][5]]]
    assert verify(bundle, forged, wire(obs())) == "entry_changed"
    assert verify(bundle, [], wire(obs())) == "entry_binding_mismatch"
    assert verify(bundle, [bound[0], bound[0]], wire(obs())) == "entry_binding_mismatch"
    assert verify(bundle, [["egress.sock"]], wire(obs())) == "entry_binding_invalid"
    assert verify(bundle, [5], wire(obs())) == "entry_binding_invalid"
    other_profile = [[bound[0][0], bound[0][1], "other", *bound[0][3:]]]
    assert verify(bundle, other_profile, wire(obs())) == "entry_changed"


def test_no_declared_entries_and_no_bindings_needs_no_lookup() -> None:
    from tests.creation_broker_helpers import container, request

    def never(_eid: str) -> Any:
        raise AssertionError("must not be asked")

    assert ReaperEntryVerifier(never).verify(request(mode="none", slots=(container(),)), []) is None
    # a binding with nothing declared is not silently accepted
    r = ReaperEntryVerifier(lambda _e: wire()).verify(
        request(mode="none", slots=(container(),)), [["x"]]
    )
    assert r is not None


def test_the_default_verifier_still_refuses_and_main_wires_the_reaper_one() -> None:
    import inspect

    from app.creation_broker import main

    assert NoEntryVerifier().verify(bundle_with_entry().broker_request, []) == (
        "entry_verifier_unavailable"
    )
    src = inspect.getsource(main.build)
    assert "ReaperEntryVerifier(client.observe_entries)" in src and "NoEntryVerifier()" in src


def test_start_through_the_real_broker_rejects_a_changed_entry(tmp_path: Path) -> None:
    from tests.broker_service_helpers import Service
    from tests.creation_broker_helpers import container, request

    entry = EntrySlot(
        slot_id="sock", name="egress.sock", entry_kind="socket",
        permission_profile_id="sock-0660", policy=dict(POLICY),
    )  # fmt: skip
    req = request(mode="none", slots=(entry, container()))
    svc = Service(tmp_path)
    state: dict[str, Any] = {"obs": wire(obs())}
    svc.broker = svc.make_broker(entries=ReaperEntryVerifier(lambda _e: state["obs"]))
    reply, req, prov = svc.prepare(req)
    assert reply.status == "ok", reply.reason
    entry_b = [
        entry.name, entry.entry_kind, entry.permission_profile_id,
        [list(p) for p in sorted(entry.policy.items())], "reaper",
        identity_digest(EXEC, obs()),
    ]  # fmt: skip
    state["obs"] = wire(obs(mode=0o666))  # widened after the fence
    refused = svc.launch(reply, req, prov, spec_over={"entry_bindings": [entry_b]})
    assert refused.status == "refused" and refused.reason == "entry_permission_mismatch"
    assert svc.daemon.started == []
