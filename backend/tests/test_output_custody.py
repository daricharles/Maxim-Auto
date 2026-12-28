"""Output custody (U-1): a reaper-owned staging directory, harvested through the reaper, removed in
every cleanup pass. Real filesystem under a temporary directory; no host, no daemon."""

from __future__ import annotations

import errno
import json
import os
import shutil
import socket
import stat
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.build import container_body, mount_source
from app.creation_broker.config import ConfigError
from app.creation_broker.ports import IntentAck, PortError
from app.creation_broker.posix_acl import AclSubjects
from app.creation_broker.records import OutputStagingSlot
from app.creation_broker.slots import AckOutputCustody, NoOutputCustody, RuntimeSlotProvider
from app.reaper.engine import Role
from app.reaper.ledger import LedgerError
from app.reaper.ports import PortUnavailable, StagingRefused
from app.reaper_service.broker_client import intent_for
from app.reaper_service.staging import FsStaging
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.harvest import HarvestError, harvest_output
from tests.broker_service_helpers import BUILD, plain_request
from tests.creation_broker_helpers import BOOT, EXEC, NOW, H, container, request
from tests.reaper_helpers import INSTALL as REAPER_INSTALL
from tests.test_reaper_clients import Rig
from tests.test_runtime_slot_providers import GRANT
from tests.xattr_model import install_fake_xattrs

ME = os.geteuid()
SUBJECTS = AclSubjects(backend_uid=ME + 1000, daemon_uid=ME + 1001, mapped_uid=ME + 1002)

pytestmark = pytest.mark.filterwarnings("ignore")
NS = NOW * 1_000_000


# --- the filesystem owner --------------------------------------------------------------------


@pytest.fixture
def fs() -> Any:
    root = Path(tempfile.mkdtemp(prefix="st"))
    root.chmod(0o700)
    ids: dict[str, tuple[int, int]] = {}
    st = FsStaging(root, ids.get, max_file=1024, max_total=4096, max_files=8)
    ids[EXEC] = st.create(EXEC)
    yield st, root / EXEC, ids, root
    shutil.rmtree(root, ignore_errors=True)


def test_the_directory_is_private_empty_and_reaper_owned(fs: Any) -> None:
    st, path, ids, _ = fs
    meta = path.stat()
    assert stat.S_IMODE(meta.st_mode) == 0o700 and meta.st_uid == os.geteuid()
    assert ids[EXEC] == (meta.st_dev, meta.st_ino)
    assert st.observe(EXEC).exists and st.observe(EXEC).identity_matches
    assert st.names() == (EXEC,)


def test_a_crashed_creation_is_adopted_only_if_pristine(fs: Any) -> None:
    st, path, ids, _ = fs
    assert st.create(EXEC) == ids[EXEC]  # empty and private: adopted again
    (path / "left").write_text("x")
    with pytest.raises(PortUnavailable):
        st.create(EXEC)
    (path / "left").unlink()
    path.chmod(0o755)
    with pytest.raises(PortUnavailable):
        st.create(EXEC)


def test_a_root_that_is_not_private_is_refused(fs: Any) -> None:
    st, _, _, root = fs
    root.chmod(0o750)
    with pytest.raises(PortUnavailable, match="not private"):
        st.create("22222222-2222-4222-8222-222222222222")


def test_a_malformed_execution_id_is_refused(fs: Any) -> None:
    st = fs[0]
    for bad in ("../x", "", "x" * 40):
        with pytest.raises(PortUnavailable):
            st.create(bad)


def test_normal_output_is_listed_with_sizes_and_hashes(fs: Any) -> None:
    st, path, _, _ = fs
    (path / "report.json").write_bytes(b'{"a":1}')
    (path / "sub").mkdir()
    (path / "sub" / "raw.txt").write_bytes(b"hello")
    m = st.manifest(EXEC)
    assert [(f.path, f.size) for f in m.files] == [("report.json", 7), ("sub/raw.txt", 5)]
    import hashlib

    assert m.files[1].sha256 == hashlib.sha256(b"hello").hexdigest() and m.rejected == ()
    assert st.read(EXEC, "sub/raw.txt", 1, 3) == b"ell"
    assert st.read(EXEC, "sub/raw.txt", 5, 10) == b""


def test_links_special_files_odd_names_and_acls_are_rejected_not_listed(
    fs: Any, monkeypatch: Any
) -> None:
    st, path, _, _ = fs
    (path / "ok").write_bytes(b"x")
    outside = path.parent / "secret"
    outside.write_text("do not read")
    os.symlink(outside, path / "sym")
    os.link(path / "ok", path / "twin")  # both names now have two links
    os.mkfifo(path / "fifo")
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(str(path / "s.sock"))
    (path / "bad name").write_bytes(b"x")
    (path / ".hidden").write_bytes(b"x")
    try:
        m = st.manifest(EXEC)
    finally:
        sock.close()
    got = {r.path: r.reason for r in m.rejected}
    assert got["sym"] == "symlink" and got["fifo"] == "special_file"
    assert got["s.sock"] == "special_file" and got["bad name"] == "bad_name"
    assert got[".hidden"] == "bad_name"
    assert got["ok"] == "hard_link" and got["twin"] == "hard_link"
    assert m.files == ()
    monkeypatch.setattr(os, "listxattr", lambda p: ["system.posix_acl_access"])
    (path / "ok").unlink()
    (path / "twin").write_bytes(b"y")  # a fresh single-link file
    (path / "twin2").write_bytes(b"z")
    assert {r.reason for r in st.manifest(EXEC).rejected} >= {"acl"}


def test_a_deep_tree_is_rejected_past_the_depth_cap(fs: Any) -> None:
    st, path, _, _ = fs
    cur = path
    for i in range(10):
        cur = cur / f"d{i}"
        cur.mkdir()
    (cur / "f").write_bytes(b"x")
    m = st.manifest(EXEC)
    assert m.files == () and any(r.reason == "too_deep" for r in m.rejected)


@pytest.mark.parametrize(
    "build",
    [
        lambda p: (p / "big").write_bytes(b"x" * 2000),  # per file
        lambda p: [(p / f"f{i}").write_bytes(b"x" * 900) for i in range(5)],  # total
        lambda p: [(p / f"f{i}").write_bytes(b"x") for i in range(9)],  # count
    ],
)
def test_a_cap_breach_refuses_the_whole_listing(fs: Any, build: Any) -> None:
    st, path, _, _ = fs
    build(path)
    with pytest.raises(StagingRefused, match="output_cap_exceeded"):
        st.manifest(EXEC)


def test_reads_never_follow_links_or_leave_the_directory(fs: Any) -> None:
    st, path, _, _ = fs
    outside = path.parent / "secret"
    outside.write_text("do not read")
    os.symlink(outside, path / "sym")
    (path / "d").mkdir()
    os.symlink(path.parent, path / "d" / "up")
    (path / "ok").write_bytes(b"x")
    os.link(path / "ok", path / "twin")
    for bad in (
        "sym",
        "d/up/secret",
        "twin",
        "ok",
        "../secret",
        "/etc/passwd",
        "d//x",
        "",
        "a" * 70,
    ):
        with pytest.raises(StagingRefused):
            st.read(EXEC, bad, 0, 10)
    for offset, length in ((-1, 10), (0, 0), (0, 300_000)):
        with pytest.raises(StagingRefused, match="bad_request"):
            st.read(EXEC, "ok", offset, length)


def test_a_replaced_directory_is_neither_listed_nor_read_nor_removed(fs: Any) -> None:
    st, path, _ids, root = fs
    (path / "f").write_bytes(b"x")
    os.rename(path, root / "moved")
    os.mkdir(path, 0o700)
    (path / "victim").write_bytes(b"keep me")
    assert st.observe(EXEC).identity_matches is False
    with pytest.raises(StagingRefused, match="staging_identity_changed"):
        st.manifest(EXEC)
    with pytest.raises(StagingRefused):
        st.read(EXEC, "victim", 0, 10)
    st.remove(EXEC)
    assert (path / "victim").read_bytes() == b"keep me"


def test_removal_takes_the_tree_and_never_what_a_link_points_at(fs: Any) -> None:
    st, path, _, root = fs
    outside = root / "precious"
    outside.mkdir()
    (outside / "keep").write_text("keep")
    (path / "a" / "b").mkdir(parents=True)
    (path / "a" / "b" / "f").write_text("x")
    os.symlink(outside, path / "link")
    os.symlink(outside / "keep", path / "a" / "filelink")
    st.remove(EXEC)
    assert not path.exists() and (outside / "keep").read_text() == "keep"
    assert not st.observe(EXEC).exists
    st.remove(EXEC)  # idempotent


def test_an_entry_the_reaper_cannot_enter_is_left_and_reported(fs: Any) -> None:
    st, path, _, _ = fs
    (path / "locked").mkdir()
    (path / "locked" / "f").write_text("x")
    (path / "locked").chmod(0)
    try:
        st.remove(EXEC)
        still = st.observe(EXEC).exists if os.geteuid() != 0 else True
    finally:
        (path / "locked").chmod(0o700)
    assert still  # the engine then reports staging_remaining; nothing was forced


# --- the reaper engine -----------------------------------------------------------------------


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: Any) -> Any:
    install_fake_xattrs(monkeypatch)
    root = Path(tempfile.mkdtemp(prefix="rs"))
    root.chmod(0o700)
    r = Rig(tmp_path)

    def identity(eid: str) -> tuple[int, int] | None:
        row = r.w.ledger.get_intent(eid)
        if row is None:
            return None
        grant = json.loads(json.loads(row["ack_json"])["record_json"]).get("output_staging")
        return None if grant is None else (int(grant["st_dev"]), int(grant["st_ino"]))

    r.staging = FsStaging(root, identity, acl_subjects=lambda: SUBJECTS)
    r.staging.prepare_root()
    r.reaper._staging = r.staging  # the Rig builds a staging-less reaper
    r.root = root
    yield r
    shutil.rmtree(root, ignore_errors=True)


def assert_runtime_dir_rolled_back(rig: Any) -> None:
    """The reaper removed the runtime directory it created for the refused intent."""
    assert rig.w.dirs.dir_removals == 1 and not rig.w.dirs.state[EXEC]["exists"]


def staged_request() -> Any:
    return request(mode="none")


def test_the_intent_creates_the_directory_and_the_signed_ack_grants_it(rig: Any) -> None:
    ack = rig.client.register_intent(staged_request())
    assert ack.output_staging is not None and ack.runtime_dir is not None
    meta = (rig.root / EXEC).stat()
    assert ack.output_staging == (meta.st_dev, meta.st_ino)
    assert rig.client.register_intent(staged_request()).output_staging == ack.output_staging


def test_a_request_without_the_slot_gets_no_directory(rig: Any) -> None:
    ack = rig.client.register_intent(plain_request())
    assert ack.output_staging is None and not (rig.root / EXEC).exists()


def test_without_a_staging_port_the_declaration_is_refused(rig: Any) -> None:
    rig.reaper._staging = None
    with pytest.raises(PortError, match="output_custody_unavailable"):
        rig.client.register_intent(staged_request())
    assert not (rig.root / EXEC).exists()
    assert_runtime_dir_rolled_back(rig)


def test_an_uncommittable_intent_removes_the_directory_it_made(rig: Any, monkeypatch: Any) -> None:
    def boom(*a: Any, **k: Any) -> Any:
        raise LedgerError("sequence_mismatch")

    monkeypatch.setattr(rig.w.ledger, "insert_intent", boom)
    with pytest.raises(PortError, match="ledger_unavailable"):
        rig.client.register_intent(staged_request())
    assert not (rig.root / EXEC).exists()
    assert_runtime_dir_rolled_back(rig)


def test_a_failed_staging_creation_refuses_before_any_ack(rig: Any) -> None:
    (rig.root / EXEC).mkdir()
    (rig.root / EXEC / "junk").write_text("x")  # not pristine: cannot be adopted
    with pytest.raises(PortError, match="port_unavailable"):
        rig.client.register_intent(staged_request())
    assert rig.w.ledger.get_intent(EXEC) is None
    assert_runtime_dir_rolled_back(rig)


def test_an_unusable_staging_root_leaves_no_runtime_directory_behind(rig: Any) -> None:
    os.chmod(rig.root, 0o755)  # noqa: S103 (the mask-zeroed / foreign-mode root: not private to the reaper)
    with pytest.raises(PortError, match="port_unavailable"):
        rig.client.register_intent(staged_request())
    assert rig.w.ledger.get_intent(EXEC) is None
    assert_runtime_dir_rolled_back(rig)


def test_a_committed_intent_keeps_its_runtime_directory(rig: Any) -> None:
    rig.client.register_intent(staged_request())
    assert rig.w.dirs.dir_removals == 0 and rig.w.dirs.state[EXEC]["exists"]


def test_a_rollback_never_removes_the_directory_of_an_existing_intent(rig: Any) -> None:
    rig.client.register_intent(staged_request())
    rig.reaper._rollback_dir(EXEC, (1, 2))  # even asked to, an accepted intent's directory stays
    assert rig.w.dirs.dir_removals == 0


def cleanup(rig: Any) -> Any:
    return rig.reaper.run_cleanup_pass(EXEC, now_ns=NS)


def fill(rig: Any) -> None:
    d = rig.root / EXEC
    (d / "report.json").write_text("{}")
    (d / "sub").mkdir()
    os.symlink("/etc", d / "sub" / "etc")


def test_cleanup_after_a_normal_finish_removes_the_staging_and_witnesses_it(rig: Any) -> None:
    rig.client.register_intent(staged_request())
    fill(rig)
    assert rig.backend().execution_finished(EXEC).ok
    rig.backend().credentials_revoked(EXEC)
    out = cleanup(rig)
    assert out.state == "verified", out.reason
    assert not (rig.root / EXEC).exists()
    witness = {w["resource_class"]: w for w in json.loads(_att(out))["witnesses"]}["runtime_files"]
    assert witness["clean"] and witness["evidence"].endswith("+staging")


def _att(out: Any) -> str:
    return out.attestation.record_json


def test_cleanup_runs_the_same_way_after_a_stop_and_after_a_deadline(rig: Any) -> None:
    rig.client.register_intent(staged_request())
    fill(rig)
    rig.backend().credentials_revoked(EXEC)
    assert rig.reaper.sweep_deadlines(10**18) == [EXEC]  # the deadline passed: the crash path
    assert cleanup(rig).state == "verified"
    assert not (rig.root / EXEC).exists()


def test_staging_that_cannot_be_removed_keeps_the_row_pending(rig: Any, monkeypatch: Any) -> None:
    rig.client.register_intent(staged_request())
    rig.backend().credentials_revoked(EXEC)
    rig.backend().execution_finished(EXEC)
    with monkeypatch.context() as m:  # not undo(): the xattr model must stay installed
        m.setattr(rig.staging, "remove", lambda eid: None)
        out = cleanup(rig)
    assert out.state == "pending" and out.reason == "staging_remaining"
    assert (rig.root / EXEC).exists()
    assert cleanup(rig).state == "verified"  # retried by the normal passes


def test_a_replaced_staging_directory_is_left_alone_and_flagged(rig: Any) -> None:
    rig.client.register_intent(staged_request())
    rig.backend().credentials_revoked(EXEC)
    rig.backend().execution_finished(EXEC)
    d = rig.root / EXEC
    os.rename(d, rig.root / "moved")
    d.mkdir(mode=0o700)
    (d / "victim").write_text("keep")
    out = cleanup(rig)
    assert out.state == "ownership_unknown" and out.reason == "staging_identity_changed"
    assert (d / "victim").read_text() == "keep"


def test_unaccounted_staging_directories_are_recorded_once_never_deleted(rig: Any) -> None:
    stray = "33333333-3333-4333-8333-333333333333"
    (rig.root / stray).mkdir(mode=0o700)
    assert rig.reaper.sweep_staging_orphans() == [stray]
    assert rig.reaper.sweep_staging_orphans() == []
    assert (rig.root / stray).exists()


# --- harvest ---------------------------------------------------------------------------------


def test_normal_output_is_harvested_into_a_new_immutable_directory(
    rig: Any, tmp_path: Path
) -> None:
    rig.client.register_intent(staged_request())
    d = rig.root / EXEC
    (d / "report.json").write_text('{"findings":[]}')
    (d / "sub").mkdir()
    big = os.urandom(300 * 1024)  # more than one chunk
    (d / "sub" / "raw.bin").write_bytes(big)
    os.symlink("/etc/passwd", d / "evil")
    backend = rig.backend()
    dest = tmp_path / "evidence"
    result = harvest_output(backend, EXEC, dest)
    assert (dest / "report.json").read_text() == '{"findings":[]}'
    assert (dest / "sub" / "raw.bin").read_bytes() == big
    assert not (dest / "evil").exists() and result.rejected == (("evil", "symlink"),)
    assert {f[0] for f in result.files} == {"report.json", "sub/raw.bin"}
    assert stat.S_IMODE((dest / "report.json").stat().st_mode) == 0o600
    with pytest.raises(HarvestError, match="destination_exists"):
        harvest_output(backend, EXEC, dest)  # a rerun never overwrites
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".harvest-")]


def test_a_file_that_changes_mid_harvest_leaves_nothing_behind(rig: Any, tmp_path: Path) -> None:
    rig.client.register_intent(staged_request())
    parent = tmp_path / "evidence"
    parent.mkdir()
    f = rig.root / EXEC / "a.txt"
    f.write_text("before")

    class Racy:
        def __init__(self, inner: Any) -> None:
            self.inner = inner

        def harvest_list(self, eid: str) -> Any:
            out = self.inner.harvest_list(eid)
            f.write_text("AFTER!")  # same size, different bytes
            return out

        def harvest_read(self, *a: Any) -> Any:
            return self.inner.harvest_read(*a)

    with pytest.raises(HarvestError, match="file_changed"):
        harvest_output(Racy(rig.backend()), EXEC, parent / "out")
    assert list(parent.iterdir()) == []


def test_a_file_that_grows_mid_harvest_is_refused(rig: Any, tmp_path: Path) -> None:
    rig.client.register_intent(staged_request())
    parent = tmp_path / "evidence"
    parent.mkdir()
    f = rig.root / EXEC / "a.txt"
    f.write_text("abc")

    class Grow:
        def __init__(self, inner: Any) -> None:
            self.inner = inner

        def harvest_list(self, eid: str) -> Any:
            out = self.inner.harvest_list(eid)
            f.write_text("abcdef")
            return out

        def harvest_read(self, *a: Any) -> Any:
            return self.inner.harvest_read(*a)

    with pytest.raises(HarvestError, match="file_grew"):
        harvest_output(Grow(rig.backend()), EXEC, parent / "out")
    assert list(parent.iterdir()) == []


def test_the_reaper_answers_harvest_only_for_the_backend_and_an_open_execution(rig: Any) -> None:
    rig.client.register_intent(staged_request())
    (rig.root / EXEC / "a").write_text("x")
    listing = {"verb": "harvest_list", "execution_id": EXEC}
    assert rig.broker_rpc.call(listing)["ok"] is False  # the broker has no harvest verbs
    assert rig.backend_rpc.call(listing)["ok"] is True
    read = {"verb": "harvest_read", "execution_id": EXEC, "path": "a", "offset": 0, "length": 5}
    assert rig.backend_rpc.call(read)["data"]["length"] == 1
    rig.backend().execution_finished(EXEC)
    for doc in (listing, read):
        out = rig.backend_rpc.call(doc)
        assert out["ok"] is False and out["reason"] == "not_open"


def test_harvest_is_refused_without_staging_or_for_unknown_executions(rig: Any) -> None:
    listing = {"verb": "harvest_list", "execution_id": EXEC}
    assert rig.backend_rpc.call(listing)["reason"] == "unknown_execution"
    rig.client.register_intent(plain_request())  # no staging slot
    assert rig.backend_rpc.call(listing)["reason"] == "no_staging"
    rig.reaper._staging = None
    assert rig.backend_rpc.call(listing)["reason"] == "output_custody_unavailable"


def test_a_cap_breach_and_bad_arguments_are_refused_not_crashed(rig: Any) -> None:
    rig.client.register_intent(staged_request())
    rig.reaper._staging = FsStaging(
        rig.root, rig.staging._identity, max_files=1, acl_subjects=lambda: SUBJECTS
    )
    for n in ("a", "b"):
        (rig.root / EXEC / n).write_text("x")
    out = rig.backend_rpc.call({"verb": "harvest_list", "execution_id": EXEC})
    assert out["ok"] is False and out["reason"] == "output_cap_exceeded"
    for bad in (
        {"verb": "harvest_read", "execution_id": EXEC, "path": "../x", "offset": 0, "length": 5},
        {"verb": "harvest_read", "execution_id": EXEC, "path": "a", "offset": -1, "length": 5},
        {"verb": "harvest_read", "execution_id": EXEC, "path": "a", "offset": 0, "length": 0},
        {"verb": "harvest_read", "execution_id": EXEC, "path": 5, "offset": 0, "length": 5},
        {"verb": "harvest_read", "execution_id": EXEC, "path": "a"},
    ):
        assert rig.backend_rpc.call(bad)["ok"] is False


class Fixed:
    """A harvest source returning canned replies, for malformed-manifest cases."""

    def __init__(self, listing: Any, chunks: Any = None) -> None:
        self.listing, self.chunks = listing, chunks

    def harvest_list(self, eid: str) -> Any:
        if isinstance(self.listing, Exception):
            raise self.listing
        return self.listing

    def harvest_read(self, *a: Any) -> Any:
        return self.chunks


OKF = {"path": "a", "size": 1, "sha256": "a" * 64}


@pytest.mark.parametrize(
    "listing",
    [
        {},
        {"files": "x", "rejected": []},
        {"files": [], "rejected": [{"path": "x"}]},
        {"files": [{**OKF, "extra": 1}], "rejected": []},
        {"files": [{**OKF, "path": "../a"}], "rejected": []},
        {"files": [{**OKF, "path": "a//b"}], "rejected": []},
        {"files": [{**OKF, "path": "/abs"}], "rejected": []},
        {"files": [{**OKF, "size": -1}], "rejected": []},
        {"files": [{**OKF, "size": True}], "rejected": []},
        {"files": [{**OKF, "size": 17 * 1024 * 1024}], "rejected": []},
        {"files": [{**OKF, "sha256": "zz"}], "rejected": []},
        {"files": [OKF, OKF], "rejected": []},
        {"files": [{**OKF, "path": f"f{i}"} for i in range(257)], "rejected": []},
        {
            "files": [{**OKF, "path": f"f{i}", "size": 16 * 1024 * 1024} for i in range(5)],
            "rejected": [],
        },
    ],
)
def test_a_malformed_or_oversized_manifest_is_refused(listing: Any, tmp_path: Path) -> None:
    with pytest.raises(HarvestError, match="manifest_malformed"):
        harvest_output(Fixed(listing), EXEC, tmp_path / "out")
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    ("chunk", "reason"),
    [
        ({"data": 5}, "chunk_malformed"),
        ({"data": "!!!"}, "chunk_malformed"),
        ({"data": "QUJDREVG"}, "chunk_oversized"),  # more than was asked for
    ],
)
def test_malformed_chunks_are_refused_and_leave_nothing(
    chunk: Any, reason: str, tmp_path: Path
) -> None:
    with pytest.raises(HarvestError, match=reason):
        harvest_output(Fixed({"files": [OKF], "rejected": []}, chunk), EXEC, tmp_path / "out")
    assert list(tmp_path.iterdir()) == []


def test_an_unreachable_reaper_and_an_unwritable_destination_are_clean_failures(
    tmp_path: Path,
) -> None:
    with pytest.raises(HarvestError, match="reaper_unavailable"):
        harvest_output(Fixed(ClientUnavailable("down")), EXEC, tmp_path / "out")
    with pytest.raises(HarvestError, match="destination_unwritable"):
        harvest_output(Fixed({"files": [], "rejected": []}), EXEC, tmp_path / "no" / "out")


def test_a_destination_that_is_a_symlink_is_refused(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    os.symlink(tmp_path / "real", tmp_path / "link")
    with pytest.raises(HarvestError, match="destination_exists"):
        harvest_output(Fixed({"files": [], "rejected": []}), EXEC, tmp_path / "link")


# --- the broker side -------------------------------------------------------------------------


def test_the_intent_declares_staging_only_when_the_request_has_the_slot(rig: Any) -> None:
    assert intent_for(
        staged_request(), installation_id=REAPER_INSTALL, clock=rig.clock
    ).output_staging
    assert not intent_for(
        plain_request(), installation_id=REAPER_INSTALL, clock=rig.clock
    ).output_staging


def ack(grant: Any = (64769, 7)) -> IntentAck:
    return IntentAck("ack-1", H, BOOT, NOW + 60_000, GRANT, grant)


def test_the_broker_binds_the_directory_the_reaper_granted(rig: Any) -> None:
    got = rig.client.register_intent(staged_request())
    prov = RuntimeSlotProvider(REAPER_INSTALL, AckOutputCustody())
    bindings = {b.slot_id: b for b in prov.bind(staged_request(), got)}
    assert bindings["outstage"].object_kind == "output_staging"
    assert bindings["outstage"].name == EXEC


def test_without_a_grant_or_with_a_refusing_custody_nothing_binds() -> None:
    prov = RuntimeSlotProvider(REAPER_INSTALL, AckOutputCustody())
    with pytest.raises(PortError, match="output_staging_grant_missing"):
        prov.bind(staged_request(), ack(None))
    refusing = RuntimeSlotProvider(REAPER_INSTALL, NoOutputCustody())
    with pytest.raises(PortError, match="output_custody_unavailable"):
        refusing.bind(staged_request(), ack())
    with pytest.raises(PortError, match="output_custody_invalid"):
        prov.bind(staged_request(), ack((0, 0)))


def test_two_staging_slots_are_refused() -> None:
    req = request(
        mode="none",
        slots=(
            container(),
            OutputStagingSlot(slot_id="a", handle_id="out1"),
            OutputStagingSlot(slot_id="b", handle_id="out2"),
        ),
    )
    with pytest.raises(PortError, match="output_staging_slot_repeated"):
        RuntimeSlotProvider(REAPER_INSTALL, AckOutputCustody()).bind(req, ack())


def test_main_wires_the_ack_custody_only_with_a_reaper() -> None:
    import inspect

    from app.creation_broker import main

    src = inspect.getsource(main.build)
    assert "custody = AckOutputCustody()" in src and "NoOutputCustody()" in src


def test_per_execution_mount_sources_are_resolved_and_checked() -> None:
    cfg = replace(BUILD, per_execution=frozenset({"runtime"}))
    req = request(mode="none")
    scan = next(s for s in req.slots if s.kind == "scanner_container")
    assert mount_source(cfg, req, "runtime") == f"/srv/runtime/{EXEC}"
    assert mount_source(cfg, req, "output") == "/srv/output"
    body = container_body(cfg, req, scan, {})
    assert [m["Source"] for m in body["HostConfig"]["Mounts"]] == [f"/srv/runtime/{EXEC}"]
    assert [m["Source"] for m in container_body(BUILD, req, scan, {})["HostConfig"]["Mounts"]] == [
        "/srv/runtime"
    ]


def test_the_config_accepts_only_declared_handles_for_per_execution_mounts(tmp_path: Path) -> None:
    from tests.test_creation_broker_service import base_config, load

    mounts = {"runtime": {"mode": "ro", "path": "/srv/runtime"}}
    cfg = load(tmp_path, base_config(mount_handles=mounts, per_execution_mounts=["runtime"]))
    assert cfg.core.build.per_execution == frozenset({"runtime"})
    assert load(tmp_path, base_config()).core.build.per_execution == frozenset()
    for bad in (["nope"], ["runtime", "runtime"], "runtime", [5]):
        with pytest.raises(ConfigError):
            load(tmp_path, base_config(mount_handles=mounts, per_execution_mounts=bad))


def test_enoent_style_errors_in_the_attribute_probe_do_not_hide_a_directory(
    fs: Any, monkeypatch: Any
) -> None:
    st, path, _, _ = fs
    (path / "f").write_bytes(b"x")

    def eio(p: str) -> Any:
        raise OSError(errno.EIO, "io")

    monkeypatch.setattr(os, "listxattr", eio)
    with pytest.raises(PortUnavailable):
        st.manifest(EXEC)


def test_role_enum_has_no_broker_harvest() -> None:
    from app.reaper.engine import _PERMITTED

    assert _PERMITTED["harvest_list"] == frozenset({Role.BACKEND})
    assert _PERMITTED["harvest_read"] == frozenset({Role.BACKEND})
