"""Applying the closed ACL (ADR-020 §22.2): reaper directories and backend entries.

The extended attributes are an in-memory model of the kernel's (``fake_xattrs``): the test sandbox
runs in a user namespace where arbitrary ACL qualifiers are refused, so a real filesystem cannot be
relied on. The model keeps the one kernel effect these checks depend on (a stored ACL rewrites the
file's mode bits: owner from ``user::``, group from the mask, other from ``other::``). One test
talks to the real kernel and skips where it refuses.
"""

from __future__ import annotations

import errno
import os
import socket
import stat
import struct
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.acl_apply import (
    AclApplyError,
    apply_closed_acl,
    has_default_acl,
    read_acl_text,
)
from app.creation_broker.posix_acl import (
    RT_DIR_ACL_V1,
    RT_PARENT_ACL_V1,
    RT_PROTECTED_FILE_ACL_V1,
    RT_SOCKET_ACL_V1,
    AclError,
    AclSubjects,
    encode_xattr,
    parse_xattr,
    render,
)
from app.reaper.ports import PortUnavailable
from app.reaper_service.dirs import FsRuntimeDirs
from app.services.real_launch.entry_provisioner import RuntimeEntryProvisioner
from app.services.real_launch.pipeline import EntryProvisioningError
from tests.test_posix_acl import bundle_with_policy

ME = os.geteuid()
SUBJECTS = AclSubjects(backend_uid=ME + 1000, daemon_uid=ME + 1001, mapped_uid=ME + 1002)
SOCKET_POLICY = {"owner": "backend", "mode": "0620", "acl": RT_SOCKET_ACL_V1}
FILE_POLICY = {"owner": "backend", "mode": "0440", "acl": RT_PROTECTED_FILE_ACL_V1}


@pytest.fixture(autouse=True)
def fake_xattrs(monkeypatch: Any, request: Any) -> None:
    if request.node.name in REAL_KERNEL:
        return
    store: dict[tuple[int, int, str], bytes] = {}

    def key(target: Any, attr: str) -> tuple[int, int, str]:
        st = os.fstat(target) if isinstance(target, int) else os.stat(target)
        return st.st_dev, st.st_ino, attr

    def setx(target: Any, attr: str, value: bytes) -> None:
        entries = parse_xattr(value)
        store[key(target, attr)] = bytes(value)
        if attr == "system.posix_acl_access":  # what the kernel does to the mode bits
            by = {(e.tag, e.qualifier): e.perm for e in entries}
            owner, other = by[(0x01, 0xFFFFFFFF)], by[(0x20, 0xFFFFFFFF)]
            group = by.get((0x10, 0xFFFFFFFF), by[(0x04, 0xFFFFFFFF)])
            mode = (owner << 6) | (group << 3) | other
            os.chmod(target, mode) if isinstance(target, int) is False else os.fchmod(target, mode)

    def getx(target: Any, attr: str) -> bytes:
        try:
            return store[key(target, attr)]
        except KeyError:
            raise OSError(errno.ENODATA, "no attribute") from None

    monkeypatch.setattr(os, "setxattr", setx)
    monkeypatch.setattr(os, "getxattr", getx)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    r = tmp_path / "rt"
    r.mkdir(mode=0o700)
    return r


def dirs(root: Path, ids: dict[str, Any], subjects: AclSubjects | None = SUBJECTS) -> FsRuntimeDirs:
    return FsRuntimeDirs(
        root, ids.get, backend_uid=SUBJECTS.backend_uid,
        acl_subjects=None if subjects is None else (lambda: subjects),
    )  # fmt: skip


REAL_KERNEL = {"test_apply_reads_back_and_a_chmod_breaks_equality"}
EID = "11111111-1111-4111-8111-111111111111"


# --- the encoder --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text", [RT_DIR_ACL_V1, RT_PARENT_ACL_V1, RT_SOCKET_ACL_V1, RT_PROTECTED_FILE_ACL_V1]
)
def test_the_encoder_emits_what_the_parser_and_renderer_give_back(text: str) -> None:
    raw = encode_xattr(text, SUBJECTS)
    assert render(parse_xattr(raw), SUBJECTS) == text
    tags = [struct.unpack_from("<HHI", raw, o) for o in range(4, len(raw), 8)]
    assert [t[0] for t in tags] == sorted(t[0] for t in tags)  # the kernel requires tag order
    named = [t[2] for t in tags if t[0] == 2]
    assert named == sorted(named)  # ... and ascending ids


@pytest.mark.parametrize(
    "text",
    [
        "user::rwx,user:uid:5:--x,group::---,mask::--x,other::---",  # numeric: not applied
        "user::rwx,user:mapped:--x,group::---,other::---",  # not canonical (no mask)
        "unparseable",
        "",
    ],
)
def test_only_the_closed_symbolic_profile_is_encodable(text: str) -> None:
    with pytest.raises(AclError):
        encode_xattr(text, SUBJECTS)


def test_an_unresolved_or_colliding_subject_is_refused() -> None:
    with pytest.raises(AclError):
        encode_xattr(RT_SOCKET_ACL_V1, AclSubjects(1, 2, None))
    with pytest.raises(AclError):
        encode_xattr(RT_DIR_ACL_V1, AclSubjects(7, 7, 8))  # backend and daemon are one uid


# --- applying on a real filesystem --------------------------------------------------------------


def test_apply_reads_back_and_a_chmod_breaks_equality(root: Path) -> None:
    target = root / "d"
    target.mkdir(mode=0o700)
    try:
        apply_closed_acl(str(target), RT_DIR_ACL_V1, SUBJECTS)
    except AclApplyError:
        pytest.skip("this kernel/namespace refuses named-uid ACLs")
    assert read_acl_text(str(target), SUBJECTS) == RT_DIR_ACL_V1
    assert stat.S_IMODE(target.stat().st_mode) == 0o770  # group bits show the mask
    os.chmod(target, 0o700)  # what a careless chmod does to the mask
    assert read_acl_text(str(target), SUBJECTS) != RT_DIR_ACL_V1


def test_apply_refuses_what_is_not_closed_and_reports_failures(root: Path) -> None:
    target = root / "d"
    target.mkdir()
    with pytest.raises(AclApplyError):
        apply_closed_acl(str(target), "user::rwx,group::---,other::---,x", SUBJECTS)
    with pytest.raises(AclApplyError):
        apply_closed_acl(str(root / "missing"), RT_DIR_ACL_V1, SUBJECTS)
    assert not has_default_acl(str(target))


def test_a_readback_that_differs_is_an_error(root: Path, monkeypatch: Any) -> None:
    target = root / "d"
    target.mkdir()
    monkeypatch.setattr(os, "setxattr", lambda *a, **k: None)  # the kernel stored nothing
    with pytest.raises(AclApplyError, match="read back"):
        apply_closed_acl(str(target), RT_DIR_ACL_V1, SUBJECTS)


# --- the reaper's directories -------------------------------------------------------------------


def test_the_reaper_grants_the_closed_acl_when_it_creates_the_directory(root: Path) -> None:
    ids: dict[str, Any] = {}
    d = dirs(root, ids)
    ids[EID] = d.create(EID)
    path = root / EID
    assert read_acl_text(str(path), SUBJECTS) == RT_DIR_ACL_V1
    assert not has_default_acl(str(path))
    assert path.stat().st_uid == ME


def test_without_subjects_nothing_is_granted_and_the_directory_stays_private(root: Path) -> None:
    ids: dict[str, Any] = {}
    d = dirs(root, ids, None)
    ids[EID] = d.create(EID)
    assert read_acl_text(str(root / EID), SUBJECTS) == ""
    assert stat.S_IMODE((root / EID).stat().st_mode) == 0o700


def test_a_directory_left_by_a_crash_is_adopted_only_if_pristine_or_already_granted(
    root: Path,
) -> None:
    ids: dict[str, Any] = {}
    d = dirs(root, ids)
    d.create(EID)
    d.create(EID)  # again after a crash before the ledger commit: same grant, adopted
    assert read_acl_text(str(root / EID), SUBJECTS) == RT_DIR_ACL_V1
    (root / EID / "x").write_text("")
    with pytest.raises(PortUnavailable):  # not empty
        d.create(EID)


@pytest.mark.parametrize("prepare", ["mode", "acl", "default"])
def test_a_directory_with_a_foreign_mode_or_acl_is_never_adopted(root: Path, prepare: str) -> None:
    path = root / EID
    path.mkdir(mode=0o700)
    if prepare == "mode":
        os.chmod(path, 0o750)  # noqa: S103
    elif prepare == "acl":
        apply_closed_acl(
            str(path), RT_SOCKET_ACL_V1.replace("rw-,user", "rwx,user"), SUBJECTS
        ) if False else apply_closed_acl(str(path), RT_PARENT_ACL_V1, SUBJECTS)
    else:
        raw = encode_xattr(RT_DIR_ACL_V1, SUBJECTS)
        os.setxattr(path, "system.posix_acl_default", raw)
    with pytest.raises(PortUnavailable):
        dirs(root, {}).create(EID)


def test_an_unresolved_mapped_uid_refuses_the_grant(root: Path) -> None:
    ids: dict[str, Any] = {}
    d = dirs(root, ids, AclSubjects(SUBJECTS.backend_uid, SUBJECTS.daemon_uid, None))
    with pytest.raises(PortUnavailable, match="cannot be applied"):
        d.create(EID)


def test_the_parent_gets_x_only_for_backend_and_daemon_and_no_default(root: Path) -> None:
    d = dirs(root, {})
    d.prepare_root()
    d.prepare_root()  # idempotent: it runs on every start
    assert read_acl_text(str(root), SUBJECTS) == RT_PARENT_ACL_V1
    others = [e for e in RT_PARENT_ACL_V1.split(",") if not e.startswith("user::")]
    assert all(e.split(":")[-1][0] == "-" for e in others)  # nobody else can list the directory
    # the reaper still treats its own root as private (no group/other write)
    assert d._root_fd() > 0


def test_prepare_root_is_a_noop_without_subjects_and_refuses_a_default_acl(root: Path) -> None:
    dirs(root, {}, None).prepare_root()
    assert read_acl_text(str(root), SUBJECTS) == ""
    os.setxattr(root, "system.posix_acl_default", encode_xattr(RT_PARENT_ACL_V1, SUBJECTS))
    with pytest.raises(PortUnavailable):
        dirs(root, {}).prepare_root()


def test_the_observer_reports_exactly_what_the_reaper_granted(root: Path) -> None:
    ids: dict[str, Any] = {}
    d = dirs(root, ids)
    d.prepare_root()
    ids[EID] = d.create(EID)
    seen = d.observe_entries(EID)
    assert seen.dir_acl == RT_DIR_ACL_V1 and seen.parent_acl == RT_PARENT_ACL_V1


# --- the backend's entries ----------------------------------------------------------------------


@pytest.fixture
def granted(root: Path) -> tuple[Path, str]:
    """A reaper-granted runtime directory, as the backend finds it."""
    ids: dict[str, Any] = {}
    d = dirs(root, ids)
    d.prepare_root()
    execution_id = bundle_with_policy(SOCKET_POLICY).broker_request.execution_id
    ids[execution_id] = d.create(execution_id)
    return root, execution_id


def provisioner(root: Path, **over: Any) -> RuntimeEntryProvisioner:
    kw: dict[str, Any] = {
        "runtime_root": root, "reaper_uid": ME, "subjects": lambda: SUBJECTS,
    }  # fmt: skip
    kw.update(over)
    return RuntimeEntryProvisioner(**kw)


def test_the_backend_creates_a_socket_with_only_the_declared_policy(
    granted: tuple[Path, str],
) -> None:
    root, eid = granted
    request = bundle_with_policy(SOCKET_POLICY).broker_request
    prov = provisioner(root)
    prov.create(request)
    path = root / eid / "agent.sock"
    st = path.lstat()
    assert stat.S_ISSOCK(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o620 and st.st_nlink == 1
    assert read_acl_text(str(path), SUBJECTS) == RT_SOCKET_ACL_V1
    (sock,) = prov.take_sockets(eid).values()
    sock.listen(1)  # bound by the backend, now serving
    dfd = os.open(root / eid, os.O_RDONLY | os.O_DIRECTORY)
    try:  # the full path exceeds the socket path limit under pytest's temp directory
        client = socket.socket(socket.AF_UNIX)
        client.connect(f"/proc/self/fd/{dfd}/agent.sock")
        client.close()
    finally:
        os.close(dfd)
    sock.close()
    assert prov.take_sockets(eid) == {}


def test_a_protected_file_is_written_then_closed_to_read_only(granted: tuple[Path, str]) -> None:
    root, eid = granted
    request = bundle_with_policy(FILE_POLICY, kind="file").broker_request
    provisioner(root, content=lambda e, n: b"s3cret").create(request)
    path = root / eid / "agent.sock"
    assert path.read_bytes() == b"s3cret"
    assert stat.S_IMODE(path.lstat().st_mode) == 0o440
    assert read_acl_text(str(path), SUBJECTS) == RT_PROTECTED_FILE_ACL_V1


def test_a_file_needs_a_content_source_and_is_size_bounded(granted: tuple[Path, str]) -> None:
    root, eid = granted
    request = bundle_with_policy(FILE_POLICY, kind="file").broker_request
    with pytest.raises(EntryProvisioningError, match="entry_content_unavailable"):
        provisioner(root).create(request)
    with pytest.raises(EntryProvisioningError, match="entry_content_too_large"):
        provisioner(root, content=lambda e, n: b"x" * 4097).create(request)
    assert not (root / eid / "agent.sock").exists()


@pytest.mark.parametrize(
    "policy",
    [
        {**SOCKET_POLICY, "mode": "0660"},
        {**SOCKET_POLICY, "owner": "reaper"},
        {**SOCKET_POLICY, "extra": "1"},
        {"owner": "backend", "mode": "0620"},  # no ACL declared
        {**SOCKET_POLICY, "acl": RT_SOCKET_ACL_V1.replace("-w-,group", "rw-,group")},
        {**SOCKET_POLICY, "acl": RT_PROTECTED_FILE_ACL_V1},  # the other kind's profile
        {**SOCKET_POLICY, "acl": "unparseable"},
    ],
)
def test_a_declared_policy_that_is_not_the_closed_table_creates_nothing(
    granted: tuple[Path, str], policy: dict[str, str]
) -> None:
    root, eid = granted
    with pytest.raises(EntryProvisioningError, match="entry_policy_not_closed"):
        provisioner(root).create(bundle_with_policy(policy).broker_request)
    assert list((root / eid).iterdir()) == []


def test_the_directory_must_be_the_reapers_with_exactly_the_closed_acl(
    granted: tuple[Path, str],
) -> None:
    root, eid = granted
    request = bundle_with_policy(SOCKET_POLICY).broker_request
    with pytest.raises(EntryProvisioningError, match="runtime_dir_untrusted"):
        provisioner(root, reaper_uid=ME + 1).create(request)
    narrowed = encode_xattr(RT_DIR_ACL_V1.replace("mask::rwx", "mask::--x"), SUBJECTS)
    os.setxattr(root / eid, "system.posix_acl_access", narrowed)  # a different mask
    with pytest.raises(EntryProvisioningError, match="runtime_dir_acl_mismatch"):
        provisioner(root).create(request)
    with pytest.raises(EntryProvisioningError, match="runtime_dir_unavailable"):
        provisioner(root / "nowhere").create(request)
    assert list((root / eid).iterdir()) == []


def test_a_failure_removes_what_was_made_and_releases_the_sockets(
    granted: tuple[Path, str],
) -> None:
    root, eid = granted
    base = bundle_with_policy(SOCKET_POLICY)
    file_slot = base.broker_request.slots[1].model_copy(
        update={
            "name": "secret.txt",
            "entry_kind": "file",
            "slot_id": "file",
            "policy": FILE_POLICY,
        }
    )
    request = base.broker_request.model_copy(
        update={"slots": (*base.broker_request.slots, file_slot)}
    )
    prov = provisioner(root)  # no content source: the file entry fails after the socket exists
    with pytest.raises(EntryProvisioningError):
        prov.create(request)
    assert list((root / eid).iterdir()) == []
    assert prov.take_sockets(eid) == {}


def test_an_existing_entry_is_never_reused(granted: tuple[Path, str]) -> None:
    root, eid = granted
    (root / eid / "agent.sock").write_text("planted")
    with pytest.raises(EntryProvisioningError, match="entry_creation_failed"):
        provisioner(root).create(bundle_with_policy(SOCKET_POLICY).broker_request)


def test_a_request_without_entries_touches_nothing(tmp_path: Path) -> None:
    from tests.creation_broker_helpers import container, request

    provisioner(tmp_path / "nowhere").create(request(mode="none", slots=(container(),)))


def test_the_parent_is_opened_without_read_permission(
    granted: tuple[Path, str], monkeypatch: Any
) -> None:
    """The parent grants the backend ``--x`` only, so it must be opened with O_PATH (Session D:
    an O_RDONLY open of it failed with EACCES on the real kernel)."""
    root, _ = granted
    opened: list[tuple[str, int]] = []
    real_open = os.open

    def spy(path: Any, flags: int, *a: Any, **kw: Any) -> int:
        opened.append((str(path), flags))
        return real_open(path, flags, *a, **kw)

    monkeypatch.setattr(os, "open", spy)
    request = bundle_with_policy(SOCKET_POLICY).broker_request
    provisioner(root).create(request)
    (flags,) = [f for p, f in opened if p == str(root)]
    assert flags & os.O_PATH and not flags & (os.O_RDWR | os.O_WRONLY)
