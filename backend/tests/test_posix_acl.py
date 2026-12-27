"""The closed POSIX ACL profile (ADR-020 §22): parser, canonical text, observer and verifiers."""

from __future__ import annotations

import errno
import os
import struct
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.entries import ReaperEntryVerifier, observed_policy, parse_observation_full
from app.creation_broker.posix_acl import (
    RT_DIR_ACL_V1,
    RT_PARENT_ACL_V1,
    RT_PROTECTED_FILE_ACL_V1,
    RT_SOCKET_ACL_V1,
    UNPARSEABLE,
    AclError,
    AclSubjects,
    dir_acl_problem,
    is_canonical,
    mapped_uid_from_subuid,
    observe_acl,
    parse_xattr,
    render,
)
from app.creation_broker.records import EntrySlot
from app.reaper_service.config import ConfigError, load_config
from app.reaper_service.dirs import FsRuntimeDirs
from app.reaper_service.main import _acl_subjects
from app.services.real_launch.entry_evidence import ReaperEntryEvidence
from app.services.real_launch.final_spec import HostBinding, RealSpecDenied, derive_real_final_spec
from app.services.real_launch.pipeline import EvidenceUnavailable
from tests.creation_broker_helpers import EXEC
from tests.test_entry_verification import obs, wire
from tests.test_real_launch_fence_spec import NOW_NS, bundle_with_entry, receipt_for

U, G, M, OTH = 0x01, 0x04, 0x10, 0x20
USER = 0x02
UNDEF = 0xFFFFFFFF
BACKEND, DAEMON, MAPPED = 995, 999, 265531
SUBJECTS = AclSubjects(BACKEND, DAEMON, MAPPED)


def xattr(*entries: tuple[int, int, int], version: int = 2) -> bytes:
    return struct.pack("<I", version) + b"".join(struct.pack("<HHI", *e) for e in entries)


def socket_acl() -> bytes:
    return xattr((U, 6, UNDEF), (USER, 2, MAPPED), (G, 0, UNDEF), (M, 2, UNDEF), (OTH, 0, UNDEF))


def dir_acl() -> bytes:
    return xattr(
        (U, 7, UNDEF),
        (USER, 7, BACKEND),
        (USER, 1, DAEMON),
        (USER, 1, MAPPED),
        (G, 0, UNDEF),
        (M, 7, UNDEF),
        (OTH, 0, UNDEF),
    )


def parent_acl() -> bytes:
    return xattr(
        (U, 7, UNDEF), (USER, 1, BACKEND), (USER, 1, DAEMON), (G, 0, UNDEF), (M, 1, UNDEF),
        (OTH, 0, UNDEF),
    )  # fmt: skip


# --- the pure parser and the canonical text -----------------------------------------------------


def test_the_closed_table_renders_from_the_binary_attribute() -> None:
    assert render(parse_xattr(dir_acl()), SUBJECTS) == RT_DIR_ACL_V1
    assert render(parse_xattr(parent_acl()), SUBJECTS) == RT_PARENT_ACL_V1
    assert render(parse_xattr(socket_acl()), SUBJECTS) == RT_SOCKET_ACL_V1
    protected = xattr(
        (U, 4, UNDEF), (USER, 4, MAPPED), (G, 0, UNDEF), (M, 4, UNDEF), (OTH, 0, UNDEF)
    )
    assert render(parse_xattr(protected), SUBJECTS) == RT_PROTECTED_FILE_ACL_V1


def test_every_table_entry_is_itself_canonical() -> None:
    for text in (RT_DIR_ACL_V1, RT_PARENT_ACL_V1, RT_SOCKET_ACL_V1, RT_PROTECTED_FILE_ACL_V1):
        assert is_canonical(text)


def test_entry_order_in_the_attribute_does_not_matter() -> None:
    shuffled = xattr(
        (OTH, 0, UNDEF), (USER, 1, MAPPED), (M, 7, UNDEF), (USER, 7, BACKEND), (G, 0, UNDEF),
        (USER, 1, DAEMON), (U, 7, UNDEF),
    )  # fmt: skip
    assert render(parse_xattr(shuffled), SUBJECTS) == RT_DIR_ACL_V1


def test_an_unknown_uid_stays_numeric_and_so_never_equals_a_declared_policy() -> None:
    other = xattr((U, 6, UNDEF), (USER, 2, 4242), (G, 0, UNDEF), (M, 2, UNDEF), (OTH, 0, UNDEF))
    text = render(parse_xattr(other), SUBJECTS)
    assert "user:uid:4242:-w-" in text and text != RT_SOCKET_ACL_V1
    assert is_canonical(text)  # a numeric subject is well formed, just never the closed one
    # and an unresolved mapped uid is numeric too
    assert render(parse_xattr(socket_acl()), AclSubjects(BACKEND, DAEMON, None)) != RT_SOCKET_ACL_V1


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\x02\x00\x00",
        xattr(version=3),  # wrong version
        xattr(version=2) + b"\x00",  # trailing byte
        xattr((U, 7, UNDEF)),  # no group/other
        xattr((U, 7, UNDEF), (G, 0, UNDEF), (OTH, 0, UNDEF), (OTH, 0, UNDEF)),  # duplicate
        xattr((U, 8, UNDEF), (G, 0, UNDEF), (OTH, 0, UNDEF)),  # permission bits out of range
        xattr((0x40, 0, UNDEF), (U, 0, UNDEF), (G, 0, UNDEF), (OTH, 0, UNDEF)),  # unknown tag
        xattr((U, 7, 5), (G, 0, UNDEF), (OTH, 0, UNDEF)),  # qualifier on an owner entry
        xattr((U, 7, UNDEF), (USER, 1, UNDEF), (G, 0, UNDEF), (M, 1, UNDEF), (OTH, 0, UNDEF)),
        xattr((U, 7, UNDEF), (USER, 1, 5), (G, 0, UNDEF), (OTH, 0, UNDEF)),  # named without mask
        xattr((U, 7, UNDEF), (G, 0, UNDEF), (M, 0, UNDEF), (OTH, 0, UNDEF)),  # mask without named
        b"\x02\x00\x00\x00" + b"\x00" * (8 * 33),  # too many entries
    ],
)
def test_a_malformed_attribute_is_rejected(raw: bytes) -> None:
    with pytest.raises(AclError):
        parse_xattr(raw)
    assert observe_acl(raw, SUBJECTS) == UNPARSEABLE


def test_no_attribute_is_no_acl_and_the_marker_is_never_declarable() -> None:
    assert observe_acl(None, SUBJECTS) == ""
    assert not is_canonical(UNPARSEABLE) and not is_canonical("present") and not is_canonical("")


@pytest.mark.parametrize(
    "text",
    [
        "user::rwx,user:backend:rwx,group::---,other::---",  # named without a mask
        "user::rwx,group::---,mask::rwx,other::---",  # mask without named
        "user:backend:rwx,user::rwx,group::---,mask::rwx,other::---",  # wrong order
        "user::rwx,user:mapped:--x,user:backend:rwx,group::---,mask::rwx,other::---",  # order
        "user::rwx,user:backend:rwx,user:backend:r--,group::---,mask::rwx,other::---",
        "user::rwx,user:mapped:--x,group::---,mask::--x,other::---,default:user::rwx",
        "user::rwx,user:mapped:--X,group::---,mask::--x,other::---",
        "user::rwx,user:root:--x,group::---,mask::--x,other::---",
        "user::rwx,group::---",
    ],
)
def test_a_declared_acl_must_be_canonical(text: str) -> None:
    assert not is_canonical(text)


def test_a_group_or_other_grant_is_not_the_closed_directory_profile() -> None:
    widened = RT_DIR_ACL_V1.replace("group::---", "group::r-x")
    assert dir_acl_problem(widened, RT_PARENT_ACL_V1) == "runtime_dir_acl_mismatch"
    assert dir_acl_problem(RT_DIR_ACL_V1.replace("other::---", "other::--x"), RT_PARENT_ACL_V1)
    assert dir_acl_problem(RT_DIR_ACL_V1, RT_PARENT_ACL_V1.replace("--x,group", "r-x,group"))
    assert dir_acl_problem(RT_DIR_ACL_V1 + ";default-present", RT_PARENT_ACL_V1)
    assert dir_acl_problem("", RT_PARENT_ACL_V1) == "runtime_dir_acl_mismatch"
    assert dir_acl_problem(RT_DIR_ACL_V1, "") == "runtime_parent_acl_mismatch"
    assert dir_acl_problem(RT_DIR_ACL_V1, RT_PARENT_ACL_V1) is None


def test_an_exact_mask_is_required() -> None:
    # a chmod on the entry rewrites the mask; the closed text then differs
    narrowed = xattr(
        (U, 6, UNDEF), (USER, 2, MAPPED), (G, 0, UNDEF), (M, 0, UNDEF), (OTH, 0, UNDEF)
    )
    assert render(parse_xattr(narrowed), SUBJECTS) != RT_SOCKET_ACL_V1


# --- the mapped uid -----------------------------------------------------------------------------


def test_the_mapped_uid_comes_from_the_single_subuid_range() -> None:
    text = "alice:100000:65536\ncybersentinel-runtime:200000:65536\n"
    assert mapped_uid_from_subuid(text, "cybersentinel-runtime", 65532) == 265531
    assert mapped_uid_from_subuid(text, "cybersentinel-runtime", 1) == 200000


@pytest.mark.parametrize(
    ("text", "uid"),
    [
        ("cybersentinel-runtime:200000:65536\n", 0),  # container root is the account itself
        ("cybersentinel-runtime:200000:65536\n", 65537),  # outside the range
        ("cybersentinel-runtime:200000:65536\ncybersentinel-runtime:300000:10\n", 5),  # two
        ("other:200000:65536\n", 5),  # none
        ("cybersentinel-runtime:2x:65536\n", 5),
        ("cybersentinel-runtime:4294967295:65536\n", 5),  # beyond the 32-bit id space
    ],
)
def test_an_unusable_subuid_table_is_refused(text: str, uid: int) -> None:
    with pytest.raises(AclError):
        mapped_uid_from_subuid(text, "cybersentinel-runtime", uid)


# --- the reaper observer ------------------------------------------------------------------------


@pytest.fixture
def fs(tmp_path: Path) -> Any:
    root = tmp_path / "rt"
    root.mkdir(mode=0o700)
    ids: dict[str, tuple[int, int]] = {}
    d = FsRuntimeDirs(root, ids.get, backend_uid=BACKEND)
    ids[EXEC] = d.create(EXEC)  # no grant: this fixture only observes (grants have their own tests)
    d._acl_subjects = lambda: SUBJECTS
    return d, root, ids


def fake_getxattr(
    monkeypatch: Any, by_attr: dict[str, bytes | None], *, per_entry: bytes | None
) -> None:
    """The directory and its parent answer from ``by_attr``; entries answer ``per_entry``."""
    real = os.getxattr

    def get(path: Any, attr: str) -> bytes:
        if not str(path).startswith("/proc/self/fd/"):
            return real(path, attr)
        target = os.readlink(path)
        if target.endswith(EXEC):
            value = by_attr.get(attr + ":dir")
        elif target.endswith("/rt"):
            value = by_attr.get(attr + ":parent")
        else:
            value = per_entry if attr == "system.posix_acl_access" else None
        if value is None:
            raise OSError(errno.ENODATA, "none")
        return value

    monkeypatch.setattr(os, "getxattr", get)


def test_the_observer_reports_canonical_acl_text_for_entries_directory_and_parent(
    fs: Any, monkeypatch: Any
) -> None:
    d, root, _ = fs
    (root / EXEC / "agent.sock").write_text("")
    fake_getxattr(
        monkeypatch,
        {
            "system.posix_acl_access:dir": dir_acl(),
            "system.posix_acl_access:parent": parent_acl(),
        },
        per_entry=socket_acl(),
    )
    seen = d.observe_entries(EXEC)
    assert seen.dir_acl == RT_DIR_ACL_V1 and seen.parent_acl == RT_PARENT_ACL_V1
    assert seen.entries[0].acl == RT_SOCKET_ACL_V1


def test_a_default_acl_on_the_directory_or_parent_never_equals_the_table(
    fs: Any, monkeypatch: Any
) -> None:
    d, _, _ = fs
    fake_getxattr(
        monkeypatch,
        {
            "system.posix_acl_access:dir": dir_acl(),
            "system.posix_acl_default:dir": dir_acl(),
            "system.posix_acl_access:parent": parent_acl(),
            "system.posix_acl_default:parent": parent_acl(),
        },
        per_entry=None,
    )
    seen = d.observe_entries(EXEC)
    assert seen.dir_acl.endswith(";default-present") and seen.parent_acl.endswith(
        ";default-present"
    )
    assert dir_acl_problem(seen.dir_acl, seen.parent_acl) is not None


def test_no_acl_support_or_no_attribute_reports_none_and_other_errors_fail_closed(
    fs: Any, monkeypatch: Any
) -> None:
    d, root, _ = fs
    (root / EXEC / "x").write_text("")
    for code in (errno.ENODATA, errno.ENOTSUP):
        monkeypatch.setattr(
            os, "getxattr", lambda p, a, c=code: (_ for _ in ()).throw(OSError(c, "x"))
        )
        seen = d.observe_entries(EXEC)
        assert seen.dir_acl == "" and seen.parent_acl == "" and seen.entries[0].acl == ""
    monkeypatch.setattr(os, "getxattr", lambda p, a: (_ for _ in ()).throw(OSError(errno.EIO, "x")))
    from app.reaper.ports import PortUnavailable

    with pytest.raises(PortUnavailable):
        d.observe_entries(EXEC)


def test_an_unparseable_attribute_is_reported_as_such(fs: Any, monkeypatch: Any) -> None:
    d, _, _ = fs
    fake_getxattr(monkeypatch, {"system.posix_acl_access:dir": b"junk"}, per_entry=None)
    assert d.observe_entries(EXEC).dir_acl == UNPARSEABLE


# --- the comparers ------------------------------------------------------------------------------


def bundle_with_policy(policy: dict[str, str], kind: str = "socket") -> Any:
    bundle = bundle_with_entry()
    slots = tuple(
        s.model_copy(update={"policy": policy, "entry_kind": kind})
        if isinstance(s, EntrySlot)
        else s
        for s in bundle.broker_request.slots
    )
    backend = replace(
        bundle.backend_request, resource_requirements=tuple(s.canonical() for s in slots)
    )
    return replace(
        bundle, backend_request=backend, broker_request=bundle.broker_request.model_copy(
            update={"slots": slots}
        )
    )  # fmt: skip


SOCKET_POLICY = {"owner": "backend", "mode": "0620", "acl": RT_SOCKET_ACL_V1}


def entry(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"mode": 0o620, "has_acl": True, "acl": RT_SOCKET_ACL_V1}
    return obs(**{**base, **over})


def spec_of(bundle: Any, observation: Any, signer: Any) -> Any:
    receipt, _ = receipt_for(signer, bundle)
    evidence = ReaperEntryEvidence(lambda _e: observation).collect(bundle.broker_request)
    return derive_real_final_spec(
        bundle, receipt, evidence, now_boot_ns=NOW_NS,
        effective_deadline_boot_ns=bundle.backend_request.lifetime_deadline_boot_ns,
        host=HostBinding("operator_attested_lab", "d" * 64, True),
    )  # fmt: skip


@pytest.fixture
def signer(tmp_path: Path) -> Any:
    from tests.creation_broker_helpers import Env

    return Env(tmp_path).signer


def test_an_entry_with_exactly_the_declared_closed_acl_is_accepted(signer: Any) -> None:
    spec = spec_of(bundle_with_policy(SOCKET_POLICY), wire(entry()), signer)
    assert spec.entry_bindings[0].verifier_id == "reaper"


@pytest.mark.parametrize(
    "acl",
    [
        "",  # an ACL was declared, none present
        RT_SOCKET_ACL_V1.replace("-w-,group", "rw-,group"),  # wider grant
        RT_SOCKET_ACL_V1.replace("mask::-w-", "mask::---"),  # the mask a chmod leaves behind
        RT_SOCKET_ACL_V1.replace("user:mapped", "user:uid:4242"),  # a different uid
        RT_SOCKET_ACL_V1.replace("group::---", "group::r--"),
        UNPARSEABLE,
    ],
)
def test_any_other_acl_denies_even_when_a_closed_acl_is_declared(signer: Any, acl: str) -> None:
    with pytest.raises(RealSpecDenied) as exc:
        spec_of(bundle_with_policy(SOCKET_POLICY), wire(entry(acl=acl, has_acl=bool(acl))), signer)
    assert exc.value.reason == "entry_permission_mismatch"


def test_an_acl_that_was_not_declared_still_denies(signer: Any) -> None:
    with pytest.raises(RealSpecDenied) as exc:
        spec_of(bundle_with_entry(), wire(entry()), signer)
    assert exc.value.reason == "entry_permission_mismatch"


def test_the_evidence_source_refuses_a_directory_that_is_not_the_closed_profile() -> None:
    bundle = bundle_with_policy(SOCKET_POLICY)
    for bad in (
        wire(entry(), dir_acl=""),
        wire(entry(), dir_acl=RT_DIR_ACL_V1.replace("--x,user:mapped", "r-x,user:mapped")),
        wire(entry(), parent_acl=""),
        wire(entry(), parent_acl=RT_PARENT_ACL_V1 + ";default-present"),
    ):
        with pytest.raises(EvidenceUnavailable):
            ReaperEntryEvidence(lambda _e, b=bad: b).collect(bundle.broker_request)


def verify(bundle: Any, bound: list[Any], observation: Any) -> str | None:
    return ReaperEntryVerifier(lambda _e: observation).verify(bundle.broker_request, bound)


def test_the_broker_denies_at_start_when_the_acl_or_the_directory_changes(signer: Any) -> None:
    bundle = bundle_with_policy(SOCKET_POLICY)
    bound = spec_of(bundle, wire(entry()), signer).to_dict()["entry_bindings"]
    assert verify(bundle, bound, wire(entry())) is None
    assert verify(bundle, bound, wire(entry(acl=RT_SOCKET_ACL_V1.replace("-w-,g", "rw-,g")))) == (
        "entry_permission_mismatch"
    )
    assert verify(bundle, bound, wire(entry(), dir_acl="")) == "runtime_dir_acl_mismatch"
    assert verify(bundle, bound, wire(entry(), parent_acl="")) == "runtime_parent_acl_mismatch"


def test_a_declared_acl_that_is_not_canonical_denies_at_start(signer: Any) -> None:
    bad = {**SOCKET_POLICY, "acl": UNPARSEABLE}
    bundle = bundle_with_policy(bad)
    assert verify(bundle, [["agent.sock"]], wire(entry(acl=UNPARSEABLE))) in {
        "entry_permission_mismatch",
        "entry_binding_mismatch",
        "entry_binding_invalid",
    }


def test_the_observation_shape_is_closed() -> None:
    parse_observation_full(wire(entry()))
    for bad in (
        {k: v for k, v in wire(entry()).items() if k != "dir_acl"},
        {**wire(entry()), "extra": 1},
        wire(entry(), dir_acl=5),
        wire(entry(), parent_acl="é"),
        wire(entry(), parent_acl="x" * 513),
        wire(entry(acl=5)),
    ):
        with pytest.raises(Exception, match=r"shape|malformed"):
            parse_observation_full(bad)


def test_the_policy_vocabulary_carries_the_canonical_acl_text() -> None:
    assert observed_policy(entry())["acl"] == RT_SOCKET_ACL_V1
    assert observed_policy(obs(has_acl=True))["acl"] == "present"
    assert "acl" not in observed_policy(obs())


# --- the reaper configuration ------------------------------------------------------------------


def write_cfg(tmp_path: Path, **extra: Any) -> Path:
    import json

    doc = {
        "installation_id": "00000000-0000-4000-8000-000000000000",
        "backend_uid": 995,
        "broker_uid": 994,
        "forwarder_socket": "/run/cybersentinel/forwarder.sock",
        "state_dir": "/var/lib/x",
        "runtime_root": "/run/x",
        "k3": {"source": "credential", "value": "K3"},
        "deployment_fingerprint": "0" * 64,
        **extra,
    }
    path = tmp_path / "reaper.json"
    path.write_text(json.dumps(doc))
    path.chmod(0o644)
    return path


ACL_KEYS = {"daemon_uid": 999, "runtime_account": "cybersentinel-runtime", "container_uid": 65532}


def test_subjects_resolve_from_the_subuid_table_on_every_call(tmp_path: Path) -> None:
    subuid = tmp_path / "subuid"
    subuid.write_text("cybersentinel-runtime:200000:65536\n")
    cfg = load_config(
        write_cfg(tmp_path, **ACL_KEYS, subuid_path=str(subuid)), root_uid=os.getuid()
    )
    resolve = _acl_subjects(cfg)
    assert resolve() == AclSubjects(995, 999, 265531)
    subuid.write_text("cybersentinel-runtime:300000:65536\n")  # re-read, not cached
    assert resolve().mapped_uid == 365531
    subuid.write_text("")  # unusable: unresolved, never guessed
    assert resolve() == AclSubjects(995, 999, None)


def test_without_the_acl_keys_no_subjects_and_so_no_grants(tmp_path: Path) -> None:
    cfg = load_config(write_cfg(tmp_path), root_uid=os.getuid())
    assert _acl_subjects(cfg) is None  # no subjects: no grant is ever applied


@pytest.mark.parametrize(
    "extra",
    [
        {"daemon_uid": 999},  # partial
        {**ACL_KEYS, "container_uid": 0},
        {**ACL_KEYS, "container_uid": True},
        {**ACL_KEYS, "runtime_account": "Bad Name"},
        {**ACL_KEYS, "daemon_uid": 0},
        {**ACL_KEYS, "subuid_path": "relative"},
    ],
)
def test_incomplete_or_malformed_acl_subject_configuration_is_refused(
    tmp_path: Path, extra: dict[str, Any]
) -> None:
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path, **extra), root_uid=os.getuid())
