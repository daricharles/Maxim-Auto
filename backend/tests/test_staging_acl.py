"""Output staging under the closed ACL profile (ADR-020 §22.6; Session D finding 2).

The extended attributes are the in-memory model of ``tests/xattr_model.py`` (the sandbox refuses
arbitrary ACL qualifiers); the one kernel effect it keeps is that a stored ACL rewrites the mode
bits.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.acl_apply import apply_closed_acl, read_acl_text
from app.creation_broker.ports import PortError
from app.creation_broker.posix_acl import (
    RT_STAGING_DIR_ACL_V1,
    RT_STAGING_PARENT_ACL_V1,
    STAGING_ACL_REASON,
    encode_xattr,
    is_canonical,
    staging_acl_problem,
)
from app.reaper.models import StagingObservation
from app.reaper.ports import PortUnavailable, StagingRefused
from app.reaper_service.config import ConfigError, load_config
from app.reaper_service.staging import FsStaging
from tests.creation_broker_helpers import EXEC
from tests.test_output_custody import SUBJECTS, staged_request
from tests.test_output_custody import rig as rig
from tests.test_reaper_service import good_cfg, put
from tests.xattr_model import install_fake_xattrs

ACL_KEYS = {"daemon_uid": 999, "runtime_account": "cybersentinel-runtime", "container_uid": 65532}


@pytest.fixture(autouse=True)
def _model(monkeypatch: Any) -> None:
    install_fake_xattrs(monkeypatch)


@pytest.fixture
def root(tmp_path: Path) -> Path:
    r = tmp_path / "staging"
    r.mkdir(mode=0o700)
    return r


def port(root: Path, ids: dict[str, Any] | None = None, *, grants: bool = True) -> FsStaging:
    return FsStaging(
        root, (ids if ids is not None else {}).get,
        acl_subjects=(lambda: SUBJECTS) if grants else None,
    )  # fmt: skip


DEFAULT_ACL = encode_xattr(RT_STAGING_PARENT_ACL_V1, SUBJECTS)  # any valid default ACL


def text(path: Path) -> str:
    return read_acl_text(str(path), SUBJECTS)


def test_the_profiles_are_closed_and_canonical() -> None:
    assert is_canonical(RT_STAGING_PARENT_ACL_V1) and is_canonical(RT_STAGING_DIR_ACL_V1)
    assert "backend" not in RT_STAGING_PARENT_ACL_V1 + RT_STAGING_DIR_ACL_V1  # harvest-only
    assert "default" not in RT_STAGING_DIR_ACL_V1
    assert RT_STAGING_PARENT_ACL_V1.count("--x") == 2  # daemon and mask: traverse only
    assert staging_acl_problem(RT_STAGING_DIR_ACL_V1, RT_STAGING_PARENT_ACL_V1) is None
    for bad in ((None, None), (RT_STAGING_DIR_ACL_V1, None), ("x", RT_STAGING_PARENT_ACL_V1)):
        assert staging_acl_problem(*bad) == STAGING_ACL_REASON


def test_the_root_gets_the_closed_acl_on_every_start_and_the_daemon_gets_nothing_more(
    root: Path,
) -> None:
    p = port(root)
    p.prepare_root()
    p.prepare_root()  # idempotent
    assert text(root) == RT_STAGING_PARENT_ACL_V1
    assert (root.stat().st_mode & 0o007) == 0


def test_a_root_with_another_acl_or_a_default_acl_is_refused_not_replaced(root: Path) -> None:
    apply_closed_acl(str(root), RT_STAGING_PARENT_ACL_V1, SUBJECTS)
    os.setxattr(root, "system.posix_acl_default", DEFAULT_ACL)
    with pytest.raises(PortUnavailable, match="another ACL"):
        port(root).prepare_root()
    with pytest.raises(PortUnavailable, match="not private"):
        port(root).create(EXEC)


def test_without_subjects_nothing_is_granted_and_the_old_rule_holds(root: Path) -> None:
    p = port(root, grants=False)
    p.prepare_root()
    assert text(root) == ""
    st = p.create(EXEC)
    assert st == ((root / EXEC).stat().st_dev, (root / EXEC).stat().st_ino)
    assert text(root / EXEC) == "" and (root / EXEC).stat().st_mode & 0o077 == 0
    obs = p.observe(EXEC)
    assert obs.exists and obs.dir_acl is None and obs.parent_acl is None


def test_the_directory_gets_the_closed_acl_and_observe_reports_it(root: Path) -> None:
    ids: dict[str, Any] = {}
    p = port(root, ids)
    p.prepare_root()
    ids[EXEC] = p.create(EXEC)
    assert text(root / EXEC) == RT_STAGING_DIR_ACL_V1
    obs = p.observe(EXEC)
    assert obs == StagingObservation(
        True, True, dir_acl=RT_STAGING_DIR_ACL_V1, parent_acl=RT_STAGING_PARENT_ACL_V1
    )


def test_a_changed_mask_or_a_default_acl_is_visible_and_the_directory_is_left_alone(
    root: Path,
) -> None:
    ids: dict[str, Any] = {}
    p = port(root, ids)
    p.prepare_root()
    ids[EXEC] = p.create(EXEC)
    (root / EXEC / "keep").write_text("x")
    os.chmod(
        root / EXEC, 0o700
    )  # the model leaves the ACL; a chmod on a real kernel zeroes the mask
    os.setxattr(root / EXEC, "system.posix_acl_default", DEFAULT_ACL)
    assert p.observe(EXEC).dir_acl.endswith(";default-present")  # type: ignore[union-attr]
    with pytest.raises(StagingRefused, match="staging_identity_changed"):
        p.manifest(EXEC)
    p.remove(EXEC)
    assert (root / EXEC / "keep").exists()  # not the granted shape: left alone, observe reports it


def test_a_crash_leftover_is_adopted_only_if_empty_and_pristine_or_already_granted(
    root: Path,
) -> None:
    p = port(root)
    p.prepare_root()
    (root / EXEC).mkdir(mode=0o700)
    p.create(EXEC)  # pristine
    assert text(root / EXEC) == RT_STAGING_DIR_ACL_V1
    p.create(EXEC)  # already granted
    (root / EXEC / "late").write_text("x")
    with pytest.raises(PortUnavailable, match="fresh private"):
        p.create(EXEC)
    other = "22222222-2222-4222-8222-222222222222"
    (root / other).mkdir(mode=0o700)
    os.setxattr(
        root / other,
        "system.posix_acl_access",
        os.getxattr(root, "system.posix_acl_access"),
    )  # the parent's ACL on a directory that should carry the directory profile
    with pytest.raises(PortUnavailable, match="another ACL"):
        p.create(other)


def test_files_the_container_wrote_are_listed_read_and_removed_by_the_reaper(root: Path) -> None:
    ids: dict[str, Any] = {}
    p = port(root, ids)
    p.prepare_root()
    ids[EXEC] = p.create(EXEC)
    (root / EXEC / "result.json").write_text('{"a": 1}')  # as the mapped id would, flat
    m = p.manifest(EXEC)
    assert [f.path for f in m.files] == ["result.json"] and not m.rejected
    assert p.read(EXEC, "result.json", 0, 64) == b'{"a": 1}'
    p.remove(EXEC)
    assert not (root / EXEC).exists()


# -- the ack and the broker ---------------------------------------------------------------------


def test_the_signed_ack_carries_the_acl_text_and_the_broker_accepts_it(rig: Any) -> None:
    ack = rig.client.register_intent(staged_request())
    assert ack.output_staging is not None
    grant = json.loads(json.loads(rig.w.ledger.get_intent(EXEC)["ack_json"])["record_json"])
    assert grant["output_staging"]["dir_acl"] == RT_STAGING_DIR_ACL_V1
    assert grant["output_staging"]["parent_acl"] == RT_STAGING_PARENT_ACL_V1


@pytest.mark.parametrize(
    "bad",
    [
        StagingObservation(True, True, None, None),  # no ACL grant configured
        StagingObservation(True, True, RT_STAGING_DIR_ACL_V1, "user::rwx,group::---"),
        StagingObservation(
            True, True, RT_STAGING_DIR_ACL_V1 + ";default-present", RT_STAGING_PARENT_ACL_V1
        ),
    ],
)
def test_the_broker_refuses_a_grant_that_is_not_the_closed_one(
    rig: Any,
    monkeypatch: Any,
    bad: StagingObservation,
) -> None:
    monkeypatch.setattr(rig.staging, "observe", lambda eid: bad)
    with pytest.raises(PortError, match=STAGING_ACL_REASON):
        rig.client.register_intent(staged_request())


def test_an_observation_that_fails_after_creation_removes_the_directory(
    rig: Any,
    monkeypatch: Any,
) -> None:
    def boom(eid: str) -> Any:
        raise PortUnavailable("down")

    with monkeypatch.context() as m:
        m.setattr(rig.staging, "observe", boom)
        with pytest.raises(PortError, match="port_unavailable"):
            rig.client.register_intent(staged_request())
    assert not (rig.root / EXEC).exists()


# -- configuration ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "staging",
    [
        "/var/lib/cybersentinel-reaper",
        "/var/lib/cybersentinel-reaper/staging",
        "/var/lib",
        "/run/cybersentinel-reaper/executions",
        "/run/cybersentinel-reaper/executions/out",
    ],
)
def test_with_grants_the_staging_root_must_be_separate_from_the_ledger_and_the_runtime_root(
    tmp_path: Path, staging: str
) -> None:
    doc = good_cfg(staging_root=staging, **ACL_KEYS)
    with pytest.raises(ConfigError, match="separate"):
        load_config(put(tmp_path, doc), root_uid=os.geteuid())


def test_a_separate_staging_root_loads_and_the_old_layout_still_loads_without_grants(
    tmp_path: Path,
) -> None:
    cfg = load_config(
        put(tmp_path, good_cfg(staging_root="/var/lib/cybersentinel-reaper-staging", **ACL_KEYS)),
        root_uid=os.geteuid(),
    )
    assert cfg.staging_root == Path("/var/lib/cybersentinel-reaper-staging")
    old = good_cfg(staging_root="/var/lib/cybersentinel-reaper/staging")
    assert load_config(put(tmp_path, old), root_uid=os.geteuid()).daemon_uid is None


# -- the mask-only repair of the staging root (Session E: systemd resets the directory mode) --


def _raw(*entries: tuple[int, int, int]) -> bytes:
    """A binary access ACL from (tag, perm, qualifier) triples, in the kernel's order."""
    import struct

    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in sorted(entries))


U, UO, GO, MASK, OTHER, GRP = 0x02, 0x01, 0x04, 0x10, 0x20, 0x08
NONE = 0xFFFFFFFF
DAEMON = SUBJECTS.daemon_uid


def _zeroed(*extra: tuple[int, int, int], mask: int = 0, group: int = 0, other: int = 0) -> bytes:
    return _raw(
        (UO, 7, NONE), (U, 1, DAEMON), (GO, group, NONE), (MASK, mask, NONE), (OTHER, other, NONE),
        *extra,
    )  # fmt: skip


def _install(root: Path, raw: bytes) -> None:
    os.setxattr(root, "system.posix_acl_access", raw)


def test_a_zeroed_mask_is_repaired_to_the_exact_closed_profile_on_every_start(root: Path) -> None:
    p = port(root)
    p.prepare_root()
    for _ in range(2):  # two restarts: systemd resets the mode, the kernel zeroes the mask
        _install(root, _zeroed())
        os.chmod(root, 0o700)
        assert text(root) != RT_STAGING_PARENT_ACL_V1
        port(root).prepare_root()
        assert text(root) == RT_STAGING_PARENT_ACL_V1
        assert root.stat().st_mode & 0o007 == 0
    assert port(root).create(EXEC)  # the repaired root is private again


@pytest.mark.parametrize(
    ("what", "raw"),
    [
        ("foreign uid", _zeroed((U, 1, 12345))),
        ("a second grant to the daemon's neighbour", _zeroed((U, 7, DAEMON + 1))),
        (
            "wider daemon entry",
            _raw((UO, 7, NONE), (U, 7, DAEMON), (GO, 0, NONE), (MASK, 0, NONE), (OTHER, 0, NONE)),
        ),
        ("group entry", _zeroed((GRP, 1, 4242))),
        ("non-empty group object", _zeroed(group=1)),
        ("non-empty other", _zeroed(other=1)),
        ("a mask that is not zero or closed", _zeroed(mask=7)),
    ],
)  # fmt: skip
def test_only_the_mask_may_differ_everything_else_is_refused_and_left_alone(
    root: Path, what: str, raw: bytes
) -> None:
    _install(root, raw)
    before = os.getxattr(root, "system.posix_acl_access")
    with pytest.raises(PortUnavailable, match="another ACL"):
        port(root).prepare_root()
    assert os.getxattr(root, "system.posix_acl_access") == before, what  # never rewritten


def test_a_zeroed_mask_with_a_default_acl_is_refused_not_repaired(root: Path) -> None:
    _install(root, _zeroed())
    os.setxattr(root, "system.posix_acl_default", DEFAULT_ACL)
    before = os.getxattr(root, "system.posix_acl_access")
    with pytest.raises(PortUnavailable, match="another ACL"):
        port(root).prepare_root()
    assert os.getxattr(root, "system.posix_acl_access") == before


def test_a_root_owned_by_someone_else_is_never_repaired(root: Path, monkeypatch: Any) -> None:
    _install(root, _zeroed())
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(root).st_uid + 1)
    with pytest.raises(PortUnavailable, match="not owned"):
        port(root).prepare_root()


def test_an_execution_directory_with_a_zeroed_mask_gets_no_repair(root: Path) -> None:
    ids: dict[str, Any] = {}
    p = port(root, ids)
    p.prepare_root()
    ids[EXEC] = p.create(EXEC)
    zeroed_dir = _raw(
        (UO, 7, NONE), (U, 1, DAEMON), (U, 7, SUBJECTS.mapped_uid), (GO, 0, NONE),
        (MASK, 0, NONE), (OTHER, 0, NONE),
    )  # fmt: skip
    _install(root / EXEC, zeroed_dir)
    port(root, ids).prepare_root()  # a restart repairs the root only
    assert os.getxattr(root / EXEC, "system.posix_acl_access") == zeroed_dir
    obs = port(root, ids).observe(EXEC)
    assert obs.dir_acl != RT_STAGING_DIR_ACL_V1  # visible, so the broker refuses it
    with pytest.raises(StagingRefused, match="staging_identity_changed"):
        port(root, ids).manifest(EXEC)
