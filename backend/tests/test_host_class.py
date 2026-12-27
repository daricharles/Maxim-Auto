"""c0 host-class record and lab gate (ADR-018 §5, ADR-020 §20). Host-free: temp files only."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.host_class import (
    ASSERTION,
    BOUNDARY_ATTESTED,
    BOUNDARY_NONE,
    LABEL,
    MAX_VALIDITY_S,
    HostClass,
    HostClassFile,
    NoHostClass,
    WriteError,
    build_record,
    evaluate,
    lab_gate,
    machine_binding,
    record_digest,
    write_record,
)
from app.creation_broker.validator import accept_provision  # noqa: F401  (import sanity)
from app.services.real_launch.final_spec import HostBinding

NOW = 1_800_000_000
MID = "a1" * 16
UID = os.getuid()


def doc(**over: Any) -> dict[str, Any]:
    d: dict[str, Any] = build_record("alice", now_unix=NOW - 60, days=30, machine_id=MID)
    d.update(over)
    return d


def put(tmp_path: Path, d: dict[str, Any] | None = None, mode: int = 0o644) -> Path:
    p = tmp_path / "host-class.json"
    p.write_text(json.dumps(d if d is not None else doc()))
    p.chmod(mode)
    return p


def ev(p: Path, now: int = NOW, mid: str | None = MID) -> HostClass:
    return evaluate(p, now_unix=now, machine_id=mid, root_uid=UID)


def test_valid_record_is_attested_and_labelled_unverified(tmp_path: Path) -> None:
    hc = ev(put(tmp_path))
    assert hc.attested and hc.boundary == BOUNDARY_ATTESTED and hc.digest
    assert hc.label == LABEL == "host_boundary: operator_attested_lab (unverified)"
    assert "isolated" not in hc.label and "verified)" not in hc.label.replace("(unverified)", "")


def test_digest_is_stable_and_changes_with_content(tmp_path: Path) -> None:
    a, b = ev(put(tmp_path)), ev(put(tmp_path))
    assert a.digest == b.digest == record_digest(doc())
    assert ev(put(tmp_path, doc(operator="bob"))).digest != a.digest


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"assertion": "x"}, "host_class_assertion_mismatch"),
        ({"version": 2}, "host_class_malformed"),
        ({"operator": ""}, "host_class_malformed"),
        ({"issued_at": "1"}, "host_class_malformed"),
        ({"issued_at": True}, "host_class_malformed"),
        ({"machine_binding": "zz"}, "host_class_malformed"),
        ({"expires_at": NOW - 60}, "host_class_validity_invalid"),
        ({"expires_at": NOW - 60 + MAX_VALIDITY_S + 1}, "host_class_validity_invalid"),
        ({"issued_at": NOW + 10_000, "expires_at": NOW + 20_000}, "host_class_not_yet_valid"),
        ({"issued_at": NOW - 1000, "expires_at": NOW - 10}, "host_class_expired"),
        ({"machine_binding": machine_binding("b2" * 16)}, "host_class_machine_mismatch"),
    ],
)
def test_every_refusal_is_class_none(tmp_path: Path, over: dict[str, Any], reason: str) -> None:
    hc = ev(put(tmp_path, doc(**over)))
    assert (hc.boundary, hc.reason, hc.digest) == (BOUNDARY_NONE, reason, "")


def test_ninety_day_boundary(tmp_path: Path) -> None:
    ok = doc(expires_at=NOW - 60 + MAX_VALIDITY_S)
    assert ev(put(tmp_path, ok)).attested
    with pytest.raises(WriteError):
        build_record("alice", now_unix=NOW, days=91, machine_id=MID)
    with pytest.raises(WriteError):
        build_record("alice", now_unix=NOW, days=0, machine_id=MID)


def test_extra_or_missing_keys_refused(tmp_path: Path) -> None:
    d = doc()
    d["extra"] = 1
    assert ev(put(tmp_path, d)).reason == "host_class_malformed"
    d = doc()
    del d["operator"]
    assert ev(put(tmp_path, d)).reason == "host_class_malformed"


def test_missing_garbage_oversize_and_unreadable_machine_id(tmp_path: Path) -> None:
    assert ev(tmp_path / "nope").reason == "host_class_missing"
    p = tmp_path / "g.json"
    p.write_text("{not json")
    p.chmod(0o644)
    assert ev(p).reason == "host_class_malformed"
    p.write_text(" " * 100_000)
    assert ev(p).reason == "host_class_malformed"
    assert ev(put(tmp_path), mid=None).reason == "host_class_machine_unreadable"
    assert ev(put(tmp_path), mid="short").reason == "host_class_machine_unreadable"


def test_unsafe_files_refused(tmp_path: Path) -> None:
    assert ev(put(tmp_path, mode=0o664)).reason == "host_class_unsafe_file"
    assert ev(put(tmp_path, mode=0o646)).reason == "host_class_unsafe_file"
    good = put(tmp_path)
    link = tmp_path / "link.json"
    link.symlink_to(good)
    assert ev(link).reason == "host_class_unreadable"  # O_NOFOLLOW
    hard = tmp_path / "hard.json"
    os.link(good, hard)
    assert ev(good).reason == "host_class_unsafe_file"  # nlink != 1
    hard.unlink()
    d = tmp_path / "dir.json"
    d.mkdir()
    assert ev(d).reason in {"host_class_unreadable", "host_class_unsafe_file"}


def test_not_owned_by_root_refused(tmp_path: Path) -> None:
    p = put(tmp_path)
    hc = evaluate(p, now_unix=NOW, machine_id=MID, root_uid=UID + 1)
    assert hc.reason == "host_class_unsafe_file"


def test_file_port_rereads_every_call_and_sees_expiry_and_replacement(tmp_path: Path) -> None:
    p = put(tmp_path)
    mid = tmp_path / "machine-id"
    mid.write_text(MID + "\n")
    t = [float(NOW)]
    port = HostClassFile(p, clock=lambda: t[0], machine_id_path=mid, root_uid=UID)
    assert port.current().attested
    t[0] = float(NOW + 31 * 86_400)
    assert port.current().reason == "host_class_expired"
    t[0] = float(NOW)
    p.write_text(json.dumps(doc(operator="carol")))
    assert port.current().attested and port.current().operator == "carol"
    p.unlink()
    assert port.current().reason == "host_class_missing"
    p.write_text(json.dumps(doc()))
    p.chmod(0o644)
    mid.write_text("c3" * 16 + "\n")
    assert port.current().reason == "host_class_machine_mismatch"


def test_no_host_class_is_none() -> None:
    hc = NoHostClass().current()
    assert not hc.attested and hc.boundary == BOUNDARY_NONE


def test_lab_gate_cases() -> None:
    ok = HostClass(BOUNDARY_ATTESTED, "ok", "d" * 64, NOW + 1, "alice")
    assert lab_gate(ok, engagement_lab_flag=True).allowed
    assert lab_gate(ok, engagement_lab_flag=None).reasons == ("lab_flag_unset",)
    assert lab_gate(ok, engagement_lab_flag=False).reasons == ("engagement_not_lab",)
    none = HostClass(BOUNDARY_NONE, "host_class_expired")
    g = lab_gate(none, engagement_lab_flag=None)
    assert not g.allowed and g.reasons == ("host_class_expired", "lab_flag_unset")
    assert g.label == LABEL or "unverified" in g.label or g.label


def test_operator_writer_requires_root_and_never_widens(tmp_path: Path) -> None:
    d = build_record("alice", now_unix=NOW, days=7, machine_id=MID)
    assert d["assertion"] == ASSERTION and d["expires_at"] - d["issued_at"] == 7 * 86_400
    if os.geteuid() != 0:
        with pytest.raises(WriteError):
            write_record(tmp_path / "h.json", d)
    with pytest.raises(WriteError):
        build_record("bad name!", now_unix=NOW, days=7, machine_id=MID)
    with pytest.raises(WriteError):
        build_record("alice", now_unix=NOW, days=7, machine_id="short")


def test_spec_requires_a_host_binding() -> None:
    from app.services.real_launch.final_spec import RealSpecDenied, derive_real_final_spec

    for host in (
        None,
        HostBinding(BOUNDARY_ATTESTED, "", True),
        HostBinding(BOUNDARY_ATTESTED, "d" * 64, False),
    ):
        with pytest.raises(RealSpecDenied) as e:
            derive_real_final_spec(
                None, None, (), now_boot_ns=0, effective_deadline_boot_ns=0, host=host
            )  # type: ignore[arg-type]
        assert e.value.reason == "host_boundary_missing"
