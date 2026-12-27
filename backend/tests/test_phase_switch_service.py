# ruff: noqa: S103
"""Real nft driver (against a fake ``nft`` runner), phase-switch config, socket server and main.

No real ``nft`` runs here. The JSON shape the driver parses is an assumption until a host session
(it is marked unverified in the module); these tests pin down that every other shape fails closed.
"""

from __future__ import annotations

import copy
import json
import os
import socket
import struct
import tempfile
import threading
import time
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

from app.phase_switch import main as pmain
from app.phase_switch import service as psvc
from app.phase_switch.config import ConfigError, load_config
from app.phase_switch.core import PhaseSwitch, encode_frame
from app.phase_switch.nft import TABLE, MatchKey, NftError, digest, render_ruleset
from app.phase_switch.nft_real import (
    RunResult,
    SystemNftDriver,
    classify,
    transaction,
)
from app.phase_switch.service import PhaseSwitchServer, read_frame
from tests.phase_helpers import BROKER_UID, EPOCH, INSTALL, MATCH, SEC, Rig

MY_UID = os.getuid()
NFT = "/usr/sbin/nft"


def table_json(match: MatchKey, mode: str) -> dict[str, Any]:
    """What this driver expects ``nft -j list table`` to look like (assumed shape)."""
    items: list[dict[str, Any]] = [
        {"metainfo": {"version": "1.1.0", "release_name": "x", "json_schema_version": 1}},
        {"table": {"family": "inet", "name": TABLE, "handle": 1}},
        {
            "chain": {
                "family": "inet",
                "table": TABLE,
                "name": "output",
                "handle": 1,
                "type": "filter",
                "hook": "output",
                "prio": 0,
                "policy": "accept",
            }
        },
    ]
    if mode == "deny_all":
        left = {"meta": {"key": "skuid" if match.kind == "skuid" else "oifname"}}
        right: Any = int(match.value) if match.kind == "skuid" else match.value
        items.append(
            {
                "rule": {
                    "family": "inet",
                    "table": TABLE,
                    "chain": "output",
                    "handle": 2,
                    "expr": [{"match": {"op": "==", "left": left, "right": right}}, {"drop": None}],
                }
            }
        )
    return {"nftables": items}


class FakeNftRunner:
    """Emulates just enough of ``nft``: list the table as JSON, apply a batch from stdin."""

    def __init__(self, match: MatchKey = MATCH) -> None:
        self.match = match
        self.mode: str | None = "deny_all"  # None means the table is not loaded
        self.calls: list[tuple[list[str], str | None]] = []
        self.fail_apply = False
        self.fail_list = False
        self.raw_stdout: str | None = None
        self.mutate: Any = None

    def run(self, argv: Sequence[str], stdin: str | None) -> RunResult:
        self.calls.append((list(argv), stdin))
        if argv[1:3] == ["-j", "list"]:
            if self.fail_list:
                return RunResult(1, "", "Error: boom")
            if self.mode is None:
                return RunResult(1, "", f"Error: No such file or directory; table {TABLE}")
            doc = table_json(self.match, self.mode)
            if self.mutate:
                self.mutate(doc)
            return RunResult(0, self.raw_stdout or json.dumps(doc), "")
        assert argv[1:] == ["-f", "-"] and stdin is not None
        if self.fail_apply:
            return RunResult(1, "", "Error: refused")
        self.mode = "deny_all" if " drop" in stdin else "relaxed"
        return RunResult(0, "", "")


# -- transaction text and classification ----------


def test_transaction_replaces_only_our_table_in_one_batch() -> None:
    for mode in ("deny_all", "relaxed"):
        text = transaction(MATCH, mode)
        lines = text.splitlines()
        assert lines[0] == f"add table inet {TABLE}" and lines[1] == f"delete table inet {TABLE}"
        assert text.endswith(render_ruleset(MATCH, mode))
        assert "flush ruleset" not in text and text.count("table inet") == 3
    assert "meta skuid 1234 drop" in transaction(MATCH, "deny_all")
    assert "drop" not in transaction(MATCH, "relaxed")


def test_driver_reads_applies_and_reports_digests() -> None:
    runner = FakeNftRunner()
    d = SystemNftDriver(MATCH, runner, NFT)
    st = d.read_state()
    assert st.mode == "deny_all" and st.table_digest == digest(render_ruleset(MATCH, "deny_all"))
    d.apply_relaxed()
    assert d.read_state().mode == "relaxed"
    assert d.read_state().table_digest == digest(render_ruleset(MATCH, "relaxed"))
    d.apply_deny_all()
    assert d.read_state().mode == "deny_all"
    assert runner.calls[0][0] == [NFT, "-j", "list", "table", "inet", TABLE]
    assert all(c[0][0] == NFT for c in runner.calls)  # a fixed binary path, never PATH lookup


def test_device_match_is_recognised_too() -> None:
    dev = MatchKey("device", "tap-cs0")
    runner = FakeNftRunner(dev)
    d = SystemNftDriver(dev, runner, NFT)
    assert d.read_state().mode == "deny_all"
    other = SystemNftDriver(MATCH, FakeNftRunner(dev), NFT)  # wrong key kind for this table
    assert other.read_state().mode == "unknown"


def test_missing_table_is_unknown_and_other_errors_raise() -> None:
    r = FakeNftRunner()
    r.mode = None
    assert SystemNftDriver(MATCH, r, NFT).read_state().mode == "unknown"
    r.mode = "deny_all"
    r.fail_list = True
    with pytest.raises(NftError):
        SystemNftDriver(MATCH, r, NFT).read_state()
    r.fail_list = False
    r.raw_stdout = "not json"
    with pytest.raises(NftError):
        SystemNftDriver(MATCH, r, NFT).read_state()
    r.fail_apply = True
    with pytest.raises(NftError):
        SystemNftDriver(MATCH, r, NFT).apply_relaxed()
    with pytest.raises(NftError):
        SystemNftDriver(MATCH, r, NFT).apply_deny_all()


def _mut(fn: Any) -> Any:
    return fn


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["nftables"].append({"set": {"name": "s"}}),
        lambda d: d["nftables"].append({"table": {"family": "inet", "name": "other"}}),
        lambda d: d["nftables"].append({"chain": {"family": "inet", "table": TABLE, "name": "x"}}),
        lambda d: d["nftables"][2]["chain"].update(policy="drop"),
        lambda d: d["nftables"][2]["chain"].update(hook="input"),
        lambda d: d["nftables"][2]["chain"].update(prio=-100),
        lambda d: d["nftables"][2]["chain"].update(type="nat"),
        lambda d: d["nftables"][1]["table"].update(family="ip"),
        lambda d: d["nftables"][3]["rule"]["expr"].append({"counter": None}),
        lambda d: d["nftables"][3]["rule"]["expr"][0]["match"].update(right=4321),
        lambda d: d["nftables"][3]["rule"]["expr"][0]["match"].update(op="!="),
        lambda d: d["nftables"][3]["rule"]["expr"][0]["match"].update(right=True),
        lambda d: d["nftables"][3]["rule"]["expr"].__setitem__(1, {"accept": None}),
        lambda d: d["nftables"].append(copy.deepcopy(d["nftables"][3])),
        lambda d: d.update(nftables="x"),
        lambda d: d["nftables"].append("junk"),
        lambda d: d["nftables"].append(
            {"rule": {"family": "inet", "table": "other", "chain": "output"}}
        ),
    ],
)
def test_any_unrecognised_shape_is_unknown_never_a_guess(mutate: Any) -> None:
    doc = table_json(MATCH, "deny_all")
    mutate(doc)
    assert classify(doc, MATCH) == "unknown"
    r = FakeNftRunner()
    r.mutate = mutate
    st = SystemNftDriver(MATCH, r, NFT).read_state()
    assert st.mode == "unknown" and len(st.table_digest) == 64
    assert st.table_digest != digest(render_ruleset(MATCH, "deny_all"))


def test_relaxed_with_a_stray_rule_is_unknown() -> None:
    doc = table_json(MATCH, "relaxed")
    assert classify(doc, MATCH) == "relaxed"
    doc["nftables"].append(table_json(MATCH, "deny_all")["nftables"][3])
    assert classify(doc, MATCH) == "deny_all"  # exactly the one rule we write
    doc["nftables"].append(table_json(MATCH, "deny_all")["nftables"][3])
    assert classify(doc, MATCH) == "unknown"
    assert classify(None, MATCH) == "unknown" and classify([], MATCH) == "unknown"


def test_state_machine_over_the_real_driver_restores_deny_all_on_drift() -> None:
    runner = FakeNftRunner()
    rig = Rig()
    rig.nft = SystemNftDriver(MATCH, runner, NFT)  # type: ignore[assignment]
    rig.ps = rig.build()
    rig.ps.start()
    rig.past_holdoff()
    res = rig.relax()
    assert res.status == "applied" and runner.mode == "relaxed"
    runner.mutate = lambda d: d["nftables"][2]["chain"].update(policy="drop")  # tampering
    rig.ps.tick()
    runner.mutate = None
    assert runner.mode == "deny_all"  # restored by one transaction
    runner.mode = None  # the table vanished
    assert rig.relax().reason == "nft_state_unknown"
    assert runner.mode == "deny_all"


def test_start_refuses_if_apply_fails_or_json_does_not_match() -> None:
    r = FakeNftRunner()
    r.fail_apply = True
    rig = Rig()
    rig.nft = SystemNftDriver(MATCH, r, NFT)  # type: ignore[assignment]
    with pytest.raises(RuntimeError):
        rig.build().start()
    r.fail_apply = False
    r.mutate = lambda d: d["nftables"][2]["chain"].update(policy="drop")  # shape never recognised
    with pytest.raises(RuntimeError):
        rig.build().start()


# -- config ----------


def write_cfg(path: Path, **over: Any) -> Path:
    doc: dict[str, Any] = {
        "installation_id": INSTALL,
        "broker_uid": BROKER_UID,
        "match": {"kind": "skuid", "value": "1234"},
        "accepted_epoch": EPOCH,
        "k2_pin": "/etc/cybersentinel/pins/phase-switch/K2.pub.json",
        "k3_pin": "/etc/cybersentinel/pins/phase-switch/K3.pub.json",
    }
    doc.update(over)
    path.write_text(json.dumps(doc))
    os.chmod(path, 0o644)
    return path


def test_config_loads_with_defaults_and_overrides(tmp_path: Path) -> None:
    cfg = load_config(write_cfg(tmp_path / "c.json"), root_uid=MY_UID)
    assert cfg.core.max_relaxed_ns == 900 * SEC and cfg.k4_credential == "K4"
    assert cfg.core.match == MATCH and cfg.core.broker_uid == BROKER_UID
    c2 = load_config(
        write_cfg(
            tmp_path / "d.json", max_relaxed_seconds=120, daemon_id="d", k4_credential="K4.v2"
        ),
        root_uid=MY_UID,
    )
    assert c2.core.max_relaxed_ns == 120 * SEC and c2.core.daemon_id == "d"


@pytest.mark.parametrize(
    "over",
    [
        {"installation_id": "x"},
        {"broker_uid": 0},
        {"broker_uid": True},
        {"accepted_epoch": "short"},
        {"match": {"kind": "skuid", "value": "0"}},
        {"match": {"kind": "skuid"}},
        {"match": "skuid"},
        {"match": {"kind": "weird", "value": "1"}},
        {"max_relaxed_seconds": 0},
        {"max_relaxed_seconds": 99999},
        {"max_relaxed_seconds": True},
        {"daemon_id": ""},
        {"k4_credential": "../x"},
        {"k2_pin": "relative"},
        {"surprise": 1},
    ],
)
def test_config_rejects_bad_values(tmp_path: Path, over: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        load_config(write_cfg(tmp_path / "c.json", **over), root_uid=MY_UID)


def test_config_rejects_unsafe_files(tmp_path: Path) -> None:
    p = write_cfg(tmp_path / "c.json")
    with pytest.raises(ConfigError):
        load_config(p, root_uid=MY_UID + 1)
    os.chmod(p, 0o666)
    with pytest.raises(ConfigError):
        load_config(p, root_uid=MY_UID)
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.json", root_uid=MY_UID)
    (tmp_path / "ln.json").symlink_to(write_cfg(tmp_path / "t.json"))
    with pytest.raises(ConfigError):
        load_config(tmp_path / "ln.json", root_uid=MY_UID)


# -- the socket server ----------


@pytest.fixture
def sockdir() -> Iterator[Path]:
    d = Path(tempfile.mkdtemp(prefix="cs-"))
    yield d
    for p in d.iterdir():
        p.unlink()
    d.rmdir()


class Served:
    def __init__(self, sockdir: Path, rig: Rig) -> None:
        self.rig = rig
        self.path = sockdir / "ps.sock"
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(self.path))
        self.listener.listen(4)
        self.stop = threading.Event()
        self.server = PhaseSwitchServer(rig.ps, self.listener)
        self.t = threading.Thread(target=self.server.serve_forever, args=(self.stop,), daemon=True)
        self.t.start()

    def ask(self, raw: bytes, *, read: bool = True) -> bytes:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.settimeout(5)
            c.connect(str(self.path))
            c.sendall(raw)
            if not read:
                return b""
            out = b""
            while chunk := c.recv(65536):
                out += chunk
            return out

    def close(self) -> None:
        self.stop.set()
        self.t.join(3)
        self.listener.close()


def body(reply: bytes) -> dict[str, Any]:
    (n,) = struct.unpack(">I", reply[:4])
    assert len(reply) == 4 + n
    doc: dict[str, Any] = json.loads(reply[4:])
    return doc


@pytest.fixture
def served(sockdir: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Served]:
    monkeypatch.setattr(psvc, "TICK_EVERY_S", 0.1)
    rig = Rig()
    rig.cfg = type(rig.cfg)(INSTALL, MY_UID, MATCH, EPOCH)  # the test process is the broker
    rig.ps = rig.build()
    rig.ps.start()
    rig.past_holdoff()
    s = Served(sockdir, rig)
    yield s
    s.close()


def test_server_relax_and_deny_all_over_a_socket(served: Served) -> None:
    r = served.rig
    out = body(served.ask(encode_frame("relax", r.request(), r.attestation())))
    assert out["status"] == "applied" and out["ack"] and r.nft.mode == "relaxed"
    out = body(served.ask(encode_frame("deny_all", r.request("deny_all"), None)))
    assert out["status"] == "applied" and r.nft.mode == "deny_all"


def test_server_uses_the_real_peer_uid(sockdir: Path) -> None:
    rig = Rig()  # broker_uid is 4242, not this process
    rig.past_holdoff()
    s = Served(sockdir, rig)
    try:
        out = body(s.ask(encode_frame("relax", rig.request(), rig.attestation())))
        assert out["reason"] == "peer_uid_denied" and rig.nft.mode == "deny_all"
    finally:
        s.close()


@pytest.mark.parametrize(
    "raw", [b"\x00\x00", struct.pack(">I", 5) + b"ab", struct.pack(">I", 1 << 20), b"\xff" * 20]
)
def test_server_survives_bad_frames(
    served: Served, raw: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(psvc, "HEAD_TIMEOUT_S", 0.3)
    monkeypatch.setattr(psvc, "BODY_TIMEOUT_S", 0.3)
    served.ask(raw)
    r = served.rig
    out = body(served.ask(encode_frame("relax", r.request(), r.attestation())))
    assert out["status"] == "applied"  # still healthy afterwards


def test_timer_ends_the_relaxed_state_without_any_traffic(served: Served) -> None:
    r = served.rig
    assert (
        body(served.ask(encode_frame("relax", r.request(), r.attestation())))["status"] == "applied"
    )
    r.clock.advance(901 * SEC)
    deadline = time.monotonic() + 3
    while r.nft.mode != "deny_all" and time.monotonic() < deadline:
        time.sleep(0.05)
    assert r.nft.mode == "deny_all"


def test_loop_errors_restore_deny_all_and_continue(
    sockdir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(psvc, "TICK_EVERY_S", 0.1)
    rig = Rig()
    rig.past_holdoff()
    rig.nft.mode = "relaxed"
    calls = {"n": 0}
    orig = PhaseSwitch.tick

    def flaky(self: PhaseSwitch) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("bug")
        orig(self)

    monkeypatch.setattr(PhaseSwitch, "tick", flaky)
    s = Served(sockdir, rig)
    try:
        time.sleep(0.5)
        assert rig.nft.mode == "deny_all" and calls["n"] > 1
    finally:
        s.close()


def test_read_frame_limits() -> None:
    a, b = socket.socketpair()
    b.sendall(struct.pack(">I", 3) + b"abcEXTRA")
    assert read_frame(a) == struct.pack(">I", 3) + b"abc"
    a.close()
    b.close()
    a, b = socket.socketpair()
    b.sendall(struct.pack(">I", 1 << 20))
    assert read_frame(a) == struct.pack(">I", 1 << 20)  # passed on so the core refuses it
    a.close()
    b.close()


# -- main ----------


def test_k4_comes_only_from_the_credential_directory(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        pmain.load_k4("K4", {})
    d = tmp_path / "creds"
    d.mkdir()
    env = {"CREDENTIALS_DIRECTORY": str(d)}
    with pytest.raises(ConfigError):
        pmain.load_k4("K4", env)  # missing
    (d / "K4").write_bytes(b"x" * 31)
    with pytest.raises(ConfigError):
        pmain.load_k4("K4", env)  # wrong length
    (d / "K4").write_bytes(b"\x07" * 32)
    assert pmain.load_k4("K4", env) is not None
    (d / "ln").symlink_to(d / "K4")
    with pytest.raises(ConfigError):
        pmain.load_k4("ln", env)  # never follows links


def test_main_refuses_to_start_and_deny_all_and_exit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert pmain.main(["--config", str(tmp_path / "missing.json")]) == pmain.EX_CONFIG
    cfg = write_cfg(tmp_path / "c.json")
    monkeypatch.setattr(pmain, "load_config", lambda p: load_config(p, root_uid=MY_UID))
    assert pmain.main(["--config", str(cfg)]) == pmain.EX_CONFIG  # no pins, no credentials
    runner = FakeNftRunner()
    runner.mode = "relaxed"
    monkeypatch.setattr(pmain, "SystemNftDriver", lambda m: SystemNftDriver(m, runner, NFT))
    assert pmain.main(["--config", str(cfg), "--deny-all-and-exit"]) == 0
    assert runner.mode == "deny_all"  # a stop or crash always ends in deny-all
    runner.fail_apply = True
    assert pmain.main(["--config", str(cfg), "--deny-all-and-exit"]) == 1


# -- READY=1 only after deny-all (Type=notify: Before=user@999 then means the gate is closed) --


def test_sd_notify_sends_ready_and_ignores_bad_sockets() -> None:
    from app.core.sd_notify import notify_ready

    d = tempfile.mkdtemp(prefix="cs-")
    path = os.path.join(d, "n")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind(path)
    srv.settimeout(2)
    assert notify_ready({"NOTIFY_SOCKET": path}) is True
    assert srv.recv(64) == b"READY=1"
    srv.close()
    assert notify_ready({}) is False
    assert notify_ready({"NOTIFY_SOCKET": "relative/path"}) is False
    assert notify_ready({"NOTIFY_SOCKET": "vsock:1:2"}) is False
    assert notify_ready({"NOTIFY_SOCKET": os.path.join(d, "absent")}) is False


def _serving_main(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, notify_ok: bool
) -> tuple[list[str], Rig]:
    rig = Rig()
    rig.nft.mode = "relaxed"  # whatever was there, start() must close it before READY
    events: list[str] = []
    real_start = rig.ps.start

    def start() -> None:
        real_start()
        events.append(f"start:{rig.nft.mode}")

    monkeypatch.setattr(rig.ps, "start", start)
    cfg = write_cfg(tmp_path / "c.json")
    monkeypatch.setattr(pmain, "load_config", lambda p: load_config(p, root_uid=MY_UID))
    monkeypatch.setattr(pmain, "build", lambda c: rig.ps)
    a, b = socket.socketpair()
    monkeypatch.setattr(pmain, "inherited_listener", lambda: a)
    monkeypatch.setenv("NOTIFY_SOCKET", "/run/systemd/notify")

    def ready() -> bool:
        events.append(f"ready:{rig.nft.mode}")
        return notify_ok

    monkeypatch.setattr(pmain, "notify_ready", ready)
    monkeypatch.setattr(psvc.PhaseSwitchServer, "serve_forever", lambda self, stop: None)
    assert pmain.main(["--config", str(cfg)]) == (0 if notify_ok else 1)
    a.close()
    b.close()
    return events, rig


def test_ready_is_sent_after_deny_all_is_confirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events, rig = _serving_main(tmp_path, monkeypatch, notify_ok=True)
    assert events == ["start:deny_all", "ready:deny_all"]
    assert rig.nft.mode == "deny_all"


def test_failing_to_notify_leaves_deny_all_and_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events, rig = _serving_main(tmp_path, monkeypatch, notify_ok=False)
    assert events[-1] == "ready:deny_all" and rig.nft.mode == "deny_all"
