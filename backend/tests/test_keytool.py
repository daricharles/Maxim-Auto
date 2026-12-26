"""cybersentinel-keys (backlog spec A.9): temp dirs, a fake systemd-creds and a fake root check."""
# ruff: noqa: S103  (the tests deliberately create wrongly-moded files to prove refusal)

from __future__ import annotations

import base64
import io
import json
import os
import stat
from contextlib import AbstractContextManager
from pathlib import Path

import pytest

from app.creation_broker.signing import RecordVerifier, SignedRecord, key_id
from app.keytool.cli import main
from app.keytool.tool import (
    EXIT_CODES,
    KEY_DOMAINS,
    ROTATION_DOMAIN,
    KeyRotationStatement,
    KeyTool,
    Layout,
    ToolError,
)


class FakeHost:
    """Everything the tool needs from the machine, with no root, no systemd and no chown."""

    def __init__(self) -> None:
        self.euid = 0
        self.creds_ok = True
        self.users: dict[str, tuple[int, int]] = {}
        self.encrypt_inputs: list[bytes] = []
        self.audit_log: list[tuple[str, dict[str, str]]] = []
        self.clock = 0
        self.decrypt_fails = False
        self.leak_plaintext = False

    def geteuid(self) -> int:
        return self.euid

    def lookup_user(self, name: str) -> tuple[int, int] | None:
        return self.users.get(name)

    def fchown(self, fd: int, uid: int, gid: int) -> None:
        pass  # tests run unprivileged; ownership is asserted through lookup_user vs fstat

    def creds_available(self) -> bool:
        return self.creds_ok

    def creds_encrypt(self, name: str, data: bytes) -> bytes:
        self.encrypt_inputs.append(data)
        if self.leak_plaintext:
            return b"ENC:" + data
        return b"ENC:" + name.encode() + b":" + bytes(b ^ 0x5A for b in data)

    def creds_decrypt(self, name: str, data: bytes) -> bytes:
        if self.decrypt_fails:
            raise ToolError("mode_unavailable", "decrypt failed")
        prefix = b"ENC:" + name.encode() + b":"
        if not data.startswith(prefix):
            raise ToolError("mode_unavailable", "bad credential")
        return bytes(b ^ 0x5A for b in data[len(prefix) :])

    def now(self) -> str:
        self.clock += 1
        return f"2026-12-26T00:00:{self.clock:02d}Z"

    def operator(self) -> str:
        return "tester"

    def audit(self, event: str, fields: dict[str, str]) -> None:
        self.audit_log.append((event, fields))


Env = tuple[KeyTool, FakeHost, Layout]


@pytest.fixture
def env(tmp_path: Path) -> Env:
    uid, gid = os.getuid(), os.getgid()
    etc = tmp_path / "cybersentinel"
    host = FakeHost()
    host.users = {
        "cybersentinel": (uid, gid),
        "cybersentinel-creator": (uid, gid),
        "cybersentinel-reaper": (uid, gid),
        "root": (uid, gid),
    }
    layout = Layout(etc, root_uid=uid, root_gid=gid)
    return KeyTool(layout, host), host, layout


def tree_bytes(root: Path) -> list[tuple[Path, bytes]]:
    return [(p, p.read_bytes()) for p in root.rglob("*") if p.is_file() and not p.is_symlink()]


def mode_of(p: Path) -> int:
    return stat.S_IMODE(os.lstat(p).st_mode)


def refuses(code: str) -> AbstractContextManager[object]:
    return pytest.raises(ToolError, match=code)


# -- identity and refusal ----------------------------------------


def test_every_verb_refuses_non_root(env: Env) -> None:
    tool, host, _ = env
    host.euid = 1000
    for call in (
        lambda: tool.generate("K1"),
        lambda: tool.show("K1"),
        lambda: tool.pin_file("K1", "broker", "0" * 64),
        lambda: tool.rotate("K1"),
        lambda: tool.revoke("K1"),
        tool.check,
    ):
        with refuses("not_root"):
            call()


def test_unknown_key_and_mode_are_refused(env: Env) -> None:
    tool, _, _ = env
    with refuses("bad_args"):
        tool.generate("K9")
    with refuses("bad_args"):
        tool.generate("K1", "a3")  # type: ignore[arg-type]


def test_exit_codes_are_distinct() -> None:
    assert len(set(EXIT_CODES.values())) == len(EXIT_CODES)
    assert 0 not in EXIT_CODES.values()


# -- generate: A2 ------------------------------------------------


def test_a2_never_writes_a_plaintext_key(env: Env) -> None:
    tool, host, layout = env
    info = tool.generate("K3", "a2")
    raw = host.encrypt_inputs[0]
    assert len(raw) == 32
    for path, data in tree_bytes(layout.etc):
        assert raw not in data, path
    assert (layout.credentials / "K3.cred").exists()
    assert not list(layout.etc.rglob("*.key"))
    assert mode_of(layout.credentials / "K3.cred") == 0o600
    assert mode_of(layout.credentials) == 0o700
    assert key_id(base64.b64decode(info.public_key)) == info.key_id


def test_a2_refuses_a_credential_that_contains_the_plaintext(env: Env) -> None:
    tool, host, layout = env
    host.leak_plaintext = True
    with refuses("mode_unavailable"):
        tool.generate("K3", "a2")
    assert not (layout.credentials / "K3.cred").exists()


def test_a2_unavailable_refuses_and_does_not_fall_back(env: Env) -> None:
    tool, host, layout = env
    host.creds_ok = False
    with refuses("mode_unavailable"):
        tool.generate("K1")
    assert not layout.etc.exists() or not list(layout.etc.rglob("*.key"))


# -- generate: A1 ------------------------------------------------


def test_a1_file_is_exclusive_0600_in_0700_dir(env: Env) -> None:
    tool, _, layout = env
    info = tool.generate("K1", "a1")
    f = layout.holder_dir("K1") / "K1.key"
    assert mode_of(f) == 0o600 and mode_of(layout.holder_dir("K1")) == 0o700
    st = os.lstat(f)
    assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1
    assert len(f.read_bytes()) == 32
    assert tool.show("K1").key_id == info.key_id
    assert not list(layout.credentials.glob("*")) if layout.credentials.exists() else True


# -- no overwrite, holder, modes, symlinks -----------------------


def test_generate_never_overwrites(env: Env) -> None:
    tool, _, layout = env
    tool.generate("K1", "a1")
    before = (layout.holder_dir("K1") / "K1.key").read_bytes()
    with refuses("key_exists"):
        tool.generate("K1", "a1")
    with refuses("key_exists"):
        tool.generate("K1", "a2")
    assert (layout.holder_dir("K1") / "K1.key").read_bytes() == before


def test_missing_holder_account_is_refused_before_anything_is_written(env: Env) -> None:
    tool, host, layout = env
    del host.users["cybersentinel-creator"]
    with refuses("holder_missing"):
        tool.generate("K2", "a1")
    assert not layout.etc.exists()


def test_wrong_directory_mode_is_refused(env: Env) -> None:
    tool, _, layout = env
    tool.generate("K1", "a1")
    os.chmod(layout.holder_dir("K1"), 0o750)
    tool_rotate_dir = layout.holder_dir("K1")
    with refuses("bad_mode"):
        tool.rotate("K1")
    os.chmod(tool_rotate_dir, 0o700)
    os.chmod(layout.keys, 0o777)
    with refuses("bad_mode"):
        tool.generate("K2", "a1")


def test_wrong_file_mode_is_refused(env: Env) -> None:
    tool, _, layout = env
    tool.generate("K1", "a1")
    os.chmod(layout.keys / "K1.pub.json", 0o666)
    with refuses("bad_mode"):
        tool.show("K1")


def test_symlinked_config_dir_is_refused(env: Env, tmp_path: Path) -> None:
    tool, _, layout = env
    real = tmp_path / "elsewhere"
    real.mkdir(mode=0o755)
    layout.etc.symlink_to(real)
    with refuses("unsafe_path"):
        tool.generate("K1", "a1")
    assert not list(real.iterdir())


def test_symlinked_subdirectory_and_file_are_refused(env: Env, tmp_path: Path) -> None:
    tool, _, layout = env
    layout.etc.mkdir(mode=0o755)
    os.chmod(layout.etc, 0o755)
    target = tmp_path / "target"
    target.mkdir(mode=0o700)
    layout.holders.symlink_to(target)
    with refuses("unsafe_path"):
        tool.generate("K1", "a1")
    layout.holders.unlink()
    tool.generate("K1", "a1")
    (layout.keys / "K1.pub.json").unlink()
    (layout.keys / "K1.pub.json").symlink_to(layout.holder_dir("K1") / "K1.key")
    with refuses("unsafe_path"):
        tool.show("K1")


def test_hardlinked_key_file_is_refused(env: Env, tmp_path: Path) -> None:
    tool, _, layout = env
    tool.generate("K1", "a1")
    os.link(layout.keys / "K1.pub.json", tmp_path / "copy")
    with refuses("unsafe_path"):
        tool.show("K1")


def test_failed_generate_leaves_no_private_key_behind(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool, _, layout = env

    def boom(*_a: object, **_k: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(KeyTool, "_store_public", boom)
    with pytest.raises(OSError):
        tool.generate("K1", "a1")
    assert not (layout.holder_dir("K1") / "K1.key").exists()


# -- show --------------------------------------------------------


def test_show_never_prints_private_material(env: Env) -> None:
    tool, host, layout = env
    tool.generate("K3", "a2")
    raw = host.encrypt_inputs[0]
    tool.generate("K1", "a1")
    raw1 = (layout.holder_dir("K1") / "K1.key").read_bytes()
    out, err = io.StringIO(), io.StringIO()
    for argv in (["show", "--key", "K3"], ["show", "--key", "K1"], ["check"]):
        main(argv, host=host, layout=layout, out=out, err=err)
    text = out.getvalue() + err.getvalue()
    for secret in (raw, raw1):
        assert secret.hex() not in text and base64.b64encode(secret).decode() not in text
    assert "public_key=" in text


def test_show_absent_key(env: Env) -> None:
    tool, _, _ = env
    tool.generate("K1", "a1")
    with refuses("key_absent"):
        tool.show("K2")


# -- pin-file --------------------------------------------------


def test_pin_file_requires_and_matches_the_out_of_band_fingerprint(env: Env) -> None:
    tool, _, layout = env
    info = tool.generate("K1", "a1")
    with refuses("fingerprint_missing"):
        tool.pin_file("K1", "broker", None)
    for wrong in ("0" * 64, info.key_id.upper(), info.key_id[:-1], "zz"):
        with refuses("fingerprint_mismatch"):
            tool.pin_file("K1", "broker", wrong)
    assert not (layout.pins / "broker").exists()
    path = tool.pin_file("K1", "broker", info.key_id)
    doc = json.loads(path.read_text())
    assert doc["key_id"] == info.key_id and doc["domains"] == list(KEY_DOMAINS["K1"])
    assert mode_of(path) == 0o644 and mode_of(path.parent) == 0o755
    assert tool.pin_file("K1", "broker", info.key_id) == path  # same key: no change


def test_pin_file_with_a_different_key_needs_revocation(env: Env) -> None:
    tool, _, _ = env
    a = tool.generate("K1", "a1")
    pin = tool.pin_file("K1", "broker", a.key_id)
    doc = json.loads(pin.read_text())
    doc["key_id"] = "1" * 64  # some other key already pinned under this name
    pin.write_text(json.dumps(doc))
    with refuses("pin_exists"):
        tool.pin_file("K1", "broker", a.key_id)


def test_pending_key_is_pinned_beside_the_current_pin(env: Env) -> None:
    tool, _, layout = env
    a = tool.generate("K1", "a1")
    tool.pin_file("K1", "broker", a.key_id)
    new = tool.rotate("K1")
    with refuses("fingerprint_mismatch"):
        tool.pin_file("K1", "broker", new.key_id)
    p = tool.pin_file("K1", "broker", new.key_id, pending=True)
    assert p.name == "K1.next.pub.json" and (layout.pins / "broker" / "K1.pub.json").exists()
    assert tool.check() == []


def test_pin_domains_subset_and_unspecified(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    tool, _, _ = env
    k3 = tool.generate("K3", "a1")
    fwd = ["cybersentinel.reaper-forwarder-authz.v1", "cybersentinel.reaper-intent-snapshot.v1"]
    p = tool.pin_file("K3", "forwarder", k3.key_id, domains=fwd)
    assert json.loads(p.read_text())["domains"] == sorted(fwd)
    with refuses("bad_args"):
        tool.pin_file("K3", "other", k3.key_id, domains=["cybersentinel.creation-broker.v1"])
    k4 = tool.generate("K4", "a1")
    assert json.loads(tool.pin_file("K4", "broker", k4.key_id).read_text())["domains"] == [
        "cybersentinel.phase-ack.v1"
    ]
    monkeypatch.setitem(KEY_DOMAINS, "K4", ())  # a key with no specified domain cannot be pinned
    with refuses("domains_unspecified"):
        tool.pin_file("K4", "other", k4.key_id)


def test_bad_verifier_name(env: Env) -> None:
    tool, _, _ = env
    k = tool.generate("K1", "a1")
    for name in ("../x", "A", "", "a/b", "x" * 40):
        with refuses("bad_args"):
            tool.pin_file("K1", name, k.key_id)


def test_revoked_key_is_never_pinned_again(env: Env) -> None:
    tool, _, _ = env
    k = tool.generate("K1", "a1")
    tool.revoke("K1")
    with refuses("key_revoked"):
        tool.pin_file("K1", "broker", k.key_id)


# -- rotate ------------------------------------------------------


def test_rotate_short_lived_key_creates_a_pending_key_beside_the_old(env: Env) -> None:
    tool, _, layout = env
    old = tool.generate("K1", "a1")
    new = tool.rotate("K1")
    assert new.key_id != old.key_id and new.pending
    assert tool.show("K1").key_id == old.key_id
    assert tool.show("K1", pending=True).key_id == new.key_id
    assert (layout.holder_dir("K1") / "K1.next.key").exists()
    with refuses("rotation_pending"):
        tool.rotate("K1")


def test_rotate_requires_an_existing_key(env: Env) -> None:
    tool, _, _ = env
    with refuses("key_absent"):
        tool.rotate("K1")


def test_rotate_k3_writes_a_statement_signed_by_the_old_key(env: Env) -> None:
    tool, _, layout = env
    old = tool.generate("K3", "a2")
    new = tool.rotate("K3")
    f = layout.keys / f"K3.rotation.{new.key_id}.json"
    signed = SignedRecord.model_validate_json(f.read_text())
    stmt = RecordVerifier(base64.b64decode(old.public_key), ROTATION_DOMAIN).verify(
        signed, KeyRotationStatement, "key_rotation"
    )
    assert stmt.old_key_id == old.key_id and stmt.new_key_id == new.key_id
    assert (layout.credentials / "K3.next.cred").exists()
    # a different key does not verify it
    other = tool.generate("K1", "a1")
    with pytest.raises(Exception):  # noqa: B017
        RecordVerifier(base64.b64decode(other.public_key), ROTATION_DOMAIN).verify(
            signed, KeyRotationStatement, "key_rotation"
        )


def test_rotate_k3_refuses_when_the_old_key_cannot_sign(env: Env) -> None:
    tool, host, layout = env
    tool.generate("K3", "a2")
    host.decrypt_fails = True
    with refuses("cannot_sign"):
        tool.rotate("K3")
    assert not (layout.credentials / "K3.next.cred").exists()
    assert not list(layout.keys.glob("K3.next*"))


# -- revoke ------------------------------------------------------


def test_revoke_records_and_removes_every_pin_of_the_key(env: Env) -> None:
    tool, _, layout = env
    k1 = tool.generate("K1", "a1")
    k2 = tool.generate("K2", "a1")
    tool.pin_file("K1", "broker", k1.key_id)
    tool.pin_file("K1", "backend", k1.key_id)
    tool.pin_file("K2", "backend", k2.key_id)
    removed = tool.revoke("K1")
    assert len(removed) == 2
    assert not (layout.pins / "broker" / "K1.pub.json").exists()
    assert (layout.pins / "backend" / "K2.pub.json").exists()
    events = [
        json.loads(line)["event"]
        for line in (layout.keys / "history.jsonl").read_text().splitlines()
    ]
    assert events[-1] == "signing_key_revoked"
    with refuses("already_revoked"):
        tool.revoke("K1")
    with refuses("key_absent"):
        tool.revoke("K4")


# -- history -----------------------------------------------------


def test_history_is_append_only_chained_and_holds_no_key_material(env: Env) -> None:
    tool, host, layout = env
    k = tool.generate("K3", "a2")
    tool.pin_file("K3", "reaper", k.key_id)
    tool.rotate("K3")
    hist = layout.keys / "history.jsonl"
    lines = hist.read_text().splitlines()
    assert [json.loads(x)["n"] for x in lines] == [1, 2, 3]
    assert mode_of(hist) == 0o644
    blob = hist.read_bytes()
    raw = host.encrypt_inputs[0]
    assert raw not in blob and base64.b64encode(raw) not in blob and raw.hex().encode() not in blob
    assert k.public_key.encode() not in blob  # key_id only; the public key lives in its own record
    assert {e for e, _ in host.audit_log} == {
        "signing_key_generated",
        "signing_key_pinned",
        "signing_key_rotated",
    }
    for _, fields in host.audit_log:
        assert raw.hex() not in json.dumps(fields)


# -- check -------------------------------------------------------


def healthy(tool: KeyTool) -> tuple[str, str]:
    a = tool.generate("K1", "a1")
    b = tool.generate("K3", "a2")
    tool.pin_file("K1", "broker", a.key_id)
    tool.pin_file("K3", "reaper", b.key_id)
    return a.key_id, b.key_id


def problems(tool: KeyTool) -> list[str]:
    return [f"{f.key}:{f.problem}" for f in tool.check()]


def test_check_passes_on_a_healthy_tree_and_empty_tree(env: Env) -> None:
    tool, _, _ = env
    assert tool.check() == []
    healthy(tool)
    assert tool.check() == []


def test_check_detects_a_stray_plaintext_key_for_an_a2_key(env: Env) -> None:
    tool, _, layout = env
    healthy(tool)
    d = layout.holder_dir("K3")
    d.mkdir(mode=0o700)
    (d / "K3.key").write_bytes(b"x" * 32)
    assert any("stray private-key file" in p for p in problems(tool))


def test_check_detects_missing_or_bad_credential(env: Env) -> None:
    tool, host, layout = env
    healthy(tool)
    host.decrypt_fails = True
    assert any("credential does not load" in p for p in problems(tool))
    host.decrypt_fails = False
    os.chmod(layout.credentials / "K3.cred", 0o644)
    assert any("K3" in p and "bad_mode" in p for p in problems(tool))
    os.chmod(layout.credentials / "K3.cred", 0o600)
    (layout.credentials / "K3.cred").unlink()
    assert any("credential is missing" in p for p in problems(tool))


def test_check_detects_a1_problems(env: Env) -> None:
    tool, _, layout = env
    healthy(tool)
    f = layout.holder_dir("K1") / "K1.key"
    os.chmod(f, 0o644)
    assert any("K1" in p and "bad_mode" in p for p in problems(tool))
    os.chmod(f, 0o600)
    f.write_bytes(b"\x01" * 32)
    assert any("does not match its public record" in p for p in problems(tool))
    f.unlink()
    assert any("key file is missing" in p for p in problems(tool))


def test_check_detects_wrong_owner_for_the_holder(env: Env) -> None:
    tool, host, _ = env
    healthy(tool)
    host.users["cybersentinel"] = (os.getuid() + 1, os.getgid())
    assert any("K1" in p and "unsafe_path" in p for p in problems(tool))


def test_check_detects_pin_tampering(env: Env) -> None:
    tool, _, layout = env
    healthy(tool)
    pin = layout.pins / "broker" / "K1.pub.json"
    good = pin.read_text()
    doc = json.loads(good)
    doc["key_id"] = "0" * 64
    pin.write_text(json.dumps(doc))
    assert any("not the hash" in p for p in problems(tool))
    doc = json.loads(good)
    other = tool.generate("K2", "a1")
    doc["public_key"] = other.public_key
    doc["key_id"] = other.key_id
    pin.write_text(json.dumps(doc))
    assert any("differs from the stored key" in p for p in problems(tool))
    pin.write_text(good)
    os.chmod(pin, 0o666)
    assert any("bad_mode" in p for p in problems(tool))
    os.chmod(pin, 0o644)
    (layout.pins / "broker" / "junk").write_text("x")
    assert any("unexpected file" in p for p in problems(tool))


def test_check_detects_a_revoked_key_still_pinned_or_installed(env: Env) -> None:
    tool, _, layout = env
    healthy(tool)
    pin = layout.pins / "broker" / "K1.pub.json"
    saved = pin.read_text()
    tool.revoke("K1")
    assert any("revoked key is not" not in p for p in problems(tool))
    assert any("revoked but still installed" in p for p in problems(tool))
    pin.write_text(saved)
    os.chmod(pin, 0o644)
    assert any("revoked key is pinned" in p for p in problems(tool))


def test_check_detects_history_tampering(env: Env) -> None:
    tool, _, layout = env
    healthy(tool)
    hist = layout.keys / "history.jsonl"
    lines = hist.read_text().splitlines()
    original = hist.read_text()
    hist.write_text("\n".join(lines[:1] + lines[2:]) + "\n")  # a gap
    assert any("sequence gap" in p for p in problems(tool))
    edited = json.loads(lines[0])
    edited["operator"] = "mallory"
    hist.write_text(
        "\n".join([json.dumps(edited, sort_keys=True, separators=(",", ":")), *lines[1:]]) + "\n"
    )
    assert any("chain broken" in p for p in problems(tool))
    extra = json.loads(lines[-1])
    extra["private"] = "x"
    hist.write_text("\n".join([*lines[:-1], json.dumps(extra)]) + "\n")
    assert any("unexpected fields" in p for p in problems(tool))
    hist.write_text(original + "not json\n")
    assert any("not JSON" in p for p in problems(tool))
    hist.write_text(original)
    os.chmod(hist, 0o666)
    assert any("history" in p and "bad_mode" in p for p in problems(tool))


def test_check_emits_an_audit_event_per_failure_without_material(env: Env) -> None:
    tool, host, layout = env
    healthy(tool)
    os.chmod(layout.keys / "K1.pub.json", 0o600)
    assert tool.check()
    events = [f for e, f in host.audit_log if e == "signing_key_check_failed"]
    assert events and all(set(f) == {"key", "problem"} for f in events)


# -- CLI ---------------------------------------------------------


def run(env: Env, *argv: str) -> tuple[int, str, str]:
    _, host, layout = env
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), host=host, layout=layout, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_cli_exit_codes_and_output(env: Env) -> None:
    _, host, _ = env
    code, out, _ = run(env, "generate", "--key", "K1", "--mode", "a1")
    assert code == 0 and "key_id=" in out
    kid = next(x.split("=")[1] for x in out.splitlines() if x.startswith("key_id="))
    assert run(env, "generate", "--key", "K1", "--mode", "a1")[0] == EXIT_CODES["key_exists"]
    assert (
        run(env, "pin-file", "--key", "K1", "--verifier", "broker")[0]
        == EXIT_CODES["fingerprint_missing"]
    )
    assert (
        run(env, "pin-file", "--key", "K1", "--verifier", "broker", "--fingerprint", "0" * 64)[0]
        == EXIT_CODES["fingerprint_mismatch"]
    )
    assert run(env, "pin-file", "--key", "K1", "--verifier", "broker", "--fingerprint", kid)[0] == 0
    assert run(env, "check")[0] == 0
    assert run(env, "bogus")[0] == EXIT_CODES["bad_args"]
    assert run(env, "generate", "--key", "K7")[0] == EXIT_CODES["bad_args"]
    host.euid = 5
    assert run(env, "check")[0] == EXIT_CODES["not_root"]


def test_cli_check_failure_exit_code(env: Env) -> None:
    tool, _, layout = env
    healthy(tool)
    os.chmod(layout.keys / "K1.pub.json", 0o600)
    code, _, err = run(env, "check")
    assert code == EXIT_CODES["check_failed"] and "FAIL" in err


def test_wrapper_script_is_executable_and_isolated() -> None:
    script = Path(__file__).resolve().parents[2] / "scripts" / "cybersentinel-keys"
    text = script.read_text()
    assert os.access(script, os.X_OK)
    assert "-I" in text and "set -eu" in text and "eval" not in text
