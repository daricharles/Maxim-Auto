"""The cs-runc wrapper (ADR-018 attach mechanism C-2): refusals, atomic rewrite, JSON log reporting.

The script is a standalone, standard-library file under ``deploy/lab/cs-runc``; it is loaded by path
here. No runc, Docker or AppArmor is involved: ``execv`` is replaced by a recorder.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "deploy" / "lab" / "cs-runc" / "cs-runc"
ANN = "io.cybersentinel.apparmor-profile"


def SECCOMP(default: str = "SCMP_ACT_ERRNO") -> dict[str, Any]:
    """A daemon-shaped profile: default deny, an allow list that includes the directory calls."""
    return {
        "defaultAction": default,
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [
            {"names": ["read", "write", "mkdir", "openat", "mkdirat"], "action": "SCMP_ACT_ALLOW"},
            {"names": ["mkdirat"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0}]},
            {"names": ["clone"], "action": "SCMP_ACT_ALLOW"},
        ],
    }


def load() -> Any:
    loader = importlib.machinery.SourceFileLoader("cs_runc", str(SCRIPT))
    spec = importlib.util.spec_from_loader("cs_runc", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture
def cs() -> Any:
    mod = load()
    setattr(mod, "ROOT_UID", os.getuid())  # the test user stands in for root  # noqa: B010
    mod.initial_userns = lambda: True
    return mod


class Env:
    def __init__(self, tmp: Path, cs: Any) -> None:
        self.cs = cs
        self.bundle = tmp / "bundle"
        self.bundle.mkdir()
        self.runc = tmp / "runc"
        self.runc.write_text("#!/bin/sh\n")
        os.chmod(self.runc, 0o755)  # noqa: S103
        self.profiles = tmp / "profiles.list"
        self.profiles.write_text("# closed list\ncs-tool-v1\ncs-canary-v1\n\n")
        os.chmod(self.profiles, 0o644)
        self.execs: list[tuple[str, list[str]]] = []
        self.log = tmp / "log.json"

    def spec(self, **over: Any) -> dict[str, Any]:
        doc: dict[str, Any] = {
            "ociVersion": "1.2.0",
            "process": {"args": ["/bin/tool"], "user": {"uid": 65532}},
            "annotations": {ANN: "cs-tool-v1", "other": "x"},
            "linux": {"seccomp": SECCOMP()},
        }
        doc.update(over)
        return doc

    def write(self, doc: Any) -> None:
        (self.bundle / "config.json").write_text(json.dumps(doc))
        os.chmod(self.bundle / "config.json", 0o640)

    def run(self, *argv: str) -> int:
        return int(
            self.cs.main(
                list(argv),
                runc=str(self.runc),
                profile_list=str(self.profiles),
                execv=lambda p, a: self.execs.append((p, a)),
            )
        )

    def spec_now(self) -> dict[str, Any]:
        doc: dict[str, Any] = json.loads((self.bundle / "config.json").read_text())
        return doc


@pytest.fixture
def env(tmp_path: Path, cs: Any) -> Env:
    return Env(tmp_path, cs)


def create(env: Env, *extra: str) -> int:
    return env.run("--root", "/r", "create", "--bundle", str(env.bundle), *extra, "cid")


# -- the attach -------------------------------------------------------------------------


def test_attach_sets_the_profile_and_execs_runc_with_the_original_args(env: Env) -> None:
    env.write(env.spec())
    assert create(env, "--pid-file", "/p") == 0
    assert env.spec_now()["process"]["apparmorProfile"] == "cs-tool-v1"
    assert env.spec_now()["process"]["user"] == {"uid": 65532}  # nothing else changed
    ((path, args),) = env.execs
    assert path == str(env.runc)
    assert args == [
        str(env.runc), "--root", "/r", "create", "--bundle", str(env.bundle),
        "--pid-file", "/p", "cid",
    ]  # fmt: skip


def test_a_preset_profile_is_overwritten_not_trusted(env: Env) -> None:
    doc = env.spec()
    doc["process"]["apparmorProfile"] = "unconfined"
    env.write(doc)
    assert create(env) == 0
    assert env.spec_now()["process"]["apparmorProfile"] == "cs-tool-v1"


def test_run_is_attached_too_and_the_file_mode_is_kept(env: Env) -> None:
    env.write(env.spec())
    os.chmod(env.bundle / "config.json", 0o600)
    assert env.run("run", "-b", str(env.bundle), "cid") == 0
    assert stat.S_IMODE(os.stat(env.bundle / "config.json").st_mode) == 0o600
    assert env.spec_now()["process"]["apparmorProfile"] == "cs-tool-v1"
    assert [p.name for p in env.bundle.iterdir()] == ["config.json"]  # no temp file left behind


@pytest.mark.parametrize(
    "args",
    [
        ["--bundle={b}", "cid"],
        ["-b={b}", "cid"],
        ["--no-pivot", "--console-socket", "/c", "-b", "{b}", "cid"],
        ["--bundle", "/nonexistent", "--bundle", "{b}", "cid"],  # the last one wins
    ],
)
def test_bundle_option_forms(env: Env, args: list[str]) -> None:
    env.write(env.spec())
    assert env.run("create", *[a.format(b=env.bundle) for a in args]) == 0
    assert "apparmorProfile" in env.spec_now()["process"]


def test_bundle_defaults_to_the_current_directory(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    env.write(env.spec())
    monkeypatch.chdir(env.bundle)
    assert env.run("create", "cid") == 0
    assert "apparmorProfile" in env.spec_now()["process"]


def test_a_value_that_looks_like_the_bundle_option_is_skipped(env: Env) -> None:
    env.write(env.spec())
    assert env.run("create", "--pid-file", "--bundle", "-b", str(env.bundle), "cid") == 0


# -- refusals ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("annotations", "code"),
    [
        ({}, "annotation_missing"),
        ({"other": "x"}, "annotation_missing"),
        ({ANN: "unconfined"}, "annotation_malformed"),
        ({ANN: "../unconfined"}, "annotation_malformed"),
        ({ANN: "cs-"}, "annotation_malformed"),
        ({ANN: "CS-TOOL-V1"}, "annotation_malformed"),
        ({ANN: "cs-" + "a" * 64}, "annotation_malformed"),
        ({ANN: "cs-tool-v1\n"}, "annotation_malformed"),
        ({ANN: "cs-tool-v1\nlevel=info msg=injected"}, "annotation_malformed"),
        ({ANN: ""}, "annotation_malformed"),
        ({ANN: 5}, "annotation_malformed"),
        ({ANN: None}, "annotation_malformed"),
        ({ANN: "cs-not-in-the-list"}, "profile_not_approved"),
    ],
)
def test_bad_annotations_are_refused_before_runc_runs(
    env: Env, annotations: dict[str, Any], code: str
) -> None:
    env.write(env.spec(annotations=annotations))
    before = (env.bundle / "config.json").read_bytes()
    rc = env.run(
        "--log", str(env.log), "--log-format", "json", "create", "-b", str(env.bundle), "c"
    )
    assert rc == 125 and env.execs == []
    assert (env.bundle / "config.json").read_bytes() == before  # nothing was written
    line = json.loads(env.log.read_text().splitlines()[-1])
    assert line["level"] == "error" and line["msg"] == f"cs-runc refused: {code}"
    assert "injected" not in env.log.read_text() and "unconfined" not in env.log.read_text()


@pytest.mark.parametrize(
    "doc", [[], "x", None, {"annotations": {ANN: "cs-tool-v1"}}, {"annotations": [], "process": {}}]
)
def test_malformed_specs_are_refused(env: Env, doc: Any) -> None:
    env.write(doc)
    assert create(env) == 125 and env.execs == []


def test_missing_unreadable_or_symlinked_spec_is_refused(env: Env, tmp_path: Path) -> None:
    assert create(env) == 125  # no config.json
    (tmp_path / "real.json").write_text(json.dumps(env.spec()))
    (env.bundle / "config.json").symlink_to(tmp_path / "real.json")
    assert create(env) == 125  # never follows a link
    assert env.execs == []


def test_oversized_and_non_json_specs_are_refused(env: Env) -> None:
    (env.bundle / "config.json").write_text("{not json")
    assert create(env) == 125
    (env.bundle / "config.json").write_bytes(b" " * (8 * 1024 * 1024 + 2))
    assert create(env) == 125 and env.execs == []


def test_the_closed_list_must_exist_be_safe_and_be_valid(env: Env) -> None:
    env.write(env.spec())
    os.chmod(env.profiles, 0o666)  # noqa: S103
    assert create(env) == 125  # writable by others
    os.chmod(env.profiles, 0o644)
    env.profiles.write_text("cs-tool-v1\nunconfined\n")
    assert create(env) == 125  # an invalid name in the list poisons it
    env.profiles.unlink()
    assert create(env) == 125 and env.execs == []
    setattr(env.cs, "ROOT_UID", os.getuid() + 1)  # noqa: B010
    env.profiles.write_text("cs-tool-v1\n")
    os.chmod(env.profiles, 0o644)
    assert create(env) == 125 and env.execs == []


def test_an_unsafe_or_missing_runc_is_refused_even_for_passthrough(env: Env) -> None:
    env.write(env.spec())
    os.chmod(env.runc, 0o757)  # noqa: S103
    assert env.run("state", "cid") == 125
    assert create(env) == 125
    os.chmod(env.runc, 0o644)  # not executable
    assert env.run("state", "cid") == 125
    env.runc.unlink()
    assert env.run("state", "cid") == 125 and env.execs == []


def test_write_failure_is_a_refusal_and_leaves_no_temp_file(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    env.write(env.spec())

    def boom(*_a: object, **_k: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(env.cs.os, "replace", boom)
    assert create(env) == 125 and env.execs == []
    assert [p.name for p in env.bundle.iterdir()] == ["config.json"]
    assert "apparmorProfile" not in env.spec_now()["process"]


# -- everything else passes through -----------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["start", "cid"],
        ["kill", "cid", "KILL"],
        ["delete", "--force", "cid"],
        ["state", "cid"],
        ["exec", "cid", "true"],
        ["--version"],
        [],
        ["--log", "/l", "--log-format", "json", "--root=/r", "--rootless", "true", "list"],
    ],
)
def test_other_subcommands_run_untouched(env: Env, argv: list[str]) -> None:
    env.write(env.spec())
    before = (env.bundle / "config.json").read_bytes()
    assert env.run(*argv) == 0
    assert env.execs == [(str(env.runc), [str(env.runc), *argv])]
    assert (env.bundle / "config.json").read_bytes() == before


def test_global_options_do_not_hide_the_subcommand(env: Env) -> None:
    env.write(env.spec(annotations={}))
    for g in (
        ["--debug"],
        ["--systemd-cgroup"],
        ["--rootless=true"],
        ["--log=/x", "--log-format=json"],
    ):
        assert env.run(*g, "create", "-b", str(env.bundle), "c") == 125


# -- reporting --------------------------------------------------------------------------


def test_text_log_format_and_json_default_rules(env: Env) -> None:
    env.write(env.spec(annotations={}))
    assert env.run("--log", str(env.log), "create", "-b", str(env.bundle), "c") == 125
    assert (
        env.log.read_text().startswith('time="')
        and 'msg="cs-runc refused: annotation_missing"' in env.log.read_text()
    )
    env.log.unlink()
    assert (
        env.run("--log", str(env.log), "--log-format", "json", "create", "-b", str(env.bundle), "c")
        == 125
    )
    d = json.loads(env.log.read_text())
    assert set(d) == {"level", "msg", "time"} and d["time"].endswith("Z")


def test_the_log_is_appended_never_followed_and_may_be_absent(
    env: Env, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env.write(env.spec(annotations={}))
    env.log.write_text('{"level":"info","msg":"earlier"}\n')
    env.run("--log", str(env.log), "--log-format", "json", "create", "-b", str(env.bundle), "c")
    assert len(env.log.read_text().splitlines()) == 2
    target = tmp_path / "target"
    target.write_text("keep")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert env.run("--log", str(link), "create", "-b", str(env.bundle), "c") == 125
    assert target.read_text() == "keep"  # a symlinked log path is not written through
    assert env.run("create", "-b", str(env.bundle), "c") == 125  # no --log: stderr only
    assert env.run("--log", "/nonexistent/dir/log", "create", "-b", str(env.bundle), "c") == 125
    assert "cs-runc: refused: annotation_missing" in capsys.readouterr().err


def test_reports_never_contain_bundle_content(env: Env) -> None:
    secret = "SUPERSECRET-" + "x" * 20
    env.write(env.spec(annotations={ANN: secret}))
    env.run("--log", str(env.log), "--log-format", "json", "create", "-b", str(env.bundle), "c")
    assert secret not in env.log.read_text()
    assert str(env.bundle) not in env.log.read_text()


# -- the real script, as a process ------------------------------------------------------


def test_script_runs_standalone_in_isolated_mode_and_refuses(tmp_path: Path) -> None:
    bundle = tmp_path / "b"
    bundle.mkdir()
    log = tmp_path / "log.json"
    r = subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(SCRIPT), "--log", str(log), "--log-format", "json",
         "create", "--bundle", str(bundle), "cid"],
        capture_output=True, text=True, timeout=20, check=False,
    )  # fmt: skip
    assert r.returncode == 125
    assert "cs-runc: refused:" in r.stderr
    # the closed list does not exist on this machine, so the reason is that, and it is reported
    assert json.loads(log.read_text())["msg"] == "cs-runc refused: profile_list_unavailable"


def test_script_has_a_safe_header_and_only_stdlib_imports() -> None:
    text = SCRIPT.read_text()
    assert text.startswith("#!/usr/bin/python3 -I\n")
    assert os.access(SCRIPT, os.X_OK)
    imports = {
        ln.split()[1].split(".")[0]
        for ln in text.splitlines()
        if ln.startswith(("import ", "from "))
    }
    assert imports <= {"__future__", "json", "os", "re", "stat", "sys", "time", "collections"}
    assert "shell=True" not in text and "os.system" not in text and "subprocess" not in text


# -- rootless: host root is unmapped and shows up as the overflow uid ----------------------------


def test_in_a_user_namespace_only_the_overflow_uid_owns_trusted_files(env: Env) -> None:
    cs = env.cs
    cs.initial_userns = lambda: False
    env.write(env.spec())
    cs.overflow_uid = lambda: os.getuid() + 1  # files here are owned by us, i.e. by a mapped uid
    assert create(env) == 125 and env.execs == []  # the daemon account's own files are not trusted
    cs.overflow_uid = lambda: os.getuid()  # now they look like host-root files (unmapped owner)
    assert create(env) == 0


def test_in_a_user_namespace_uid_zero_is_not_trusted(env: Env) -> None:
    cs = env.cs
    cs.initial_userns = lambda: False
    cs.overflow_uid = lambda: 65534
    setattr(cs, "ROOT_UID", os.getuid())  # noqa: B010  # "uid 0 in the namespace" is the account
    assert cs.owner_trusted(os.getuid()) is False
    assert cs.owner_trusted(65534) is True


def test_namespace_probes_fall_back_safely(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    cs = load()
    real_open = open

    def broken(path: str, *a: Any, **k: Any) -> Any:
        if str(path).startswith("/proc/"):
            raise OSError
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", broken)
    assert cs.initial_userns() is False  # unknown means "not the host namespace"
    assert cs.overflow_uid() == 65534


# -- no directory creation inside the container (ADR-020 §22.3) -------------------------------


def _allowed(spec: dict[str, Any]) -> set[str]:
    return {
        n
        for r in spec["linux"]["seccomp"]["syscalls"]
        if r["action"] == "SCMP_ACT_ALLOW"
        for n in r["names"]
    }


def test_mkdir_and_mkdirat_are_removed_from_the_allow_list_and_the_rest_is_kept(env: Env) -> None:
    env.write(env.spec())
    assert create(env) == 0
    spec = env.spec_now()
    assert _allowed(spec) == {"read", "write", "openat", "clone"}
    assert spec["linux"]["seccomp"]["defaultAction"] == "SCMP_ACT_ERRNO"
    assert spec["linux"]["seccomp"]["architectures"] == ["SCMP_ARCH_X86_64"]
    # a rule that named only the denied calls is gone, not left empty
    assert all(r["names"] for r in spec["linux"]["seccomp"]["syscalls"])


def test_an_allow_by_default_profile_gets_an_explicit_deny_rule(env: Env) -> None:
    doc = env.spec()
    doc["linux"]["seccomp"] = SECCOMP("SCMP_ACT_ALLOW")
    env.write(doc)
    assert create(env) == 0
    last = env.spec_now()["linux"]["seccomp"]["syscalls"][-1]
    assert last == {"names": ["mkdir", "mkdirat"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}
    assert not {"mkdir", "mkdirat"} & _allowed(env.spec_now())


@pytest.mark.parametrize("action", ["SCMP_ACT_NOTIFY", "SCMP_ACT_LOG", "SCMP_ACT_TRACE"])
def test_a_non_denying_default_action_is_never_trusted(env: Env, action: str) -> None:
    doc = env.spec()
    doc["linux"]["seccomp"] = SECCOMP(action)
    env.write(doc)
    assert create(env) == 0
    assert env.spec_now()["linux"]["seccomp"]["syscalls"][-1]["action"] == "SCMP_ACT_ERRNO"


@pytest.mark.parametrize("linux", [None, {}, {"seccomp": None}, {"seccomp": []}])
def test_a_bundle_without_a_seccomp_profile_is_refused(env: Env, linux: Any) -> None:
    doc = env.spec()
    if linux is None:
        del doc["linux"]
    else:
        doc["linux"] = linux
    env.write(doc)
    assert create(env) == env.cs.REFUSAL_EXIT
    assert env.execs == []


@pytest.mark.parametrize(
    "seccomp",
    [
        {"syscalls": []},  # no default action
        {"defaultAction": 5, "syscalls": []},
        {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": {}},
        {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": ["x"]},
        {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": "mkdir"}]},
    ],
)
def test_a_malformed_seccomp_profile_is_refused(env: Env, seccomp: dict[str, Any]) -> None:
    doc = env.spec()
    doc["linux"]["seccomp"] = seccomp
    env.write(doc)
    assert create(env) == env.cs.REFUSAL_EXIT
    assert env.execs == []


def test_a_profile_with_no_rules_and_a_deny_default_already_denies_mkdir(env: Env) -> None:
    doc = env.spec()
    doc["linux"]["seccomp"] = {"defaultAction": "SCMP_ACT_ERRNO"}
    env.write(doc)
    assert create(env) == 0
    assert env.spec_now()["linux"]["seccomp"]["syscalls"] == []
