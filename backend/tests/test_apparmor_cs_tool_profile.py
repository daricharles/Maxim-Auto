"""Host-free checks of the reviewed ``cs-tool-v1`` AppArmor template.

Nothing is loaded into a kernel and ``apparmor_parser`` is not run: these tests only read the text.
They pin the mount paths to the broker's code, and refuse shell, scratch-write and wide-output
grants. Whether the profile parses and confines on a host is for a live session to show.
"""

# ruff: noqa: S108
from __future__ import annotations

import re
from pathlib import Path

from app.services.real_launch.builder import OUTPUT_HANDLE

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / "execution" / "policies" / "apparmor" / "cs-tool-v1"
BUILD = ROOT / "backend" / "app" / "creation_broker" / "build.py"


def rules() -> list[str]:
    """Rule lines with comments removed, trailing commas stripped, whitespace normalized."""
    out = []
    for raw in PROFILE.read_text().splitlines():
        line = raw.split("#", 1)[0].strip() if not raw.lstrip().startswith("#include") else ""
        if line and line not in ("}",) and not line.startswith("profile "):
            out.append(" ".join(line.rstrip(",").split()))
    return out


def granted(prefix: str) -> list[str]:
    return [r for r in rules() if r.split()[0] not in ("deny", "audit") and prefix in r]


def test_the_profile_is_named_for_the_annotation_and_the_approved_list() -> None:
    text = PROFILE.read_text()
    assert re.search(
        r"^profile cs-tool-v1 flags=\(attach_disconnected,mediate_deleted\) \{$", text, re.M
    )
    assert text.startswith("#include <tunables/global>")
    approved = ROOT / "deploy" / "lab" / "etc" / "apparmor-profiles.list.example"
    assert "cs-tool-v1" in approved.read_text().split()


def test_mount_paths_follow_the_brokers_target_format_and_the_output_handle() -> None:
    assert 'f"/mnt/{m.handle}"' in BUILD.read_text()
    assert OUTPUT_HANDLE == "output"
    text = PROFILE.read_text()
    assert f"/mnt/{OUTPUT_HANDLE}/*" in text
    assert "/mnt/runtime/egress.sock rw," in text and "/mnt/runtime/egress.auth r," in text
    # Session E measured `/mnt/runtime`; the old guesses must be gone.
    assert not re.search(r"/out\b", text) and "/run/cs-entry" not in text


def test_runtime_mount_is_not_listable_and_only_the_socket_is_writable() -> None:
    runtime = [r for r in rules() if "/mnt/runtime" in r]
    assert sorted(runtime) == [
        "/mnt/runtime/egress.auth r",
        "/mnt/runtime/egress.sock rw",
        "/mnt/runtime/llm.auth r",
        "/mnt/runtime/llm.sock rw",
    ]


def test_output_is_flat_owner_only_without_hard_links_or_delete_rules() -> None:
    out = [r for r in rules() if "/mnt/output" in r]
    assert "owner /mnt/output/* rwk" in out
    assert "audit deny /mnt/output/*/* rwxl" in out
    assert not any("**" in r for r in out)
    assert not any(re.search(r"\sr?w?[a-z]*l[a-z]*$", r) and r.startswith("owner") for r in out)
    assert not any(r.endswith(" d") or " d," in r for r in rules())
    assert all("/mnt/output" not in r or r.startswith(("owner", "audit deny")) for r in out)


def test_only_the_wrapper_and_the_tool_may_execute_and_shells_are_denied_with_audit() -> None:
    execs = [
        r
        for r in rules()
        if re.search(r"\s[a-z]*[ipc]?x[a-z]*$", r) and not r.startswith(("deny", "audit"))
    ]
    assert sorted(execs) == [
        "/usr/local/bin/cs-http-probe ixr",
        "/usr/local/bin/cs-umask-exec ixr",
        "/usr/local/bin/nuclei ixr",
    ]
    for shell in (
        "/bin/sh",
        "/bin/bash",
        "/bin/dash",
        "/usr/bin/sh",
        "/usr/bin/bash",
        "/usr/bin/dash",
    ):
        assert f"audit deny {shell} x" in rules()
    assert not any(
        re.search(r"\bsh\b|\bbash\b|\bdash\b", r) and not r.startswith("audit deny")
        for r in rules()
    )


def test_scratch_writes_stay_denied_with_audit() -> None:
    assert "audit deny /tmp/** w" in rules() and "audit deny /var/tmp/** w" in rules()
    assert not any(r.split()[0] in ("/tmp/**", "/var/tmp/**", "/tmp", "/var/tmp") for r in rules())


def test_no_grant_is_writable_outside_the_output_and_runtime_socket() -> None:
    writable = [
        r
        for r in rules()
        if not r.startswith(("deny", "audit"))
        and r.split()[0].startswith(("/", "owner"))
        and re.search(r"\s(?:\w*[wa]\w*)$", r)
    ]
    assert sorted(writable) == [
        "/dev/null rw",
        "/mnt/runtime/egress.sock rw",
        "/mnt/runtime/llm.sock rw",
        "/run/cybersentinel-reaper/*/egress.sock rw",
        "/run/cybersentinel-reaper/*/llm.sock rw",
        "owner /mnt/output/* rwk",
    ]


def test_capabilities_mounts_ptrace_and_raw_sockets_are_denied_and_egress_is_not_claimed() -> None:
    text = PROFILE.read_text()
    for required in (
        "deny capability,",
        "deny mount,",
        "deny ptrace,",
        "deny network raw,",
        "deny network packet,",
    ):
        assert required in text
    assert "NOT THE EGRESS BOUNDARY" in text
    assert not re.search(r"^\s*(?:allow\s+)?(?:unconfined|capability\s)", text, re.M)


def test_the_socket_rule_names_the_host_path_the_server_binds() -> None:
    # connect() is mediated by the path the backend bound (under the reaper's runtime root), not by
    # the container's /mnt/runtime view (Session F). The root comes from the lab reaper config.
    example = (ROOT / "deploy" / "lab" / "etc" / "reaper.json.example").read_text()
    assert '"runtime_root": "/run/cybersentinel-reaper"' in example
    assert "/run/cybersentinel-reaper/*/egress.sock rw" in rules()
    assert "/run/cybersentinel-reaper/*/llm.sock rw" in rules()
    assert "/run/cybersentinel-reaper/*/*.sock rw" not in rules()  # names, not a wildcard
    assert not any(r.startswith("/run/cybersentinel-reaper") and "**" in r for r in rules())


# -- the four runtime entries and the broker's closed table (ADR-020 section 24.2) ----------------

RUNTIME = "/mnt/runtime"
HOST_RUNTIME = "/run/cybersentinel-reaper/*"


def _runtime_grants() -> dict[str, str]:
    """Path -> permission for every allow rule under the runtime mount or the reaper's root."""
    out: dict[str, str] = {}
    for rule in granted("runtime") + granted("cybersentinel-reaper"):
        path, perm = rule.rsplit(" ", 1)
        assert path not in out, f"duplicate rule for {path}"
        out[path] = perm
    return out


def test_the_profile_allows_exactly_the_four_entries_with_the_right_permission() -> None:
    from app.creation_broker.policy import RUNTIME_ENTRY_KINDS

    expected: dict[str, str] = {}
    for name, kind in RUNTIME_ENTRY_KINDS.items():
        perm = "rw" if kind == "socket" else "r"  # a socket is connected to; a file is read
        expected[f"{RUNTIME}/{name}"] = perm
        if kind == "socket":  # connect() is mediated by the host path the server bound
            expected[f"{HOST_RUNTIME}/{name}"] = perm
    assert _runtime_grants() == expected


def test_no_other_name_under_the_runtime_mount_is_granted_and_nothing_is_a_wildcard() -> None:
    from app.creation_broker.policy import RUNTIME_ENTRY_KINDS

    for path in _runtime_grants():
        name = path.rsplit("/", 1)[1]
        assert name in RUNTIME_ENTRY_KINDS, path
        assert not re.search(r"[*?\[\]{}]", name), path  # the only wildcard is the execution id
    for other in ("token.txt", "egress.sock.bak", "llm.auth.new", "agent.sock", "x.sock"):
        assert f"{RUNTIME}/{other}" not in _runtime_grants()
    # nothing under the runtime mount is denied by omission only: no write on a file entry
    assert all(perm == "r" for path, perm in _runtime_grants().items() if path.endswith(".auth"))


def test_llm_entries_mirror_the_egress_entries_rule_for_rule() -> None:
    grants = _runtime_grants()
    for suffix in (".sock", ".auth"):
        for base in (RUNTIME, HOST_RUNTIME):
            egress = grants.get(f"{base}/egress{suffix}")
            llm = grants.get(f"{base}/llm{suffix}")
            assert egress == llm, (base, suffix, egress, llm)


def test_the_llm_entries_cannot_be_widened_by_deny_free_rules_elsewhere() -> None:
    # every rule that mentions an entry name is one of the explicit ones above
    for rule in rules():
        if "llm." in rule or "egress." in rule:
            path = rule.split()[-2] if rule.startswith(("deny", "audit")) else rule.split()[0]
            assert path.startswith((RUNTIME, HOST_RUNTIME)), rule
