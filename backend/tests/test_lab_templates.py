"""deploy/lab templates stay loadable by the code they configure (never run on a host)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from app.creation_broker.config import load_config as load_broker
from app.forwarder.config import load_config as load_forwarder
from app.phase_switch.config import load_config as load_phase
from app.reaper_service.config import load_config as load_reaper

LAB = Path(__file__).resolve().parents[2] / "deploy" / "lab"


def staged(tmp_path: Path, name: str) -> Path:
    dst = tmp_path / name.removesuffix(".example")
    shutil.copy(LAB / "etc" / name, dst)
    os.chmod(dst, 0o644)
    return dst


def test_example_configs_load_with_the_real_loaders(tmp_path: Path) -> None:
    uid = os.getuid()
    fwd = load_forwarder(staged(tmp_path, "forwarder.json.example"), root_uid=uid)
    assert fwd.daemon_socket == Path("/run/user/999/docker.sock")
    ph = load_phase(staged(tmp_path, "phase-switch.json.example"), root_uid=uid)
    assert ph.core.max_relaxed_ns == 900 * 1_000_000_000 and ph.k4_credential == "K4"
    br = load_broker(staged(tmp_path, "creation-broker.json.example"), root_uid=uid)
    assert br.core.policy.real_enabled is False and br.core.policy.max_containers == 0
    assert br.core.deployment_fingerprint == "0" * 64
    assert br.k2.kind == "credential" and br.phase_socket == Path(
        "/run/cybersentinel/phase-switch.sock"
    )
    rp = load_reaper(staged(tmp_path, "reaper.json.example"), root_uid=uid)
    assert rp.k3_source == "credential" and rp.backend_uid != rp.broker_uid
    assert rp.forwarder_socket == Path("/run/cybersentinel/forwarder.sock")
    assert rp.staging_root == Path("/var/lib/cybersentinel-reaper-staging")


def test_reaper_units_give_each_peer_its_own_socket_and_least_privilege() -> None:
    s = units()["cybersentinel-reaper.service"]
    assert s["[Service]User"] == ["cybersentinel-reaper"]
    assert s["[Service]CapabilityBoundingSet"] == [""]
    assert s["[Service]RestrictAddressFamilies"] == ["AF_UNIX"]
    assert s["[Service]Type"] == ["notify"] and s["[Service]NoNewPrivileges"] == ["yes"]
    assert s["[Service]StateDirectory"] == ["cybersentinel-reaper cybersentinel-reaper-staging"]
    assert s["[Service]RuntimeDirectoryPreserve"] == ["yes"] and "[Service]ProcSubset" not in s
    assert any(v.startswith("K3:") for v in s["[Service]LoadCredentialEncrypted"])
    assert set(s["[Service]Sockets"][0].split()) == {
        "cybersentinel-reaper-backend.socket",
        "cybersentinel-reaper-broker.socket",
    }
    for role, owner in (("backend", "cybersentinel"), ("broker", "cybersentinel-creator")):
        sock = units()[f"cybersentinel-reaper-{role}.socket"]
        assert sock["[Socket]FileDescriptorName"] == [role]
        assert sock["[Socket]SocketMode"] == ["0600"] and sock["[Socket]SocketUser"] == [owner]
        assert sock["[Socket]ListenStream"] == [f"/run/cybersentinel/reaper-{role}.sock"]


def test_creation_broker_unit_is_least_privilege_and_waits_for_the_gate() -> None:
    s = units()["cybersentinel-creation-broker.service"]
    assert s["[Service]User"] == ["cybersentinel-creator"]
    assert s["[Service]CapabilityBoundingSet"] == [""]
    assert s["[Service]RestrictAddressFamilies"] == ["AF_UNIX"]
    assert s["[Service]Type"] == ["notify"] and s["[Service]NoNewPrivileges"] == ["yes"]
    assert s["[Service]ProtectHome"] == ["read-only"] and "[Service]ProcSubset" not in s
    assert any(v.startswith("K2:") for v in s["[Service]LoadCredentialEncrypted"])
    assert "cybersentinel-phase-switch.socket" in s["[Unit]After"][0]
    sock = units()["cybersentinel-creation-broker.socket"]
    assert sock["[Socket]SocketMode"] == ["0600"] and sock["[Socket]SocketUser"] == [
        "cybersentinel"
    ]


def units() -> dict[str, dict[str, list[str]]]:
    out: dict[str, dict[str, list[str]]] = {}
    for f in sorted((LAB / "units").iterdir()):
        sec: dict[str, list[str]] = {}
        cur = ""
        for raw in f.read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                cur = line
                continue
            k, _, v = line.partition("=")
            sec.setdefault(f"{cur}{k}", []).append(v)
        out[f.name] = sec
    return out


def test_every_unit_states_its_verification_status() -> None:
    for f in (LAB / "units").iterdir():
        assert f.read_text().startswith(("# UNTESTED TEMPLATE", "# Run under systemd once"))


def test_forwarder_unit_is_least_privilege() -> None:
    s = units()["cybersentinel-forwarder.service"]
    assert s["[Service]User"] == ["cybersentinel-forwarder"]
    assert s["[Service]CapabilityBoundingSet"] == [""]
    assert s["[Service]RestrictAddressFamilies"] == ["AF_UNIX"]
    assert s["[Service]NoNewPrivileges"] == ["yes"] and "[Service]ProcSubset" not in s
    sock = units()["cybersentinel-forwarder.socket"]
    assert sock["[Socket]SocketMode"] == ["0600"] and sock["[Socket]SocketUser"] == [
        "cybersentinel-reaper"
    ]


def test_phase_switch_unit_fails_closed_and_orders_before_the_runtime() -> None:
    s = units()["cybersentinel-phase-switch.service"]
    assert s["[Service]CapabilityBoundingSet"] == ["CAP_NET_ADMIN"]
    assert s["[Service]RestrictAddressFamilies"] == ["AF_UNIX AF_NETLINK"]
    assert s["[Unit]Before"] == ["user@999.service"]
    assert s["[Service]Type"] == ["notify"]  # READY only after deny-all is read back
    assert any("--deny-all-and-exit" in v for v in s["[Service]ExecStopPost"])
    assert s["[Service]Restart"] == ["always"]
    assert units()["cybersentinel-phase-switch.socket"]["[Socket]SocketUser"] == [
        "cybersentinel-creator"
    ]


def test_no_unit_uses_a_shell_or_a_world_writable_mode() -> None:
    for name, sec in units().items():
        for key, vals in sec.items():
            for v in vals:
                assert "/bin/sh" not in v and "bash -c" not in v, name
                if key.endswith("SocketMode"):
                    assert v == "0600", name


def test_install_script_dry_runs_by_default_and_refuses_apply_without_root() -> None:
    script = LAB / "install.sh"
    text = script.read_text()
    assert os.access(script, os.X_OK) and "set -eu" in text and "eval " not in text
    if os.getuid() != 0:
        r = subprocess.run(  # noqa: S603
            [str(script), "--apply"], capture_output=True, text=True, timeout=20, check=False
        )
        assert r.returncode == 3 and "needs root" in r.stderr
    bad = subprocess.run(  # noqa: S603
        [str(script), "--bogus"], capture_output=True, text=True, timeout=20, check=False
    )
    assert bad.returncode == 2


@pytest.mark.parametrize("name", ["apparmor-profiles.list.example"])
def test_profile_list_example_is_valid_for_cs_runc(tmp_path: Path, name: str) -> None:
    import importlib.machinery
    import importlib.util

    loader = importlib.machinery.SourceFileLoader("cs_runc", str(LAB / "cs-runc" / "cs-runc"))
    spec = importlib.util.spec_from_loader("cs_runc", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    setattr(mod, "ROOT_UID", os.getuid())  # noqa: B010
    setattr(mod, "initial_userns", lambda: True)  # noqa: B010
    f = tmp_path / "list"
    shutil.copy(LAB / "etc" / name, f)
    os.chmod(f, 0o644)
    assert "cs-tool-v1" in mod.load_profiles(str(f))


def test_the_reaper_runtime_dir_is_created_before_the_rootless_daemon_can_start() -> None:
    tmpfiles = (LAB / "etc" / "cybersentinel-reaper-runtime.tmpfiles.conf").read_text()
    (line,) = [ln for ln in tmpfiles.splitlines() if ln and not ln.startswith("#")]
    assert line.split() == [
        "d",
        "/run/cybersentinel-reaper",
        "0700",
        "cybersentinel-reaper",
        "cybersentinel-reaper",
        "-",
    ]
    reaper = (LAB / "units" / "cybersentinel-reaper.service").read_text()
    assert "RuntimeDirectory=cybersentinel-reaper\n" in reaper
    assert "RuntimeDirectoryMode=0700" in reaper and "RuntimeDirectoryPreserve=yes" in reaper
    drop = (LAB / "dropins" / "user@999.service.d" / "10-cybersentinel-reaper-dir.conf").read_text()
    body = [ln for ln in drop.splitlines() if ln and not ln.startswith("#")]
    assert body == [
        "[Unit]", "After=systemd-tmpfiles-setup.service", "Wants=systemd-tmpfiles-setup.service",
    ]  # fmt: skip


def test_install_script_installs_the_profile_and_ordering_files_without_overwriting() -> None:
    text = (LAB / "install.sh").read_text()
    for needle in (
        "/etc/apparmor.d/cs-tool-v1",
        "/etc/tmpfiles.d/cybersentinel-reaper-runtime.conf",
        "/etc/systemd/system/user@999.service.d/10-cybersentinel-reaper-dir.conf",
    ):
        (line,) = [ln for ln in text.splitlines() if ln.startswith("put ") and needle in ln]
        assert line.startswith("put 0644 ")  # put() never overwrites
    assert "apparmor_parser" in text and "run apparmor_parser" not in text  # told, never run
    source = LAB.parents[1] / "execution" / "policies" / "apparmor" / "cs-tool-v1"
    assert source.is_file()
    assert (
        LAB / ".." / ".." / "execution" / "policies" / "apparmor" / "cs-tool-v1"
    ).resolve() == source
