"""Harvest-then-cleanup in the pipeline, and the production dependency factory (all host-free)."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.transport import TransportMode
from app.creation_broker.signing import DOMAIN, RecordSigner, key_id
from app.domain.controls_manifest import REAL_REQUIRED_CONTROLS
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.factory import (
    FencedLaunchService,
    KeySource,
    RealLaunchConfig,
    RealLaunchConfigError,
    build_real_launch_service,
    load_k1,
)
from app.services.real_launch.harvest import HarvestError, HarvestResult
from app.services.real_launch.pipeline import PipelineClock, RealLaunchPipeline
from app.services.real_launch.reaper_client import ReaperReply

# -- finish --------------------------------------------------------------------------------------


class Runtime:
    def __init__(
        self,
        log: list[str],
        *,
        reply: ReaperReply | None = None,
        down: bool = False,
        revoke_reply: ReaperReply | None = None,
    ) -> None:
        self.log, self.reply, self.down = log, reply or ReaperReply(True, None), down
        self.revoke_reply = revoke_reply or ReaperReply(True, None)

    async def credentials_revoked(self, execution_id: str) -> ReaperReply:
        self.log.append(f"revoked:{execution_id}")
        if self.down:
            raise ClientUnavailable("down")
        return self.revoke_reply

    async def execution_finished(self, execution_id: str) -> ReaperReply:
        self.log.append(f"cleanup:{execution_id}")
        if self.down:
            raise ClientUnavailable("down")
        return self.reply


def pipeline(
    log: list[str], *, source: object | None = object(), harvester: Any = None, **rt: Any
) -> RealLaunchPipeline:
    def boom(*_: Any) -> Any:
        raise AssertionError("not used by finish")

    def harvest(src: Any, eid: str, dest: Path) -> HarvestResult:
        log.append(f"harvest:{eid}")
        return HarvestResult(dest, (("a.json", 1, "0" * 64),), ())

    return RealLaunchPipeline(
        assess_prelaunch=boom,
        runtime=Runtime(log, **rt),  # type: ignore[arg-type]
        signer=RecordSigner.generate(),
        receipt_verifier=boom,  # type: ignore[arg-type]
        fence_facts=boom,
        clock=PipelineClock(lambda: 0, lambda: 0),
        harvest_source=source,  # type: ignore[arg-type]
        harvester=harvester or harvest,
    )


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_harvest_runs_before_the_cleanup_request(tmp_path: Path) -> None:
    log: list[str] = []
    out = run(pipeline(log).finish("e1", scan_stopped=True, destination=tmp_path / "out"))
    assert log == ["harvest:e1", "revoked:e1", "cleanup:e1"]
    assert out.harvested and out.cleanup_requested and out.reasons == () and out.harvest is not None


def test_nothing_happens_while_the_scan_is_not_known_to_be_stopped(tmp_path: Path) -> None:
    log: list[str] = []
    out = run(pipeline(log).finish("e1", scan_stopped=False, destination=tmp_path / "out"))
    assert log == [] and not out.harvested and not out.cleanup_requested
    assert out.reasons == ("scan_not_stopped",)


@pytest.mark.parametrize(
    ("exc", "reason"),
    [
        (HarvestError("destination_exists"), "harvest_destination_exists"),
        (HarvestError("file_changed"), "harvest_file_changed"),
        (RuntimeError("boom"), "harvest_error"),
    ],
)
def test_a_harvest_failure_is_reported_and_cleanup_is_still_requested(
    tmp_path: Path, exc: Exception, reason: str
) -> None:
    log: list[str] = []

    def failing(*_: Any) -> HarvestResult:
        log.append("harvest")
        raise exc

    out = run(
        pipeline(log, harvester=failing).finish("e1", scan_stopped=True, destination=tmp_path / "o")
    )
    assert log == ["harvest", "revoked:e1", "cleanup:e1"]
    assert not out.harvested and out.cleanup_requested and out.reasons == (reason,)


def test_no_destination_means_cleanup_only_and_no_source_is_reported(tmp_path: Path) -> None:
    log: list[str] = []
    out = run(pipeline(log).finish("e1", scan_stopped=True, destination=None))
    assert log == ["revoked:e1", "cleanup:e1"] and out.cleanup_requested and out.reasons == ()
    log2: list[str] = []
    out = run(
        pipeline(log2, source=None).finish("e1", scan_stopped=True, destination=tmp_path / "o")
    )
    assert log2 == ["revoked:e1", "cleanup:e1"] and out.reasons == ("harvest_unavailable",)


def test_a_failed_or_refused_cleanup_is_reported_not_hidden(tmp_path: Path) -> None:
    out = run(pipeline([], down=True).finish("e1", scan_stopped=True, destination=tmp_path / "o"))
    assert out.harvested and not out.cleanup_requested
    assert out.reasons == ("credentials_revocation_failed", "cleanup_request_failed")
    out = run(
        pipeline([], reply=ReaperReply(False, "x")).finish(
            "e1", scan_stopped=True, destination=tmp_path / "o"
        )
    )
    assert not out.cleanup_requested and out.reasons == ("cleanup_request_refused",)


def test_cleanup_is_requested_even_if_the_harvest_is_cancelled(tmp_path: Path) -> None:
    log: list[str] = []

    def hang(*_: Any) -> HarvestResult:
        raise asyncio.CancelledError

    async def go() -> None:
        await pipeline(log, harvester=hang).finish(
            "e1", scan_stopped=True, destination=tmp_path / "o"
        )

    with pytest.raises(asyncio.CancelledError):
        run(go())
    assert log == ["revoked:e1", "cleanup:e1"]


# -- the factory ---------------------------------------------------------------------------------


def write_key(path: Path, mode: int = 0o600, raw: bytes | None = None) -> Path:
    raw = raw if raw is not None else Ed25519PrivateKey.generate().private_bytes_raw()
    path.write_bytes(raw)
    path.chmod(mode)
    return path


def test_k1_loading_is_strict(tmp_path: Path) -> None:
    key = write_key(tmp_path / "k1")
    assert isinstance(load_k1(KeySource("file", str(key))), Ed25519PrivateKey)
    with pytest.raises(RealLaunchConfigError, match="mode 0600"):
        load_k1(KeySource("file", str(write_key(tmp_path / "k1b", 0o640))))
    with pytest.raises(RealLaunchConfigError, match="32-byte"):
        load_k1(KeySource("file", str(write_key(tmp_path / "k1c", raw=b"short"))))
    with pytest.raises(RealLaunchConfigError, match="missing"):
        load_k1(KeySource("file", str(tmp_path / "nope")))
    link = tmp_path / "link"
    link.symlink_to(key)
    with pytest.raises(RealLaunchConfigError, match="missing"):  # O_NOFOLLOW
        load_k1(KeySource("file", str(link)))
    with pytest.raises(RealLaunchConfigError, match="credential directory"):
        load_k1(KeySource("credential", "k1"), env={})
    cred = tmp_path / "cred"
    cred.mkdir()
    write_key(cred / "k1", 0o400)  # a systemd credential is not owner-mode checked
    assert isinstance(
        load_k1(KeySource("credential", "k1"), env={"CREDENTIALS_DIRECTORY": str(cred)}),
        Ed25519PrivateKey,
    )


def write_pin(path: Path, key: bytes | None = None) -> Path:
    """A K2 pin in the format ``load_pin`` reads (the key tool's ``pin-file`` output)."""
    pub = key or RecordSigner.generate().public_key
    path.write_text(
        json.dumps(
            {
                "public_key": base64.b64encode(pub).decode(),
                "key_id": key_id(pub),
                "domains": [DOMAIN.rstrip(b"\x00").decode()],
            }
        )
    )
    path.chmod(0o644)
    return path


def config(tmp_path: Path, **over: Any) -> RealLaunchConfig:
    base: dict[str, Any] = {
        "broker_socket": tmp_path / "broker.sock",
        "reaper_socket": tmp_path / "reaper.sock",
        "k1": KeySource("file", str(write_key(tmp_path / "k1"))),
        "k2_pin": tmp_path / "K2.pub.json",
        "daemon_id": "daemon-1",
        "deployment_fingerprint": "f" * 64,
        "expected_epoch": "e" * 32,
        "transport": TransportMode.SYSTEM_UNIX,
    }
    base.update(over)
    return RealLaunchConfig(**base)


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({"broker_socket": Path("rel.sock")}, "absolute"),
        (
            {"reaper_socket": Path("/x/broker.sock"), "broker_socket": Path("/x/broker.sock")},
            "differ",
        ),
        ({"daemon_id": ""}, "daemon identity"),
        ({"expected_epoch": ""}, "epoch"),
        ({"host_class_path": Path("rel.json")}, "absolute"),
    ],
)
def test_the_factory_refuses_bad_configuration(
    tmp_path: Path, over: dict[str, Any], why: str
) -> None:
    with pytest.raises(RealLaunchConfigError, match=why):
        build_real_launch_service(config(tmp_path, **over), session_factory=SimpleNamespace())  # type: ignore[arg-type]


def test_a_missing_or_unsafe_k2_pin_builds_nothing(tmp_path: Path) -> None:
    with pytest.raises(RealLaunchConfigError, match="K2 pin"):
        build_real_launch_service(
            config(tmp_path),
            session_factory=SimpleNamespace(),
            pin_root_uid=os.getuid(),  # type: ignore[arg-type]
        )
    wrong = write_pin(tmp_path / "K2.pub.json")
    wrong.chmod(0o666)
    with pytest.raises(RealLaunchConfigError, match="K2 pin"):
        build_real_launch_service(
            config(tmp_path, k2_pin=wrong),
            session_factory=SimpleNamespace(),  # type: ignore[arg-type]
            pin_root_uid=os.getuid(),
        )


def test_the_factory_builds_a_service_that_keeps_real_denied(tmp_path: Path) -> None:
    cfg = config(tmp_path, k2_pin=write_pin(tmp_path / "K2.pub.json"))
    boot = tmp_path / "boot_id"
    boot.write_text("01234567-89ab-cdef-0123-456789abcdef\n")
    from app.core.boot_clock import BootClock

    svc = build_real_launch_service(
        cfg,
        session_factory=SimpleNamespace(),  # type: ignore[arg-type]
        clock=BootClock(boot),
        pin_root_uid=os.getuid(),
    )
    assert isinstance(svc, FencedLaunchService)
    # The clamp comes from the real controls manifest: all 23 flags are True (Item 2), so the clamp
    # no longer denies; with no peer listening the verdict is still not ready.
    assert all(REAL_REQUIRED_CONTROLS.values())
    verdict = run(svc._runtime.readiness())
    assert not verdict.ready and "controls_unmet" not in verdict.reasons
    # Building contacted no peer: the sockets were never created.
    assert not (tmp_path / "broker.sock").exists() and not (tmp_path / "reaper.sock").exists()
    assert stat.S_ISREG(os.stat(tmp_path / "k1").st_mode)


def _boot_clock(tmp_path: Path) -> Any:
    boot = tmp_path / "boot_id"
    boot.write_text("01234567-89ab-cdef-0123-456789abcdef\n")
    from app.core.boot_clock import BootClock

    return BootClock(boot)


def _k3_pin(path: Path) -> Path:
    from app.reaper.models import SIGNING_DOMAIN

    pub = RecordSigner.generate(SIGNING_DOMAIN).public_key
    path.write_text(
        json.dumps(
            {
                "public_key": base64.b64encode(pub).decode(),
                "key_id": key_id(pub),
                "domains": [SIGNING_DOMAIN.rstrip(b"\x00").decode()],
            }
        )
    )
    path.chmod(0o644)
    return path


def test_the_attester_exists_only_when_a_k3_pin_is_configured_and_usable(tmp_path: Path) -> None:
    from app.services.real_launch.factory import AttestationConfig

    k2 = write_pin(tmp_path / "K2.pub.json")
    clock = _boot_clock(tmp_path)

    def build(**over: Any) -> FencedLaunchService:
        return build_real_launch_service(
            config(tmp_path, k2_pin=k2, **over),
            session_factory=SimpleNamespace(),  # type: ignore[arg-type]
            clock=clock,
            pin_root_uid=os.getuid(),
        )

    assert build().attester is None  # nothing configured: the cleanup stays pending
    good = AttestationConfig(_k3_pin(tmp_path / "K3.pub.json"), "install-1")
    assert build(attestation=good).attester is not None
    for pin in (tmp_path / "missing.json", write_pin(tmp_path / "K2copy.json")):  # wrong domain
        with pytest.raises(RealLaunchConfigError, match="K3 pin"):
            build(attestation=AttestationConfig(pin, "install-1"))


def test_the_checkpoint_store_exists_only_when_configured_and_agrees_with_attestation(
    tmp_path: Path,
) -> None:
    from app.services.real_launch.factory import AttestationConfig, CheckpointConfig

    k2 = write_pin(tmp_path / "K2.pub.json")
    clock = _boot_clock(tmp_path)

    def build(**over: Any) -> FencedLaunchService:
        return build_real_launch_service(
            config(tmp_path, k2_pin=k2, **over),
            session_factory=SimpleNamespace(),  # type: ignore[arg-type]
            clock=clock,
            pin_root_uid=os.getuid(),
        )

    assert build().checkpoints is None
    store = build(checkpoint=CheckpointConfig("install-1")).checkpoints
    assert store is not None and (store.installation_id, store.epoch) == ("install-1", "e" * 32)
    k3 = _k3_pin(tmp_path / "K3.pub.json")
    build(attestation=AttestationConfig(k3, "install-1"), checkpoint=CheckpointConfig("install-1"))
    with pytest.raises(RealLaunchConfigError, match="same installation"):
        build(
            attestation=AttestationConfig(k3, "install-1"),
            checkpoint=CheckpointConfig("install-2"),
        )
    with pytest.raises(RealLaunchConfigError, match="installation_id is required"):
        build(checkpoint=CheckpointConfig(""))


def test_nothing_in_the_app_imports_the_factory() -> None:
    app = Path(__file__).resolve().parents[1] / "app"
    # Only the composition root and the real_launch package's own config loader and gateway.
    allowed = {
        app / "services" / "real_launch" / "factory.py",
        app / "services" / "real_launch" / "config_file.py",
        app / "services" / "real_launch" / "gateway.py",
        app / "services" / "real_launch" / "handoff.py",  # types only
        app / "services" / "real_launch" / "probe_install.py",  # its config type only
        app / "main.py",
    }
    for path in app.rglob("*.py"):
        if path not in allowed:
            assert "real_launch.factory" not in path.read_text(), path


def test_launch_reads_the_lab_flag_and_host_class_for_each_pass() -> None:
    from app.creation_broker.host_class import BOUNDARY_ATTESTED, HostClass

    class Flags:
        def __init__(self, value: bool | None) -> None:
            self.value, self.asked = value, []

        async def read(self, engagement_id: str) -> bool | None:
            self.asked.append(engagement_id)
            return self.value

    class Host:
        def __init__(self) -> None:
            self.n = 0

        def current(self) -> HostClass:
            self.n += 1
            return HostClass(BOUNDARY_ATTESTED, "ok", "d" * 64, 4_000_000_000, "op")

    captured: list[Any] = []

    class Fake:
        async def run(self, inputs: Any) -> str:
            return "ran"

    def make(flag: bool | None) -> tuple[FencedLaunchService, Flags, Host]:
        flags, host = Flags(flag), Host()
        svc = FencedLaunchService(
            coordinator=None,  # type: ignore[arg-type]
            runtime=None,  # type: ignore[arg-type]
            signer=None,  # type: ignore[arg-type]
            receipt_verifier="rv",  # type: ignore[arg-type]
            evidence=None,  # type: ignore[arg-type]
            entries=None,  # type: ignore[arg-type]
            recorder=None,  # type: ignore[arg-type]
            lab_flags=flags,  # type: ignore[arg-type]
            host=host,
            reaper=None,  # type: ignore[arg-type]
            clock=PipelineClock(lambda: 5, lambda: 7),
        )

        def fake_pipeline(fence_facts: Any) -> Any:
            captured.append(fence_facts)
            return Fake()

        svc._pipeline = fake_pipeline  # type: ignore[method-assign]
        return svc, flags, host

    for flag in (True, False, None):
        svc, flags, host = make(flag)
        plain = SimpleNamespace(ctx=SimpleNamespace(hostname_scope_basis=None, egress=None))
        assert run(svc.launch(plain, engagement_id="eng-1", base_facts=lambda b: "base")) == "ran"  # type: ignore[arg-type,arg-type,return-value]
        facts = run(captured[-1]("bundle", "receipt", ("ev",)))
        assert flags.asked == ["eng-1"] and host.n == 1
        assert facts.engagement_lab_flag is flag and facts.host.digest == "d" * 64
        assert facts.base == "base" and facts.now_ms == 5 and facts.entry_evidence == ("ev",)
        assert facts.receipt_verifier == "rv"


def test_a_refused_revocation_is_reported_and_cleanup_is_still_requested(tmp_path: Path) -> None:
    log: list[str] = []
    out = run(
        pipeline(log, revoke_reply=ReaperReply(False, "unknown_execution")).finish(
            "e1", scan_stopped=True, destination=None
        )
    )
    assert log == ["revoked:e1", "cleanup:e1"] and out.cleanup_requested
    assert out.reasons == ("credentials_revocation_refused",)
