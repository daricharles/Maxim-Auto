"""Part 2 wiring: content source, stop port, control-plane stop, gateway, route, config file."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest

from app.core.config import Settings
from app.core.transport import TransportMode
from app.db.session import DatabaseManager
from app.domain.execution_classification import ExecutionClass
from app.domain.executions import ExecutionStatus
from app.main import create_app
from app.services.control_service import ControlPlane, StopNotCompleteError
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.config_file import load_real_launch_config
from app.services.real_launch.content_source import ContentUnavailable, FileContentSource
from app.services.real_launch.factory import RealLaunchConfigError
from app.services.real_launch.gateway import GatewayRecord, RealLaunchGateway
from app.services.real_launch.reaper_client import ReaperReply
from app.services.real_launch.stop_port import RealStopState, ReaperStopPort
from app.services.tool_library_service import ToolImportCoordinator
from app.services.work_guard import WorkRegistry

EID = str(uuid4())


# ---- content source ---------------------------------------------------------------------------


def _store(tmp_path: Path, data: bytes = b"s3cret", mode: int = 0o600) -> Path:
    root = tmp_path / "content"
    (root / EID).mkdir(parents=True, mode=0o700)
    root.chmod(0o700)
    f = root / EID / "token"
    f.write_bytes(data)
    f.chmod(mode)
    return root


def test_content_is_read_from_a_private_file(tmp_path: Path) -> None:
    assert FileContentSource(_store(tmp_path))(EID, "token") == b"s3cret"


@pytest.mark.parametrize(
    ("arg", "reason"),
    [
        (("../x", "token"), "content_name_invalid"),
        ((EID, "../token"), "content_name_invalid"),
        ((str(uuid4()), "token"), "content_absent"),
        ((EID, "other"), "content_absent"),
    ],
)
def test_content_refuses_bad_names_and_absent_files(
    tmp_path: Path, arg: tuple[str, str], reason: str
) -> None:
    with pytest.raises(ContentUnavailable) as err:
        FileContentSource(_store(tmp_path))(*arg)
    assert err.value.reason == reason


def test_content_refuses_unsafe_files(tmp_path: Path) -> None:
    root = _store(tmp_path, mode=0o640)
    with pytest.raises(ContentUnavailable, match="content_not_private_file"):
        FileContentSource(root)(EID, "token")
    (root / EID / "token").chmod(0o600)
    with pytest.raises(ContentUnavailable, match="content_too_large"):
        FileContentSource(root, max_bytes=3)(EID, "token")
    os.link(root / EID / "token", root / EID / "linked")
    with pytest.raises(ContentUnavailable, match="content_not_private_file"):
        FileContentSource(root)(EID, "token")
    (root / EID / "sym").symlink_to("token")
    with pytest.raises(ContentUnavailable, match="content_absent"):
        FileContentSource(root)(EID, "sym")
    root.chmod(0o750)
    with pytest.raises(ContentUnavailable, match="content_store_not_private"):
        FileContentSource(root)(EID, "token")


def test_content_error_never_carries_the_content(tmp_path: Path) -> None:
    root = _store(tmp_path, data=b"TOPSECRET", mode=0o644)
    with pytest.raises(ContentUnavailable) as err:
        FileContentSource(root)(EID, "token")
    assert "TOPSECRET" not in str(err.value) and str(root) not in str(err.value)


# ---- stop port --------------------------------------------------------------------------------


class FakeReaper:
    def __init__(self, *, stop: ReaperReply, status: ReaperReply, reset_ok: bool = True) -> None:
        self.stop_reply, self.status_reply, self.reset_ok = stop, status, reset_ok
        self.generations: list[int] = []
        self.revoked: list[str] = []
        self.refuse_revoke: set[str] = set()
        self.down = False

    def stop(self, generation: int, reason: str) -> ReaperReply:
        if self.down:
            raise ClientUnavailable("down")
        self.generations.append(generation)
        return self.stop_reply

    def status(self) -> ReaperReply:
        if self.down:
            raise ClientUnavailable("down")
        return self.status_reply

    def credentials_revoked(self, execution_id: str) -> ReaperReply:
        if self.down:
            raise ClientUnavailable("down")
        self.revoked.append(execution_id)
        return ReaperReply(execution_id not in self.refuse_revoke, None)

    def reset_latch(self, *, backend_stopped: bool) -> ReaperReply:
        assert backend_stopped
        return ReaperReply(self.reset_ok, None if self.reset_ok else "stop_not_complete")


def latched(stop_state: str, older: tuple[str, ...] = ()) -> ReaperReply:
    return ReaperReply(True, None, state="latched", stop_state=stop_state, older_failed=older)


async def test_stop_port_maps_the_reapers_states() -> None:
    reaper = FakeReaper(stop=ReaperReply(True, None, state="stopping"), status=latched("stopped"))
    port = ReaperStopPort(reaper, generation=7)
    assert (await port.request_stop("op")).state == "stopping"
    assert reaper.generations == [7]
    assert (await port.state()).state == "stopped"
    reaper.status_reply = latched("stop_failed")
    assert (await port.state()).state == "stop_failed"
    assert await port.reset() is True


async def test_stop_port_never_reports_stopped_when_older_failures_remain() -> None:
    old = (str(uuid4()),)
    port = ReaperStopPort(FakeReaper(stop=latched("stopped", old), status=latched("stopped", old)))
    state = await port.state()
    assert state.state == "stop_unconfirmed" and state.older_failed == old


async def test_stop_port_fails_closed() -> None:
    reaper = FakeReaper(
        stop=ReaperReply(False, "stale_generation"), status=ReaperReply(True, None, state="idle")
    )
    port = ReaperStopPort(reaper, generation=1)
    assert (await port.request_stop("op")).state == "stop_failed"
    assert (await port.state()).state == "stop_unconfirmed"  # not latched: never "stopped"
    reaper.down = True
    assert (await port.request_stop("op")).state == "stop_unconfirmed"
    assert (await port.state()).state == "stop_unconfirmed"
    reaper.down = False
    reaper.reset_ok = False
    assert await port.reset() is False
    reaper.status_reply = ReaperReply(True, None, state="latched", stop_state="bogus")
    assert (await port.state()).state == "stop_unconfirmed"


# ---- control plane ----------------------------------------------------------------------------


class FakeStop:
    def __init__(self, state: RealStopState) -> None:
        self.current, self.reset_ok = state, True
        self.reasons: list[str] = []
        self.calls: list[str] = []

    async def request_stop(self, reason: str) -> RealStopState:
        self.calls.append("request_stop")
        self.reasons.append(reason)
        return self.current

    async def state(self) -> RealStopState:
        return self.current

    async def revoke_credentials(self) -> int:
        self.calls.append("revoke_credentials")
        return 0

    async def reset(self) -> bool:
        return self.reset_ok


def _plane(db: DatabaseManager, stop: FakeStop | None) -> ControlPlane:
    return ControlPlane(
        db_manager=db,
        registry=WorkRegistry(),
        coordinator=ToolImportCoordinator(),
        broker=None,
        session_required=False,
        real_stop=stop,
    )


async def test_emergency_stop_drives_the_reaper_and_shows_its_state(
    migrated_db_manager: DatabaseManager,
) -> None:
    stop = FakeStop(RealStopState("stopping"))
    plane = _plane(migrated_db_manager, stop)
    status = await plane.emergency_stop("operator pressed stop")
    assert stop.reasons == ["operator pressed stop"]
    assert status.state == "stopping"  # the reaper has not confirmed: never "stopped"
    assert any(i.kind == "reaper" for i in status.items)
    stop.current = RealStopState("stopped")
    assert (await plane.status()).state == "stopped"
    assert (await plane.reset()).state == "idle"


@pytest.mark.parametrize("reaper_state", ["stop_unconfirmed", "stop_failed"])
async def test_a_reaper_that_is_not_stopped_blocks_reset(
    migrated_db_manager: DatabaseManager, reaper_state: str
) -> None:
    stop = FakeStop(RealStopState(reaper_state))
    plane = _plane(migrated_db_manager, stop)
    assert (await plane.emergency_stop("x")).state == reaper_state
    with pytest.raises(StopNotCompleteError):
        await plane.reset()


async def test_older_failed_cleanups_are_listed_and_block_reset(
    migrated_db_manager: DatabaseManager,
) -> None:
    old = str(uuid4())
    stop = FakeStop(RealStopState("stop_unconfirmed", (old,)))
    plane = _plane(migrated_db_manager, stop)
    status = await plane.emergency_stop("x")
    assert status.state == "stop_unconfirmed"
    assert any(i.item_id == old and "operator_retry" in i.detail for i in status.items)
    stop.reset_ok = False
    with pytest.raises(StopNotCompleteError):
        await plane.reset()


async def test_without_a_reaper_the_stop_is_unchanged(
    migrated_db_manager: DatabaseManager,
) -> None:
    plane = _plane(migrated_db_manager, None)
    status = await plane.emergency_stop("x")
    assert status.state == "stopped" and not any(i.kind == "reaper" for i in status.items)


# ---- gateway and route ------------------------------------------------------------------------


def _record(klass: ExecutionClass, status: ExecutionStatus) -> GatewayRecord:
    return GatewayRecord(EID, klass, status)


def _gateway(record: GatewayRecord | None, *, configured: bool = True) -> RealLaunchGateway:
    async def lookup(_id: str) -> GatewayRecord | None:
        return record

    return RealLaunchGateway(configured, lookup, heartbeat_healthy=lambda: True)


@pytest.mark.parametrize(
    ("gateway", "reason"),
    [
        (_gateway(None, configured=False), "real_launch_not_configured"),
        (_gateway(None), "execution_not_found"),
        (
            _gateway(_record(ExecutionClass.SIMULATION, ExecutionStatus.QUEUED)),
            "execution_not_launchable",
        ),
        (
            _gateway(_record(ExecutionClass.REAL, ExecutionStatus.RUNNING)),
            "execution_not_launchable",
        ),
        (
            _gateway(_record(ExecutionClass.REAL, ExecutionStatus.QUEUED)),
            "real_launcher_unavailable",
        ),
    ],
)
async def test_the_gateway_never_launches(gateway: RealLaunchGateway, reason: str) -> None:
    outcome = await gateway.launch(EID)
    assert not outcome.launched and outcome.reason == reason and not outcome.touched


async def test_an_unhealthy_heartbeat_refuses_before_any_lookup() -> None:
    async def lookup(_id: str) -> GatewayRecord | None:
        raise AssertionError("must not look anything up")

    gateway = RealLaunchGateway(True, lookup)  # default heartbeat_healthy is False
    assert (await gateway.launch(EID)).reason == "reaper_heartbeat_unhealthy"


async def test_the_route_is_authenticated_and_fails_closed(
    test_settings: Settings, migrated_db_manager: DatabaseManager
) -> None:
    app = create_app(settings=test_settings, db_manager=migrated_db_manager)
    token = test_settings.api_token.get_secret_value()  # type: ignore[union-attr]
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            url = f"/api/v1/executions/{EID}/real-launch"
            assert (await client.post(url)).status_code == 401
            auth = {"Authorization": f"Bearer {token}"}
            missing = await client.post(url, headers=auth)
            assert missing.status_code == 503  # nothing configured
            assert missing.json()["error"]["code"] == "real_launch_not_configured"
            app.state.real_launch_gateway = _gateway(None)
            assert (await client.post(url, headers=auth)).status_code == 404
            app.state.real_launch_gateway = _gateway(
                _record(ExecutionClass.SIMULATION, ExecutionStatus.QUEUED)
            )
            denied = await client.post(url, headers=auth)
            assert denied.status_code == 409
            assert denied.json()["error"]["code"] == "execution_not_launchable"
            app.state.real_launch_gateway = _gateway(
                _record(ExecutionClass.REAL, ExecutionStatus.QUEUED)
            )
            assert (await client.post(url, headers=auth)).status_code == 503


# ---- configuration ----------------------------------------------------------------------------


def _config(tmp_path: Path, **over: Any) -> Path:
    doc: dict[str, Any] = {
        "broker_socket": "/run/b.sock",
        "reaper_socket": "/run/r.sock",
        "k1": {"kind": "credential", "value": "k1"},
        "k2_pin": "/etc/k2.pin",
        "daemon_id": "d",
        "deployment_fingerprint": "f",
        "expected_epoch": "0" * 32,
        "entry_grants": {
            "runtime_root": "/run/rt",
            "reaper_uid": 992,
            "daemon_uid": 999,
            "runtime_account": "cybersentinel-runtime",
            "container_uid": 265531,
            "content_dir": "/var/lib/cs/content",
        },
    }
    doc.update(over)
    path = tmp_path / "real.json"
    path.write_text(json.dumps(doc))
    path.chmod(0o644)
    return path


def test_the_config_loads_when_owned_by_the_expected_uid(tmp_path: Path) -> None:
    path = _config(tmp_path)
    cfg = load_real_launch_config(path, transport=TransportMode.SYSTEM_UNIX, root_uid=os.geteuid())
    assert cfg.reaper_socket == Path("/run/r.sock")
    assert cfg.entry_grants is not None and cfg.entry_grants.content_dir == Path(
        "/var/lib/cs/content"
    )


def test_the_attestation_section_is_optional_strict_and_absolute(tmp_path: Path) -> None:
    def load(**over: Any) -> Any:
        return load_real_launch_config(
            _config(tmp_path, **over),
            transport=TransportMode.SYSTEM_UNIX,
            root_uid=os.geteuid(),
        )

    assert load().attestation is None
    att = load(attestation={"k3_pin": "/etc/k3.pin", "installation_id": "i-1"}).attestation
    assert att is not None and att.k3_pin == Path("/etc/k3.pin") and att.installation_id == "i-1"
    for bad in (
        {"k3_pin": "k3.pin", "installation_id": "i-1"},  # relative
        {"k3_pin": "/etc/k3.pin"},  # no installation
        {"k3_pin": "/etc/k3.pin", "installation_id": "i-1", "extra": 1},  # unknown key
    ):
        with pytest.raises(RealLaunchConfigError):
            load(attestation=bad)


def test_the_checkpoint_section_is_optional_and_strict(tmp_path: Path) -> None:
    def load(**over: Any) -> Any:
        return load_real_launch_config(
            _config(tmp_path, **over), transport=TransportMode.SYSTEM_UNIX, root_uid=os.geteuid()
        )

    assert load().checkpoint is None
    cfg = load(checkpoint={"installation_id": "i-1"})
    assert cfg.checkpoint is not None and cfg.checkpoint.installation_id == "i-1"
    for bad in ({}, {"installation_id": ""}, {"installation_id": "i-1", "extra": 1}):
        with pytest.raises(RealLaunchConfigError):
            load(checkpoint=bad)


def test_the_config_must_be_root_owned_and_not_writable(tmp_path: Path) -> None:
    path = _config(tmp_path)
    with pytest.raises(RealLaunchConfigError, match="root-owned"):
        load_real_launch_config(path, transport=TransportMode.SYSTEM_UNIX, root_uid=0)
    path.chmod(0o664)
    with pytest.raises(RealLaunchConfigError, match="root-owned"):
        load_real_launch_config(path, transport=TransportMode.SYSTEM_UNIX, root_uid=os.geteuid())


@pytest.mark.parametrize(
    "over",
    [
        {"extra": 1},
        {"k1": {"kind": "env", "value": "x"}},
        {"daemon_id": ""},
        {"expected_epoch": 5},
        {"entry_grants": {"reaper_uid": True}},
    ],
)
def test_the_config_is_strict(tmp_path: Path, over: dict[str, Any]) -> None:
    with pytest.raises(RealLaunchConfigError):
        load_real_launch_config(
            _config(tmp_path, **over),
            transport=TransportMode.SYSTEM_UNIX,
            root_uid=os.geteuid(),
        )


def test_a_relative_or_missing_config_is_refused(tmp_path: Path) -> None:
    for p in (Path("real.json"), tmp_path / "absent.json"):
        with pytest.raises(RealLaunchConfigError):
            load_real_launch_config(p, transport=TransportMode.SYSTEM_UNIX)


# ---- stop revokes credentials for the executions it stops -------------------------------------


def awaiting(*ids: str) -> ReaperReply:
    return ReaperReply(
        True, None, state="latched", stop_state="stopping", awaiting_credentials=tuple(ids)
    )


async def test_the_port_revokes_credentials_for_each_open_intent_the_reaper_names() -> None:
    a, b = str(uuid4()), str(uuid4())
    reaper = FakeReaper(stop=ReaperReply(True, None, state="stopping"), status=awaiting(a, b))
    port = ReaperStopPort(reaper, generation=1)
    assert (await port.state()).awaiting_credentials == (a, b)
    assert await port.revoke_credentials() == 2
    assert reaper.revoked == [a, b]


async def test_a_refused_or_unreachable_revoke_never_raises_and_counts_only_successes() -> None:
    a, b = str(uuid4()), str(uuid4())
    reaper = FakeReaper(stop=ReaperReply(True, None, state="stopping"), status=awaiting(a, b))
    reaper.refuse_revoke = {a}
    assert await ReaperStopPort(reaper).revoke_credentials() == 1  # b still told
    assert reaper.revoked == [a, b]
    reaper.down = True
    assert await ReaperStopPort(reaper).revoke_credentials() == 0


async def test_nothing_is_revoked_when_nothing_is_awaiting_or_the_reaper_is_not_latched() -> None:
    reaper = FakeReaper(stop=ReaperReply(True, None), status=latched("stopped"))
    assert await ReaperStopPort(reaper).revoke_credentials() == 0
    reaper.status_reply = ReaperReply(True, None, state="ready")
    assert await ReaperStopPort(reaper).revoke_credentials() == 0
    assert reaper.revoked == []


async def test_the_control_plane_revokes_only_after_the_reaper_is_stopped_and_work_cancelled(
    migrated_db_manager: DatabaseManager,
) -> None:
    stop = FakeStop(RealStopState("stopping"))
    plane = _plane(migrated_db_manager, stop)
    await plane.emergency_stop("x")
    assert stop.calls == ["request_stop", "revoke_credentials"]


async def test_a_malformed_awaiting_list_is_ignored_by_the_client() -> None:
    from app.services.real_launch.reaper_client import _ids

    assert _ids({"awaiting_credentials": ["a" * 65]}, "awaiting_credentials") == ()
    assert _ids({"awaiting_credentials": [1]}, "awaiting_credentials") == ()
    assert _ids({"awaiting_credentials": ["x"] * 65}, "awaiting_credentials") == ()
    assert _ids("nope", "awaiting_credentials") == ()
    assert _ids({"awaiting_credentials": ["ok"]}, "awaiting_credentials") == ("ok",)
