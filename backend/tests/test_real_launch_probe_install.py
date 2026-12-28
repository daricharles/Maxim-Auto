"""Config-driven install of the first tool (planner + supervisor); closed when unconfigured."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.core.config import Settings
from app.core.transport import TransportMode
from app.creation_broker.canonical import sha256_hex
from app.db.session import DatabaseManager
from app.domain.controls_manifest import REAL_REQUIRED_CONTROLS
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.domain.runtime import RuntimeKind
from app.main import create_app
from app.reaper.engine import Reaper
from app.services.authority import AuthorityClock
from app.services.real_launch import http_probe as hp
from app.services.real_launch.config_file import load_real_launch_config
from app.services.real_launch.factory import HttpProbeConfig, RealLaunchConfigError
from app.services.real_launch.handoff import NoPlanner, NoSupervisor, RealLaunchHandoff
from app.services.real_launch.nuclei import PlannedTarget
from app.services.real_launch.probe_install import (
    DbTargetSource,
    check_harvest_dir,
    install_http_probe,
    pinned_set_hash,
)
from app.services.real_launch.supervisor import HarvestingSupervisor
from tests.test_launch_decisions_stage3 import _db_file, _make_env
from tests.test_real_launch_wiring import _config
from tests.test_scanning_engine import _seed_and_queue

DIGEST = "sha256:" + "d" * 64
URL = "http://10.0.0.5:18080"
EID = "11111111-1111-4111-8111-111111111111"


def _cfg(tmp_path: Path, **over: Any) -> HttpProbeConfig:
    harvest = tmp_path / "harvest"
    harvest.mkdir(mode=0o700, exist_ok=True)
    base: dict[str, Any] = {
        "image_digest": DIGEST,
        "harvest_dir": harvest,
        "entrypoint": hp.BROKER_ENTRYPOINT,
    }
    base.update(over)
    return HttpProbeConfig(**base)


def _none() -> None:
    return None


def _service() -> Any:
    return SimpleNamespace(
        reaper=SimpleNamespace(scan_state=lambda _e: "running"), egress=None, attester=None
    )


def _handoff(state: Any) -> RealLaunchHandoff:
    return RealLaunchHandoff(
        steps=SimpleNamespace(runtime_kind=RuntimeKind.ROOTLESS),  # type: ignore[arg-type]
        service=_service(),
        planner=getattr(state, "real_launch_planner", NoPlanner()),
        supervisor=getattr(state, "real_run_supervisor", NoSupervisor()),
        session_factory=None,  # type: ignore[arg-type]
        adapter_registry=ExecutionAdapterRegistry.default(),
        authority=AuthorityClock(),
    )


# -- unconfigured: fail closed -----------------------------------------------------------------


async def test_unconfigured_installs_nothing_and_the_handoff_refuses_with_the_planner_reason() -> (
    None
):
    state = SimpleNamespace()
    installed = install_http_probe(
        state,
        None,
        service=_service(),
        sessions=None,
        worker=_none,  # type: ignore[arg-type]
    )
    assert installed is False
    assert not hasattr(state, "real_launch_planner") and not hasattr(state, "real_run_supervisor")
    assert await _handoff(state).precheck(EID) == (None, "real_adapter_planner_missing")


async def test_without_a_fenced_service_nothing_is_installed_even_if_configured(
    tmp_path: Path,
) -> None:
    state = SimpleNamespace()
    installed = install_http_probe(
        state,
        _cfg(tmp_path),
        service=None,
        sessions=None,
        worker=_none,  # type: ignore[arg-type]
    )
    assert installed is False
    assert vars(state) == {}


async def test_a_planner_without_a_supervisor_still_refuses_with_the_supervisor_reason(
    tmp_path: Path,
) -> None:
    state = SimpleNamespace()
    install_http_probe(
        state,
        _cfg(tmp_path),
        service=_service(),
        sessions=None,
        worker=_none,  # type: ignore[arg-type]
    )
    del state.real_run_supervisor
    state.real_launch_planner.targets = _target_source
    plan, reason = await _handoff(state).precheck(EID)
    assert plan is None and reason == "real_supervisor_missing"


async def _target_source(_eid: str) -> PlannedTarget | None:
    return PlannedTarget(URL, sha256_hex(["10.0.0.5:18080"]))


# -- configured: both seams, nothing else moves --------------------------------------------------


async def test_configured_installs_both_seams_and_the_handoff_accepts_the_plan(
    tmp_path: Path,
) -> None:
    flags, default = dict(REAL_REQUIRED_CONTROLS), _accepted_default()
    state = SimpleNamespace()
    cfg = _cfg(tmp_path)
    assert install_http_probe(
        state,
        cfg,
        service=_service(),
        sessions=None,
        worker=_none,  # type: ignore[arg-type]
    )
    assert isinstance(state.real_launch_planner, hp.HttpProbePlanner)
    assert isinstance(state.real_run_supervisor, HarvestingSupervisor)
    assert state.real_run_supervisor.available is True
    assert state.real_run_supervisor.harvest_root == cfg.harvest_dir
    state.real_launch_planner.targets = _target_source
    plan, reason = await _handoff(state).precheck(EID)
    assert reason == "" and plan is not None
    assert plan.image_digest == DIGEST and plan.entrypoint_id == hp.ENTRYPOINT_ID
    assert plan.args == ("--egress", URL) and plan.env == {}
    # installing grants nothing: the gates are exactly where they were
    assert dict(REAL_REQUIRED_CONTROLS) == flags  # installing a tool moves no flag
    assert {k for k, v in REAL_REQUIRED_CONTROLS.items() if v} == {"C-SIDECAR"}  # ADR-020 §25
    assert _accepted_default() == default == frozenset()


def _accepted_default() -> frozenset[str]:
    import inspect

    value = inspect.signature(Reaper.__init__).parameters["accepted_classes"].default
    assert isinstance(value, frozenset)
    return value


def test_the_planner_recorded_target_feeds_the_interpreter(tmp_path: Path) -> None:
    state = SimpleNamespace()
    install_http_probe(
        state,
        _cfg(tmp_path),
        service=_service(),
        sessions=None,
        worker=_none,  # type: ignore[arg-type]
    )
    state.real_launch_planner.planned_urls["e"] = URL
    assert state.real_launch_planner.planned_urls == {"e": URL}


# -- harvest directory ---------------------------------------------------------------------------


def test_the_harvest_directory_must_be_a_private_real_directory(tmp_path: Path) -> None:
    good = tmp_path / "good"
    good.mkdir(mode=0o700)
    check_harvest_dir(good)
    loose = tmp_path / "loose"
    loose.mkdir()
    loose.chmod(0o750)
    plain = tmp_path / "file"
    plain.write_text("x")
    link = tmp_path / "link"
    link.symlink_to(good)
    for bad in (loose, plain, link, tmp_path / "absent"):
        with pytest.raises(RealLaunchConfigError):
            check_harvest_dir(bad)


# -- config file ---------------------------------------------------------------------------------

_PROBE: dict[str, Any] = {
    "image_digest": DIGEST,
    "harvest_dir": "/var/lib/cs/harvest",
    "entrypoint": list(hp.BROKER_ENTRYPOINT),
}


def _load(tmp_path: Path, **over: Any) -> Any:
    return load_real_launch_config(
        _config(tmp_path, **over), transport=TransportMode.SYSTEM_UNIX, root_uid=os.geteuid()
    )


def test_the_config_has_no_probe_by_default_and_loads_a_valid_section(tmp_path: Path) -> None:
    assert _load(tmp_path).http_probe is None
    assert _load(tmp_path, http_probe=None).http_probe is None
    probe = _load(tmp_path, http_probe=_PROBE).http_probe
    assert probe == HttpProbeConfig(DIGEST, Path("/var/lib/cs/harvest"), hp.BROKER_ENTRYPOINT)


@pytest.mark.parametrize(
    "over",
    [
        {"image_digest": "latest"},
        {"image_digest": "sha256:" + "D" * 64},
        {"image_digest": ""},
        {"harvest_dir": "relative/dir"},
        {"entrypoint": ["/usr/local/bin/cs-http-probe"]},
        {"entrypoint": ["/bin/sh", "-c", "x"]},
        {"entrypoint": [*hp.BROKER_ENTRYPOINT, "--extra"]},
        {"entrypoint": "cs-umask-exec"},
        {"unexpected": 1},
    ],
)
def test_a_bad_probe_section_stops_startup(tmp_path: Path, over: dict[str, Any]) -> None:
    with pytest.raises(RealLaunchConfigError):
        _load(tmp_path, http_probe={**_PROBE, **over})


def test_a_missing_probe_field_stops_startup(tmp_path: Path) -> None:
    for key in _PROBE:
        with pytest.raises(RealLaunchConfigError):
            _load(tmp_path, http_probe={k: v for k, v in _PROBE.items() if k != key})


def test_the_broker_example_still_loads_and_names_no_probe_entry() -> None:
    root = Path(__file__).resolve().parents[2]
    doc = json.loads((root / "deploy/lab/etc/creation-broker.json.example").read_text())
    assert "http-probe-v1" not in doc.get("entrypoints", {}) and doc["real_enabled"] is False


# -- the database-backed target source -------------------------------------------------------------


def test_the_pinned_set_is_the_one_named_destination() -> None:
    assert pinned_set_hash(URL) == sha256_hex(["10.0.0.5:18080"])
    assert pinned_set_hash(URL) != pinned_set_hash("http://10.0.0.5:18081")


async def test_the_target_source_reads_only_a_url_target_of_the_execution(tmp_path: Path) -> None:
    db, dns, _ = await _make_env(tmp_path, "tgt.db")
    async with db.session_factory() as s:
        _, _, _, exec_id = await _seed_and_queue(s, dns)
    source = DbTargetSource(db.session_factory)
    try:
        assert await source("no-such-execution") is None
        assert await source(exec_id) is None  # the seeded target is a hostname, not a url
        conn = sqlite3.connect(_db_file(tmp_path, "tgt.db"))
        conn.execute("PRAGMA foreign_keys=OFF")
        triggers = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='targets'"
        ).fetchall()
        for (name,) in triggers:
            conn.execute(f"DROP TRIGGER {name}")  # scratch DB only
        conn.execute("UPDATE targets SET target_type='url', value=?", (URL,))
        conn.commit()
        conn.close()
        assert await source(exec_id) == PlannedTarget(URL, pinned_set_hash(URL))
    finally:
        await db.dispose()


# -- the app ------------------------------------------------------------------------------------


async def test_an_app_without_a_probe_section_has_neither_seam(
    test_settings: Settings, migrated_db_manager: DatabaseManager
) -> None:
    app = create_app(settings=test_settings, db_manager=migrated_db_manager)
    async with app.router.lifespan_context(app):
        assert not hasattr(app.state, "real_launch_planner")
        assert not hasattr(app.state, "real_run_supervisor")
        token = test_settings.api_token.get_secret_value()  # type: ignore[union-attr]
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            denied = await client.post(
                f"/api/v1/executions/{EID}/real-launch",
                headers={"Authorization": f"Bearer {token}"},
            )
    assert denied.status_code == 503
    assert denied.json()["error"]["code"] == "real_launch_not_configured"


async def test_the_supervisor_gets_the_attestation_hook_only_when_the_service_has_an_attester(
    tmp_path: Path,
) -> None:
    async def attest(_e: str) -> object:
        return None

    for attester, expected in ((None, None), (SimpleNamespace(attest=attest), attest)):
        service = _service()
        service.attester = attester
        state = SimpleNamespace()
        assert install_http_probe(
            state,
            _cfg(tmp_path),
            service=service,
            sessions=None,
            worker=_none,  # type: ignore[arg-type]
        )
        assert state.real_run_supervisor.attest == expected
