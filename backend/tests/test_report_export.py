"""Report export: destination rules, atomic immutable writes, schema validation, API.

Temporary directories and databases only. HOME and the XDG variables are redirected for every
test so nothing can ever resolve (or write to) the real Desktop.
"""

from __future__ import annotations

import asyncio
import errno
import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from alembic import command
from httpx import ASGITransport, AsyncClient

from app.core.exceptions import ValidationAppError
from app.domain.report_destination import (
    report_filename,
    resolve_desktop_directory,
    safe_name_part,
    validate_report_directory,
    write_new_file,
)
from app.schemas.report import ReportDocument
from app.services.results_service import ResultsService
from tests.test_results_api import HEADERS, _setup
from tests.test_scanning_engine import _alembic_config, _FakeContainerRuntime


@pytest.fixture(autouse=True)
def _isolated_home(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Path:
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    for name in ("XDG_DESKTOP_DIR", "XDG_CONFIG_HOME"):
        monkeypatch.delenv(name, raising=False)
    return home


def _bad(raw: str, home: Path, protected: tuple[Path, ...] = ()) -> str:
    with pytest.raises(ValidationAppError) as caught:
        validate_report_directory(raw, home=home, protected=protected)
    assert caught.value.details == {"reason": "report_destination_invalid"}
    return caught.value.message


# --- destination rules -------------------------------------------------------------------


def test_a_destination_must_be_an_existing_absolute_writable_ordinary_directory(
    tmp_path: Path, _isolated_home: Path
) -> None:
    home = _isolated_home
    good = home / "Reports"
    good.mkdir()
    assert validate_report_directory(str(good), home=home) == good.resolve()
    assert validate_report_directory(f"  {good}  ", home=home) == good.resolve()

    assert "empty" in _bad("   ", home)
    assert "absolute" in _bad("relative/dir", home)
    assert "does not exist" in _bad(str(home / "missing"), home)
    (home / "file.txt").write_text("x")
    assert "not a directory" in _bad(str(home / "file.txt"), home)
    assert "not a valid path" in _bad(str(good) + "\x00", home)
    assert "not a valid path" in _bad("/" + "a" * 5000, home)
    assert "root" in _bad("/", home)
    for system in ("/etc", "/proc", "/usr/share", "/dev", "/sys", "/boot"):
        if Path(system).exists():
            assert "system directory" in _bad(system, home)
    assert "home directory" in _bad(str(home), home)


def test_credential_application_and_symlinked_locations_are_refused(
    tmp_path: Path, _isolated_home: Path
) -> None:
    home = _isolated_home
    for sub in (".ssh", ".gnupg", ".aws", ".config/app", ".local/share/ai.cybersentinel.desktop"):
        (home / sub).mkdir(parents=True)
        assert "credential or application" in _bad(str(home / sub), home)
    data = tmp_path / "appdata"
    (data / "inner").mkdir(parents=True)
    assert "application data" in _bad(str(data), home, (data,))
    assert "application data" in _bad(str(data / "inner"), home, (data,))
    parent = tmp_path / "parent"
    (parent / "work").mkdir(parents=True)
    assert "application data" in _bad(str(parent), home, (parent / "work",))  # contains it
    # A symlink cannot smuggle a protected target in: the resolved path is judged.
    link = home / "innocent"
    link.symlink_to("/etc")
    assert "system directory" in _bad(str(link), home)
    link2 = home / "to-ssh"
    link2.symlink_to(home / ".ssh")
    assert "credential or application" in _bad(str(link2), home)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
def test_an_unwritable_directory_is_refused(_isolated_home: Path) -> None:
    ro = _isolated_home / "readonly"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        assert "not writable" in _bad(str(ro), _isolated_home)
    finally:
        ro.chmod(0o700)


def test_the_desktop_default_comes_from_the_os_never_from_an_assumption(
    tmp_path: Path, _isolated_home: Path
) -> None:
    home = _isolated_home
    assert (
        resolve_desktop_directory(environ={}, home=home) is None
    )  # nothing known, nothing made up
    (home / "Desktop").mkdir()
    assert resolve_desktop_directory(environ={}, home=home) == (home / "Desktop").resolve()
    custom = home / "Bureau"
    custom.mkdir()
    cfg = home / ".config"
    cfg.mkdir()
    (cfg / "user-dirs.dirs").write_text('XDG_DESKTOP_DIR="$HOME/Bureau"\n')
    assert resolve_desktop_directory(environ={}, home=home) == custom.resolve()
    other = home / "Elsewhere"
    other.mkdir()
    assert (
        resolve_desktop_directory(environ={"XDG_DESKTOP_DIR": str(other)}, home=home)
        == other.resolve()
    )
    # A configured folder that does not exist is skipped, not trusted.
    (cfg / "user-dirs.dirs").write_text('XDG_DESKTOP_DIR="$HOME/Gone"\n')
    assert resolve_desktop_directory(environ={}, home=home) == (home / "Desktop").resolve()


# --- file names and writes ----------------------------------------------------------------


def test_file_names_carry_tool_llm_target_and_date_and_cannot_escape() -> None:
    name = report_filename(
        tools=["mock-scanner"],
        llms=["Local Claude"],
        target="../../etc/passwd",
        stamp="20261224T120000Z",
        unique="ab12cd34",
    )
    assert name == (
        "cybersentinel_mock-scanner_Local-Claude_etc-passwd_20261224T120000Z_ab12cd34.json"
    )
    assert "/" not in name and ".." not in name
    assert report_filename(tools=[], llms=[], target="", stamp="s", unique="u").startswith(
        "cybersentinel_no-tool_no-llm_target_"
    )
    assert len(safe_name_part("x" * 500, fallback="f")) == 40
    assert safe_name_part("\u202e\x00evil\n.json", fallback="f") == "evil-.json"
    assert re.fullmatch(r"[A-Za-z0-9._+-]+", name)


def test_writes_are_atomic_private_and_never_overwrite(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    first = write_new_file(out, "a.json", b'{"v":1}')
    assert first.read_bytes() == b'{"v":1}'
    assert (first.stat().st_mode & 0o777) == 0o600
    assert [p.name for p in out.iterdir()] == ["a.json"]  # no temp file left behind
    with pytest.raises(FileExistsError):
        write_new_file(out, "a.json", b'{"v":2}')
    assert first.read_bytes() == b'{"v":1}'  # the earlier export is untouched
    assert [p.name for p in out.iterdir()] == ["a.json"]
    for bad in ("../a.json", "sub/a.json", "a.txt", "/abs.json"):
        with pytest.raises(ValidationAppError):
            write_new_file(out, bad, b"x")


def test_a_filesystem_without_hard_links_still_never_clobbers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_link(*_a: object, **_k: object) -> None:
        raise OSError(errno.EPERM, "links unsupported")

    monkeypatch.setattr(os, "link", no_link)
    out = tmp_path / "out"
    out.mkdir()
    created = write_new_file(out, "b.json", b"one")
    assert created.read_bytes() == b"one" and [p.name for p in out.iterdir()] == ["b.json"]
    with pytest.raises(FileExistsError):
        write_new_file(out, "b.json", b"two")
    assert created.read_bytes() == b"one"


# --- schema and LLM section --------------------------------------------------------------


def _doc(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": "2026-12-24T00:00:00+00:00",
        "overview": {},
        "target_and_scope": {},
        "authorization_and_policy": {},
        "tools": [],
        "llm": [],
        "executions": [],
        "findings_by_severity": {s: [] for s in ("critical", "high", "medium", "low", "info")},
        "severity_counts": {s: 0 for s in ("critical", "high", "medium", "low", "info")},
        "evidence": [],
        "notice": None,
    }
    base.update(over)
    return base


def test_the_report_schema_is_closed_and_complete() -> None:
    assert ReportDocument.model_validate(_doc()).schema_version == "1.0"
    with pytest.raises(ValueError):
        ReportDocument.model_validate(_doc(extra_key=1))
    with pytest.raises(ValueError):
        ReportDocument.model_validate(_doc(severity_counts={"high": 1}))
    with pytest.raises(ValueError):
        ReportDocument.model_validate({k: v for k, v in _doc().items() if k != "llm"})


@pytest.mark.asyncio
async def test_the_llm_section_names_providers_without_urls_or_credentials() -> None:
    async def lookup(ids: Any) -> dict[str, dict[str, Any]]:
        return {
            "p1": {
                "name": "Local",
                "kind": "claude_proxy",
                "locality": "local",
                "default_model": "m-default",
            }
        }

    service = ResultsService(
        execution_repository=None,  # type: ignore[arg-type]
        finding_repository=None,  # type: ignore[arg-type]
        evidence_repository=None,  # type: ignore[arg-type]
        evidence_store=None,  # type: ignore[arg-type]
        llm_lookup=lookup,
    )
    rows = [
        SimpleNamespace(id="e1", llm_provider_id="p1", llm_model_id=None),
        SimpleNamespace(id="e2", llm_provider_id="p1", llm_model_id="m-special"),
        SimpleNamespace(id="e3", llm_provider_id=None, llm_model_id=None),
    ]
    (entry,) = await service._llm_section(rows)  # type: ignore[arg-type]
    assert entry == {
        "provider_id": "p1",
        "name": "Local",
        "kind": "claude_proxy",
        "locality": "local",
        "models": ["m-default", "m-special"],
        "execution_ids": ["e1", "e2"],
    }
    assert await service._llm_section([rows[2]]) == []  # type: ignore[arg-type]


# --- API ----------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_export_api_end_to_end(
    tmp_path: Path, tmp_path_factory: pytest.TempPathFactory, _isolated_home: Path
) -> None:
    ctx = await _setup(tmp_path, _FakeContainerRuntime())
    aid = ctx["assessment"].id
    out = tmp_path_factory.mktemp("reports")
    try:
        async with AsyncClient(transport=ASGITransport(app=ctx["app"]), base_url="http://t") as c:
            for method, path in (
                ("GET", "/api/v1/settings/report-destination"),
                ("PUT", "/api/v1/settings/report-destination"),
                ("POST", f"/api/v1/assessments/{aid}/report/export"),
            ):
                assert (await c.request(method, path)).status_code == 401

            # Nothing configured and no Desktop known: the caller must be told to choose one.
            state = (await c.get("/api/v1/settings/report-destination", headers=HEADERS)).json()
            assert state["source"] == "unavailable" and state["effective_directory"] is None
            refused = await c.post(f"/api/v1/assessments/{aid}/report/export", headers=HEADERS)
            assert refused.status_code == 422
            assert refused.json()["error"]["details"] == {"reason": "report_destination_required"}
            assert list(out.iterdir()) == []

            # An unsafe destination is rejected and not stored.
            bad = await c.put(
                "/api/v1/settings/report-destination", headers=HEADERS, json={"directory": "/etc"}
            )
            assert bad.status_code == 422
            assert bad.json()["error"]["details"] == {"reason": "report_destination_invalid"}
            extra = await c.put(
                "/api/v1/settings/report-destination",
                headers=HEADERS,
                json={"directory": str(out), "surprise": 1},
            )
            assert extra.status_code == 422
            state = (await c.get("/api/v1/settings/report-destination", headers=HEADERS)).json()
            assert state["configured_directory"] is None

            ok = await c.put(
                "/api/v1/settings/report-destination", headers=HEADERS, json={"directory": str(out)}
            )
            assert ok.status_code == 200
            assert ok.json()["source"] == "configured"
            assert ok.json()["effective_directory"] == str(out.resolve())

            first = await c.post(f"/api/v1/assessments/{aid}/report/export", headers=HEADERS)
            assert first.status_code == 201
            body = first.json()
            saved = out / body["filename"]
            data = saved.read_bytes()
            assert hashlib.sha256(data).hexdigest() == body["sha256"]
            assert body["size_bytes"] == len(data) and body["directory"] == str(out.resolve())
            assert re.fullmatch(
                r"cybersentinel_mock-scanner_no-llm_.+_\d{8}T\d{6}Z_[0-9a-f]{8}\.json",
                body["filename"],
            )
            assert (saved.stat().st_mode & 0o777) == 0o600
            report = json.loads(data)
            ReportDocument.model_validate(report)
            assert report["overview"]["assessment_id"] == aid
            assert report["llm"] == [] and report["tools"][0]["tool_id"] == "mock-scanner"
            assert report["overview"]["finding_total"] == 2
            rendered = data.decode()
            for forbidden in ("tool_config", "container_id", "daemon_id", "storage_relpath"):
                assert forbidden not in rendered

            # A second export is a new file; the first is untouched (immutability).
            second = await c.post(f"/api/v1/assessments/{aid}/report/export", headers=HEADERS)
            assert second.status_code == 201
            assert second.json()["filename"] != body["filename"]
            assert saved.read_bytes() == data
            assert len([p for p in out.iterdir() if p.suffix == ".json"]) == 2
            assert not [p for p in out.iterdir() if p.name.endswith(".tmp")]

            # The directory disappearing is reported, not silently replaced by the Desktop.
            for child in out.iterdir():
                child.unlink()
            out.rmdir()
            gone = (await c.get("/api/v1/settings/report-destination", headers=HEADERS)).json()
            assert gone["source"] == "unavailable" and gone["configured_directory"] == str(out)
            assert (
                await c.post(f"/api/v1/assessments/{aid}/report/export", headers=HEADERS)
            ).status_code == 422

            # Clearing the choice returns to the (unknown) OS default.
            cleared = await c.put(
                "/api/v1/settings/report-destination", headers=HEADERS, json={"directory": None}
            )
            assert cleared.json()["configured_directory"] is None
            unknown = await c.post(
                "/api/v1/assessments/00000000-0000-4000-8000-000000000000/report/export",
                headers=HEADERS,
            )
            assert unknown.status_code == 404
        conn = sqlite3.connect(tmp_path / "results.db")
        events = {r[0] for r in conn.execute("SELECT event_type FROM audit_events")}
        conn.close()
        assert {"report.exported", "report_settings.destination_updated"} <= events
    finally:
        await ctx["db"].dispose()


@pytest.mark.asyncio
async def test_a_report_that_fails_its_schema_is_never_written(
    tmp_path: Path, tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = await _setup(tmp_path, _FakeContainerRuntime())
    aid = ctx["assessment"].id
    out = tmp_path_factory.mktemp("reports")
    real = ResultsService.build_report

    async def drifted(self: ResultsService, **kwargs: Any) -> dict[str, Any]:
        report = await real(self, **kwargs)
        report["undeclared_section"] = {"x": 1}
        return report

    monkeypatch.setattr(ResultsService, "build_report", drifted)
    try:
        async with AsyncClient(transport=ASGITransport(app=ctx["app"]), base_url="http://t") as c:
            await c.put(
                "/api/v1/settings/report-destination", headers=HEADERS, json={"directory": str(out)}
            )
            response = await c.post(f"/api/v1/assessments/{aid}/report/export", headers=HEADERS)
            assert response.status_code == 500
            assert response.json()["error"]["code"] == "report_write_failed"
        assert list(out.iterdir()) == []
    finally:
        await ctx["db"].dispose()


# --- migration 0024 -----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_0024_creates_the_singleton_table_and_roundtrips(tmp_path: Path) -> None:
    db = tmp_path / "m24.db"
    cfg = _alembic_config(f"sqlite+aiosqlite:///{db}")
    await asyncio.to_thread(command.upgrade, cfg, "head")
    conn = sqlite3.connect(db)
    conn.execute(
        "INSERT INTO report_settings (id, report_directory, updated_at) "
        "VALUES (1, '/tmp/x', '2026-12-24')"
    )
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO report_settings (id, report_directory, updated_at) "
            "VALUES (2, '/tmp/y', '2026-12-24')"
        )
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE report_settings SET report_directory = '   '")
    conn.rollback()
    conn.close()
    await asyncio.to_thread(command.downgrade, cfg, "20261224_0023")
    conn = sqlite3.connect(db)
    assert not conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'report_settings'").fetchall()
    conn.close()
    await asyncio.to_thread(command.upgrade, cfg, "head")
