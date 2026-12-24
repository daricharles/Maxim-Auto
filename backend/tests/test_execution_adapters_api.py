"""Tests for authenticated GET /api/v1/executions/adapters readiness endpoint."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from app.core.config import Settings
from app.db.session import DatabaseManager
from app.domain.environments import BuilderIsolationMode
from app.domain.runtime import RuntimeKind
from app.main import create_app

TEST_API_TOKEN = "adapters-test-token-0123456789abcdef"


def _mock_factory(
    *,
    selected: RuntimeKind,
    isolation_mode: BuilderIsolationMode,
    isolation_note: str,
    image_exists_fn: object,
) -> MagicMock:
    builder = MagicMock()
    builder.detect_isolation_mode = AsyncMock(return_value=(isolation_mode, isolation_note))

    runtime = MagicMock()
    if callable(image_exists_fn):
        runtime.image_exists = AsyncMock(side_effect=image_exists_fn)
    else:
        runtime.image_exists = AsyncMock(return_value=bool(image_exists_fn))

    factory = MagicMock()
    factory.selected = selected
    factory.builder = MagicMock(return_value=builder)
    factory.runtime = MagicMock(return_value=runtime)
    return factory


@pytest.mark.asyncio
async def test_execution_adapters_requires_auth_and_reports_runtime_unavailable(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'adapters_unavail.db'}"
    db_mgr = DatabaseManager(db_url)
    settings = Settings(
        env="testing",
        database_url=db_url,
        work_dir=tmp_path,
        api_token=TEST_API_TOKEN,
        container_runtime=RuntimeKind.ROOTLESS,
    )
    app = create_app(settings=settings, db_manager=db_mgr, enable_execution_worker=False)
    factory = _mock_factory(
        selected=RuntimeKind.ROOTLESS,
        isolation_mode=BuilderIsolationMode.UNAVAILABLE,
        isolation_note="Rootless Docker daemon socket is not accessible.",
        image_exists_fn=True,
    )
    app.state.runtime_factory = factory

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            unauth = await client.get("/api/v1/executions/adapters")
            assert unauth.status_code == 401

            headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
            resp = await client.get("/api/v1/executions/adapters", headers=headers)

        assert resp.status_code == 200
        factory.builder.assert_called_once_with(
            allow_rootful_constrained_build=settings.allow_rootful_constrained_build
        )
        factory.runtime.assert_called_once_with()

        data = resp.json()
        assert data["builder_isolation_mode"] == "unavailable"
        by_id = {item["tool_id"]: item for item in data["items"]}
        assert by_id["mock-scanner"]["ready"] is False
        assert by_id["mock-scanner"]["readiness_reason_code"] == "RUNTIME_UNAVAILABLE"
        assert by_id["shannon"]["ready"] is False
        assert by_id["shannon"]["readiness_reason_code"] == "RUNTIME_UNAVAILABLE"
    finally:
        await db_mgr.dispose()


@pytest.mark.asyncio
async def test_execution_adapters_rootful_mode_marks_mock_ready_and_shannon_blocked(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'adapters_rootful.db'}"
    db_mgr = DatabaseManager(db_url)
    settings = Settings(
        env="testing",
        database_url=db_url,
        work_dir=tmp_path,
        api_token=TEST_API_TOKEN,
        container_runtime=RuntimeKind.ROOTFUL,
    )
    app = create_app(settings=settings, db_manager=db_mgr, enable_execution_worker=False)
    app.state.runtime_factory = _mock_factory(
        selected=RuntimeKind.ROOTFUL,
        isolation_mode=BuilderIsolationMode.ROOTFUL_DOCKER_CONSTRAINED,
        isolation_note="ROOTLESS_BUILDER_REQUIRED: Host Docker daemon is rootful.",
        image_exists_fn=lambda image_ref: "mock-scanner" in image_ref,
    )

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
            resp = await client.get("/api/v1/executions/adapters", headers=headers)

        assert resp.status_code == 200
        data = resp.json()
        assert data["builder_isolation_mode"] == "rootful_docker_constrained"
        by_id = {item["tool_id"]: item for item in data["items"]}
        assert by_id["mock-scanner"]["ready"] is True
        assert by_id["mock-scanner"]["is_simulated"] is True
        assert by_id["mock-scanner"]["readiness_reason_code"] == "READY"
        assert by_id["shannon"]["ready"] is False
        assert by_id["shannon"]["readiness_reason_code"] == "ROOTLESS_DOCKER_REQUIRED"
    finally:
        await db_mgr.dispose()


@pytest.mark.asyncio
async def test_execution_adapters_rootless_with_images_keeps_shannon_not_implemented(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'adapters_rootless_ready.db'}"
    db_mgr = DatabaseManager(db_url)
    settings = Settings(
        env="testing",
        database_url=db_url,
        work_dir=tmp_path,
        api_token=TEST_API_TOKEN,
        container_runtime=RuntimeKind.ROOTLESS,
    )
    app = create_app(settings=settings, db_manager=db_mgr, enable_execution_worker=False)
    app.state.runtime_factory = _mock_factory(
        selected=RuntimeKind.ROOTLESS,
        isolation_mode=BuilderIsolationMode.ROOTLESS_DOCKER,
        isolation_note="Host Docker daemon runs in rootless mode.",
        image_exists_fn=True,
    )

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
            resp = await client.get("/api/v1/executions/adapters", headers=headers)

        assert resp.status_code == 200
        data = resp.json()
        assert data["builder_isolation_mode"] == "rootless_docker"
        by_id = {item["tool_id"]: item for item in data["items"]}
        assert by_id["mock-scanner"]["ready"] is True
        assert by_id["mock-scanner"]["readiness_reason_code"] == "READY"
        assert by_id["shannon"]["ready"] is False
        assert by_id["shannon"]["readiness_reason_code"] == "RUNTIME_NOT_IMPLEMENTED"
    finally:
        await db_mgr.dispose()


@pytest.mark.asyncio
async def test_execution_adapters_rootless_missing_images_reports_image_not_built(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'adapters_missing.db'}"
    db_mgr = DatabaseManager(db_url)
    settings = Settings(
        env="testing",
        database_url=db_url,
        work_dir=tmp_path,
        api_token=TEST_API_TOKEN,
        container_runtime=RuntimeKind.ROOTLESS,
    )
    app = create_app(settings=settings, db_manager=db_mgr, enable_execution_worker=False)
    app.state.runtime_factory = _mock_factory(
        selected=RuntimeKind.ROOTLESS,
        isolation_mode=BuilderIsolationMode.ROOTLESS_DOCKER,
        isolation_note="Host Docker daemon runs in rootless mode.",
        image_exists_fn=False,
    )

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
            resp = await client.get("/api/v1/executions/adapters", headers=headers)

        assert resp.status_code == 200
        by_id = {item["tool_id"]: item for item in resp.json()["items"]}
        assert by_id["mock-scanner"]["ready"] is False
        assert by_id["mock-scanner"]["readiness_reason_code"] == "IMAGE_NOT_BUILT"
        assert by_id["shannon"]["ready"] is False
        assert by_id["shannon"]["readiness_reason_code"] == "IMAGE_NOT_BUILT"
    finally:
        await db_mgr.dispose()
