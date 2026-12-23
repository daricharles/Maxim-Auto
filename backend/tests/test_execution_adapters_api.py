"""Tests for authenticated GET /api/v1/executions/adapters readiness endpoint."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.core.config import Settings
from app.db.session import DatabaseManager
from app.domain.environments import BuilderIsolationMode
from app.main import create_app

TEST_API_TOKEN = "adapters-test-token-0123456789abcdef"


@pytest.mark.asyncio
async def test_execution_adapters_requires_auth_and_reports_honest_readiness(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'adapters.db'}"
    db_mgr = DatabaseManager(db_url)
    settings = Settings(
        env="testing",
        database_url=db_url,
        work_dir=tmp_path,
        api_token=TEST_API_TOKEN,
    )
    app = create_app(settings=settings, db_manager=db_mgr, enable_execution_worker=False)

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            unauth = await client.get("/api/v1/executions/adapters")
            assert unauth.status_code == 401

            headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}

            async def _fake_image_exists(_self: object, image_ref: str) -> bool:
                return "mock-scanner" in image_ref

            with (
                patch(
                    "app.api.v1.endpoints.executions.IsolatedDockerBuilder.detect_isolation_mode",
                    new=AsyncMock(
                        return_value=(
                            BuilderIsolationMode.UNAVAILABLE,
                            "Rootful Docker detected; rootless Docker is required.",
                        )
                    ),
                ),
                patch(
                    "app.api.v1.endpoints.executions.DockerCliRuntime.image_exists",
                    new=_fake_image_exists,
                ),
            ):
                resp = await client.get("/api/v1/executions/adapters", headers=headers)

            assert resp.status_code == 200
            data = resp.json()
            assert data["builder_isolation_mode"] == "unavailable"
            by_id = {item["tool_id"]: item for item in data["items"]}
            assert by_id["mock-scanner"]["ready"] is True
            assert by_id["mock-scanner"]["is_simulated"] is True
            assert by_id["mock-scanner"]["readiness_reason_code"] == "READY"
            assert by_id["shannon"]["ready"] is False
            assert by_id["shannon"]["readiness_reason_code"] == "ROOTLESS_DOCKER_REQUIRED"
    finally:
        await db_mgr.dispose()


@pytest.mark.asyncio
async def test_execution_adapters_reports_mock_not_ready_when_image_missing(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'adapters_missing.db'}"
    db_mgr = DatabaseManager(db_url)
    settings = Settings(
        env="testing",
        database_url=db_url,
        work_dir=tmp_path,
        api_token=TEST_API_TOKEN,
    )
    app = create_app(settings=settings, db_manager=db_mgr, enable_execution_worker=False)

    try:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
            with (
                patch(
                    "app.api.v1.endpoints.executions.IsolatedDockerBuilder.detect_isolation_mode",
                    new=AsyncMock(
                        return_value=(
                            BuilderIsolationMode.ROOTLESS_DOCKER,
                            "Rootless Docker detected.",
                        )
                    ),
                ),
                patch(
                    "app.api.v1.endpoints.executions.DockerCliRuntime.image_exists",
                    new=AsyncMock(return_value=False),
                ),
            ):
                resp = await client.get("/api/v1/executions/adapters", headers=headers)

            assert resp.status_code == 200
            by_id = {item["tool_id"]: item for item in resp.json()["items"]}
            assert by_id["mock-scanner"]["ready"] is False
            assert by_id["mock-scanner"]["readiness_reason_code"] == "IMAGE_NOT_BUILT"
            assert by_id["shannon"]["ready"] is False
            assert by_id["shannon"]["readiness_reason_code"] == "IMAGE_NOT_BUILT"
    finally:
        await db_mgr.dispose()
