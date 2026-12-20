"""Application startup, health, readiness, CORS, auth, and error-handling tests."""

from __future__ import annotations

from datetime import datetime

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.core.config import Settings
from app.db.session import DatabaseManager
from app.main import create_app
from tests.conftest import AUTH_HEADERS


@pytest.mark.asyncio
async def test_health_endpoint_returns_expected_payload(api_client: AsyncClient) -> None:
    response = await api_client.get("/api/v1/health")

    assert response.status_code == 200
    assert "X-Request-ID" in response.headers
    assert response.headers["X-Content-Type-Options"] == "nosniff"

    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "CyberSentinelAI"
    assert body["environment"] == "testing"
    assert isinstance(body["version"], str) and body["version"]
    parsed_ts = datetime.fromisoformat(body["timestamp"])
    assert parsed_ts.tzinfo is not None

    # Ensure sensitive configuration details are never leaked
    raw_text = response.text.lower()
    assert "sqlite" not in raw_text
    assert "database_url" not in raw_text
    assert "token" not in raw_text


@pytest.mark.asyncio
async def test_readiness_endpoint_verifies_live_database(api_client: AsyncClient) -> None:
    response = await api_client.get("/api/v1/ready")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ready"
    assert body["checks"] == {"database": "ok"}


@pytest.mark.asyncio
async def test_readiness_returns_503_when_database_check_fails(
    test_settings: Settings,
    migrated_db_manager: DatabaseManager,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _failing_check() -> bool:
        raise RuntimeError("simulated database failure with /secret/path.db")

    monkeypatch.setattr(migrated_db_manager, "check_connection", _failing_check)
    application = create_app(settings=test_settings, db_manager=migrated_db_manager)

    async with application.router.lifespan_context(application):
        transport = ASGITransport(app=application)
        async with AsyncClient(
            transport=transport, base_url="http://127.0.0.1:8000", headers=AUTH_HEADERS
        ) as client:
            response = await client.get("/api/v1/ready")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "not_ready"
    assert body["checks"] == {"database": "unavailable"}
    # Internal error details/paths must never be leaked
    assert "/secret/path.db" not in response.text
    assert "RuntimeError" not in response.text


@pytest.mark.asyncio
async def test_not_found_returns_consistent_error_shape(api_client: AsyncClient) -> None:
    response = await api_client.get("/api/v1/nonexistent-endpoint")

    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "http_404"
    assert body["error"]["request_id"] == response.headers["X-Request-ID"]


@pytest.mark.asyncio
async def test_unhandled_exception_does_not_leak_stack_trace(
    test_settings: Settings,
    migrated_db_manager: DatabaseManager,
) -> None:
    application = create_app(settings=test_settings, db_manager=migrated_db_manager)

    @application.get("/api/v1/_test_boom")
    async def _boom() -> dict[str, str]:
        raise RuntimeError("sensitive internal detail sk-secret1234567890")

    transport = ASGITransport(app=application, raise_app_exceptions=False)
    async with AsyncClient(
        transport=transport, base_url="http://127.0.0.1:8000", headers=AUTH_HEADERS
    ) as client:
        response = await client.get("/api/v1/_test_boom")

    assert response.status_code == 500
    body = response.json()
    assert body["error"]["code"] == "internal_server_error"
    assert body["error"]["message"] == "An unexpected internal error occurred."
    assert "Traceback" not in response.text
    assert "sk-secret1234567890" not in response.text
    assert "RuntimeError" not in response.text


@pytest.mark.asyncio
async def test_restrictive_cors_allows_configured_origin_and_blocks_unknown(
    api_client: AsyncClient,
) -> None:
    allowed = await api_client.get(
        "/api/v1/health",
        headers={"Origin": "http://127.0.0.1:5173"},
    )
    assert allowed.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"

    disallowed = await api_client.get(
        "/api/v1/health",
        headers={"Origin": "https://untrusted.example.com"},
    )
    assert "access-control-allow-origin" not in disallowed.headers


@pytest.mark.asyncio
async def test_api_token_protects_every_endpoint_including_health(
    temp_db_url: str,
    migrated_db_manager: DatabaseManager,
) -> None:
    protected_settings = Settings(
        _env_file=None,
        env="testing",
        database_url=temp_db_url,
        api_token=SecretStr("local-session-test-token-0123456789abcdef"),
    )
    application = create_app(settings=protected_settings, db_manager=migrated_db_manager)

    async with application.router.lifespan_context(application):
        transport = ASGITransport(app=application)
        async with AsyncClient(transport=transport, base_url="http://127.0.0.1:8000") as client:
            health = await client.get("/api/v1/health")
            assert health.status_code == 401

            missing_auth = await client.get("/api/v1/audit/events")
            assert missing_auth.status_code == 401
            assert "local-session-test-token-0123456789abcdef" not in missing_auth.text

            wrong_auth = await client.get(
                "/api/v1/audit/events",
                headers={"Authorization": "Bearer wrong-token"},
            )
            assert wrong_auth.status_code == 401

            valid_auth = await client.get(
                "/api/v1/audit/events",
                headers={"Authorization": "Bearer local-session-test-token-0123456789abcdef"},
            )
            assert valid_auth.status_code == 200
