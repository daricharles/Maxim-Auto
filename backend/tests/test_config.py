"""Configuration validation and secret-redaction tests."""

from __future__ import annotations

import json
import logging

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.logging import (
    REDACTED_VALUE,
    JsonLogFormatter,
    redact_sensitive_data,
    redact_text,
)


def test_default_configuration_is_valid_and_secure() -> None:
    settings = Settings(_env_file=None)

    assert settings.env == "development"
    assert settings.log_level == "INFO"
    assert settings.backend_host == "127.0.0.1"
    assert settings.backend_port == 8000
    assert settings.is_sqlite is True
    assert settings.sqlite_busy_timeout_ms == 5000
    assert settings.max_concurrent_assessments == 1
    assert settings.external_llm_consent_default is False
    assert settings.api_token is None
    assert "*" not in settings.cors_origins


def test_environment_variable_overrides_work(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CYBERSENTINEL_ENV", "production")
    monkeypatch.setenv("CYBERSENTINEL_LOG_LEVEL", "warning")
    monkeypatch.setenv("CYBERSENTINEL_BACKEND_PORT", "8123")
    monkeypatch.setenv(
        "CYBERSENTINEL_DATABASE_URL", "sqlite+aiosqlite:////srv/cybersentinel/custom.db"
    )
    monkeypatch.setenv("CYBERSENTINEL_API_TOKEN", "ephemeral-secret-token")
    monkeypatch.setenv(
        "CYBERSENTINEL_CORS_ORIGINS",
        "http://127.0.0.1:4173,tauri://localhost",
    )

    settings = Settings(_env_file=None)

    assert settings.env == "production"
    assert settings.log_level == "WARNING"
    assert settings.backend_port == 8123
    assert settings.database_url == "sqlite+aiosqlite:////srv/cybersentinel/custom.db"
    assert settings.api_token is not None
    assert settings.api_token.get_secret_value() == "ephemeral-secret-token"
    assert settings.cors_origins == ["http://127.0.0.1:4173", "tauri://localhost"]


@pytest.mark.parametrize(
    ("kwargs", "expected_field"),
    [
        ({"backend_port": 0}, "backend_port"),
        ({"backend_port": 70000}, "backend_port"),
        ({"log_level": "VERBOSE"}, "log_level"),
        ({"env": "staging"}, "env"),
        ({"database_url": "mysql://user:pass@localhost/db"}, "database_url"),
        ({"database_url": ""}, "database_url"),
        ({"cors_origins": ["*"]}, "cors_origins"),
        ({"max_concurrent_assessments": 0}, "max_concurrent_assessments"),
        ({"sqlite_busy_timeout_ms": 10}, "sqlite_busy_timeout_ms"),
    ],
)
def test_invalid_configuration_is_rejected(
    kwargs: dict[str, object],
    expected_field: str,
) -> None:
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, **kwargs)  # type: ignore[arg-type]

    error_fields = {str(err["loc"][0]) for err in exc_info.value.errors()}
    assert expected_field in error_fields


def test_secrets_are_excluded_from_safe_summary_and_json_logs() -> None:
    secret_token = "super-secret-session-token-99999"
    settings = Settings(
        _env_file=None,
        api_token=secret_token,
    )

    summary = settings.safe_summary()
    assert summary["api_token_configured"] is True
    assert secret_token not in json.dumps(summary)
    assert secret_token not in repr(settings)

    formatter = JsonLogFormatter()
    record = logging.LogRecord(
        name="app.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Outbound call with Authorization: Bearer mySecretJwt123 and sk-abc1234567890xyz",
        args=(),
        exc_info=None,
    )
    record.api_key = "AIzaSyDummyKeyValue123456789012345"
    record.nested = {"password": "hunter2", "safe": "ok"}

    formatted = formatter.format(record)
    parsed = json.loads(formatted)

    assert "mySecretJwt123" not in formatted
    assert "sk-abc1234567890xyz" not in formatted
    assert "AIzaSyDummyKeyValue" not in formatted
    assert "hunter2" not in formatted
    assert parsed["context"]["api_key"] == REDACTED_VALUE
    assert parsed["context"]["nested"]["password"] == REDACTED_VALUE
    assert parsed["context"]["nested"]["safe"] == "ok"


def test_redact_helpers_scrub_url_credentials_and_pem_keys() -> None:
    sample = (
        "postgresql://admin:s3cr3tpass@db.internal:5432/app "
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
    )
    scrubbed = redact_text(sample)

    assert "s3cr3tpass" not in scrubbed
    assert "MIIE..." not in scrubbed
    assert f"postgresql://{REDACTED_VALUE}@db.internal:5432/app" in scrubbed

    nested = redact_sensitive_data({"authorization": "Bearer xyz", "items": [{"token": "abc"}]})
    assert nested["authorization"] == REDACTED_VALUE
    assert nested["items"][0]["token"] == REDACTED_VALUE
