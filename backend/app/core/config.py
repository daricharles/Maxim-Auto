"""Centralized, validated application configuration.

Reads settings from environment variables (and optional `.env` file) using the
naming conventions established in `.env.example`. Never hardcodes secrets and
provides safe summaries for logging/diagnostics.
"""

from __future__ import annotations

import ipaddress
import json
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

ALLOWED_DB_SCHEMES: tuple[str, ...] = (
    "sqlite+aiosqlite",
    "sqlite",
    "postgresql+asyncpg",
    "postgresql",
)

DEFAULT_CORS_ORIGINS: list[str] = [
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "tauri://localhost",
    "http://tauri.localhost",
]


class Settings(BaseSettings):
    """Application settings validated at startup."""

    model_config = SettingsConfigDict(
        env_prefix="CYBERSENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application core
    app_name: str = "CyberSentinelAI"
    env: Literal["development", "testing", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    # Network & local desktop binding (loopback by default)
    backend_host: str = "127.0.0.1"
    backend_port: int = Field(default=8000, ge=1, le=65535)
    api_token: SecretStr | None = None
    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: list(DEFAULT_CORS_ORIGINS)
    )

    # Local storage & database
    database_url: str = "sqlite+aiosqlite:///./data/cybersentinel.db"
    sqlite_busy_timeout_ms: int = Field(default=5000, ge=100, le=60000)
    reports_dir: Path | None = None
    work_dir: Path = Path("./data/work")

    # Resource & privacy defaults (ADR-001, ADR-005)
    max_concurrent_assessments: int = Field(default=1, ge=1, le=4)
    external_llm_consent_default: bool = False
    allow_rootful_constrained_build: bool = False

    # Bounded DNS resolver configuration (Phase 3B.3 Stage 3)
    dns_nameservers: Annotated[list[str] | None, NoDecode] = None
    dns_query_timeout_seconds: float = Field(default=2.0, gt=0.0, le=2.0)
    dns_total_lifetime_seconds: float = Field(default=5.0, gt=0.0, le=5.0)
    dns_max_retries: int = Field(default=1, ge=0, le=1)
    dns_edns_payload_bytes: int = Field(default=1232, ge=512, le=1232)

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("env", mode="before")
    @classmethod
    def _normalize_env(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("backend_host")
    @classmethod
    def _validate_backend_host(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("backend_host must be a non-empty hostname or IP address")
        return cleaned

    @field_validator("api_token", mode="before")
    @classmethod
    def _empty_token_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("reports_dir", mode="before")
    @classmethod
    def _empty_path_to_none(cls, value: Any) -> Any:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("database_url")
    @classmethod
    def _validate_database_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("database_url must not be empty")
        parsed = urlsplit(cleaned)
        if parsed.scheme not in ALLOWED_DB_SCHEMES:
            allowed = ", ".join(ALLOWED_DB_SCHEMES)
            raise ValueError(
                f"Unsupported database_url scheme '{parsed.scheme}'. Allowed: {allowed}"
            )
        return cleaned

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _parse_cors_origins(cls, value: Any) -> Any:
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return []
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                if not isinstance(parsed, list):
                    raise ValueError("cors_origins JSON value must be a list")
                return [str(item).strip() for item in parsed if str(item).strip()]
            return [item.strip() for item in stripped.split(",") if item.strip()]
        return value

    @field_validator("cors_origins")
    @classmethod
    def _reject_wildcard_cors(cls, origins: list[str]) -> list[str]:
        for origin in origins:
            if origin == "*":
                raise ValueError("Wildcard '*' CORS origin is prohibited; specify explicit origins")
        return origins

    @field_validator("dns_nameservers", mode="before")
    @classmethod
    def _parse_dns_nameservers(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            if stripped.startswith("["):
                parsed = json.loads(stripped)
                if not isinstance(parsed, list):
                    raise ValueError("dns_nameservers JSON value must be a list")
                if not parsed:
                    raise ValueError("dns_nameservers override must not be an empty list")
                return [str(item) for item in parsed]
            return stripped.split(",")
        if isinstance(value, (list, tuple)):
            if not value:
                raise ValueError("dns_nameservers override must not be empty")
            return list(value)
        raise ValueError("dns_nameservers must be a list or comma-separated string of IP addresses")

    @field_validator("dns_nameservers")
    @classmethod
    def _validate_dns_nameservers(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        validated: list[str] = []
        for raw_ns in value:
            if not isinstance(raw_ns, str):
                raise ValueError("Each DNS nameserver must be a string IP address")
            cleaned = raw_ns.strip()
            if not cleaned or "%" in cleaned or "/" in cleaned:
                raise ValueError("DNS nameserver entries must not be blank or contain zone/prefix")
            try:
                addr = ipaddress.ip_address(cleaned)
            except ValueError as exc:
                raise ValueError(
                    "Each DNS nameserver override must be a valid IPv4 or IPv6 address"
                ) from exc
            validated.append(addr.compressed)
        if not validated:
            raise ValueError("dns_nameservers override must contain at least one valid IP")
        return validated

    @property
    def is_sqlite(self) -> bool:
        """Return True if the configured database URL targets SQLite."""
        return urlsplit(self.database_url).scheme.startswith("sqlite")

    @property
    def database_dialect(self) -> str:
        """Return a safe dialect label without credentials or filesystem paths."""
        return urlsplit(self.database_url).scheme

    def safe_summary(self) -> dict[str, Any]:
        """Return a non-sensitive configuration summary safe for logs."""
        return {
            "app_name": self.app_name,
            "env": self.env,
            "log_level": self.log_level,
            "backend_host": self.backend_host,
            "backend_port": self.backend_port,
            "api_token_configured": self.api_token is not None,
            "database_dialect": self.database_dialect,
            "sqlite_busy_timeout_ms": self.sqlite_busy_timeout_ms,
            "max_concurrent_assessments": self.max_concurrent_assessments,
            "external_llm_consent_default": self.external_llm_consent_default,
            "cors_origins_count": len(self.cors_origins),
            "dns_nameservers_override_configured": self.dns_nameservers is not None,
            "dns_query_timeout_seconds": self.dns_query_timeout_seconds,
            "dns_total_lifetime_seconds": self.dns_total_lifetime_seconds,
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached validated Settings instance."""
    return Settings()


def clear_settings_cache() -> None:
    """Clear the cached Settings instance (primarily for tests)."""
    get_settings.cache_clear()
