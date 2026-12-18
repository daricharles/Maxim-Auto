"""Pure domain models for LLM Providers, diagnostics, and Tool LLM Broker (Milestone 2).

Security invariants:
- Plaintext API keys are NEVER stored in domain records, SQLite, logs, or frontend state.
- Local loopback endpoints (`127.0.0.1`, `::1`, `localhost`) are classified as `LOCAL`
  (permitted without external cloud consent per ADR-005); all remote endpoints are
  classified as `EXTERNAL_CLOUD` and require explicit consent.
- Tool LLM Broker tokens are short-lived, execution-scoped, budget-bounded, and
  immediately revocable (ADR-009).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from urllib.parse import urlsplit
from uuid import UUID

from app.core.exceptions import ValidationAppError

MAX_PROVIDER_NAME_LEN = 128
MAX_BASE_URL_LEN = 512
MAX_MODEL_NAME_LEN = 128


class LLMProviderKind(StrEnum):
    """Supported provider-independent LLM adapters (ADR-004)."""

    OPENAI_COMPATIBLE = "openai_compatible"  # LM Studio, Ollama, vLLM, OpenAI
    GEMINI = "gemini"
    CLAUDE_PROXY = "claude_proxy"  # Hardened loopback proxy only


class LLMProviderLocality(StrEnum):
    """Privacy locality classification per ADR-005."""

    LOCAL = "local"
    EXTERNAL_CLOUD = "external_cloud"


class LLMHealthStatus(StrEnum):
    """Structured connectivity diagnostic statuses."""

    UNKNOWN = "unknown"
    OK = "ok"
    CONNECTION_FAILED = "connection_failed"
    AUTH_FAILED = "auth_failed"
    UNSUPPORTED_MODEL = "unsupported_model"
    QUOTA_EXCEEDED = "quota_exceeded"
    CONSENT_REQUIRED = "consent_required"
    INVALID_CONFIG = "invalid_config"


def classify_provider_url(
    raw_url: str, *, kind: LLMProviderKind
) -> tuple[str, LLMProviderLocality]:
    """Validate provider base URL and deterministically classify LOCAL vs EXTERNAL_CLOUD."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValidationAppError("Provider base_url must be a non-empty URL.")
    cleaned = raw_url.strip().rstrip("/")
    if len(cleaned) > MAX_BASE_URL_LEN:
        raise ValidationAppError(f"Provider base_url exceeds {MAX_BASE_URL_LEN} characters.")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValidationAppError("Provider base_url must not contain whitespace or control chars.")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValidationAppError("Provider base_url must use http:// or https://.")
    if parsed.username is not None or parsed.password is not None:
        raise ValidationAppError("Provider base_url must not embed credentials.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValidationAppError("Provider base_url is missing a hostname.")

    is_loopback = host in {"localhost", "127.0.0.1", "::1"}
    if not is_loopback:
        try:
            addr = ipaddress.ip_address(host)
            is_loopback = addr.is_loopback
        except ValueError:
            is_loopback = False

    if kind is LLMProviderKind.CLAUDE_PROXY and not is_loopback:
        raise ValidationAppError(
            "Claude proxy provider must bind strictly to a loopback address (127.0.0.1/localhost)."
        )
    if not is_loopback and scheme != "https":
        raise ValidationAppError("Non-local external LLM providers must use https://.")

    locality = LLMProviderLocality.LOCAL if is_loopback else LLMProviderLocality.EXTERNAL_CLOUD
    return cleaned, locality


def _require_uuid(value: str, field_name: str) -> str:
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise ValidationAppError(f"{field_name} must be a canonical UUID.") from exc
    if str(parsed) != value:
        raise ValidationAppError(f"{field_name} must be a lowercase canonical UUID.")
    return value


@dataclass(frozen=True, slots=True)
class LLMProviderRecord:
    """Persisted non-secret metadata for a configured LLM provider."""

    id: str
    name: str
    provider_kind: LLMProviderKind
    locality: LLMProviderLocality
    base_url: str
    default_model: str
    credential_ref: str | None
    credential_configured: bool
    is_enabled: bool
    last_health_status: LLMHealthStatus
    last_health_error: str | None
    last_checked_at: datetime | None
    created_at: datetime
    updated_at: datetime

    def __post_init__(self) -> None:
        _require_uuid(self.id, "id")
        if not self.name.strip() or len(self.name.strip()) > MAX_PROVIDER_NAME_LEN:
            raise ValidationAppError(
                f"Provider name must be 1..{MAX_PROVIDER_NAME_LEN} characters."
            )
        if not self.default_model.strip() or len(self.default_model.strip()) > MAX_MODEL_NAME_LEN:
            raise ValidationAppError(f"default_model must be 1..{MAX_MODEL_NAME_LEN} characters.")

    @property
    def external_consent_required(self) -> bool:
        return self.locality is LLMProviderLocality.EXTERNAL_CLOUD


@dataclass(frozen=True, slots=True)
class LLMHealthCheckResult:
    """Structured result of testing connectivity/auth/model availability for a provider."""

    provider_id: str
    status: LLMHealthStatus
    detail: str
    available_models: tuple[str, ...]
    checked_at: datetime


@dataclass(frozen=True, slots=True)
class BrokerTokenLease:
    """Execution-scoped, short-lived Tool LLM Broker credential lease (ADR-009)."""

    token_id: str
    token_secret: str
    execution_id: str
    tool_id: str
    provider_id: str
    model: str
    max_requests: int
    max_tokens: int
    issued_at: datetime
    expires_at: datetime

    def is_expired(self, now: datetime | None = None) -> bool:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        return current >= self.expires_at
