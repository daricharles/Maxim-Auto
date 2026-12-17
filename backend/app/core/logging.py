"""Structured JSON logging and sensitive-data redaction utilities."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

REDACTED_VALUE = "[REDACTED]"

_SENSITIVE_KEY_FRAGMENTS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
    "credential",
    "access_key",
    "client_secret",
    "session_key",
)

_SENSITIVE_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Bearer / Basic auth header values
    re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*"),
    # OpenAI / Anthropic-style keys (sk-...)
    re.compile(r"\bsk-[A-Za-z0-9\-_]{12,}\b"),
    # Google / Gemini API keys (AIza...)
    re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
    # PEM private keys
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    # Embedded URL credentials (scheme://user:pass@host)
    re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s:@]+):([^/\s@]+)@"),
)

_RESERVED_LOG_RECORD_FIELDS: frozenset[str] = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a dictionary key likely holds a secret or credential."""
    lowered = key.lower().replace("-", "_")
    return any(fragment in lowered for fragment in _SENSITIVE_KEY_FRAGMENTS)


def redact_text(text: str) -> str:
    """Scrub common secret patterns from a free-form string."""
    redacted = text
    for index, pattern in enumerate(_SENSITIVE_VALUE_PATTERNS):
        if index == 4:
            redacted = pattern.sub(rf"\1{REDACTED_VALUE}@", redacted)
        else:
            redacted = pattern.sub(REDACTED_VALUE, redacted)
    return redacted


def redact_sensitive_data(value: Any, *, max_depth: int = 8) -> Any:
    """Recursively sanitize dicts, lists, and strings to prevent secret leakage."""
    if max_depth <= 0:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if is_sensitive_key(key_str):
                sanitized[key_str] = REDACTED_VALUE
            else:
                sanitized[key_str] = redact_sensitive_data(v, max_depth=max_depth - 1)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [redact_sensitive_data(item, max_depth=max_depth - 1) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_text(str(value))


class JsonLogFormatter(logging.Formatter):
    """Emit structured, single-line UTC JSON log records with secret redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }

        extra_context: dict[str, Any] = {}
        for key, value in record.__dict__.items():
            if key not in _RESERVED_LOG_RECORD_FIELDS and not key.startswith("_"):
                extra_context[key] = value

        if extra_context:
            payload["context"] = redact_sensitive_data(extra_context)

        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))

        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(log_level: str = "INFO") -> None:
    """Configure application-wide structured JSON logging."""
    level = getattr(logging, log_level.upper(), logging.INFO)

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(level)
    root_logger.addHandler(handler)

    # Align uvicorn loggers without duplicating output
    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(logger_name)
        uv_logger.handlers.clear()
        uv_logger.propagate = True
        uv_logger.setLevel(level)
