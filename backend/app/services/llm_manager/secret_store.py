"""OS keyring secret store with explicit development env overrides (ADR-011).

Security invariants:
- Never writes plaintext secrets to SQLite, logs, reports, Docker layers, or repo files.
- Primary storage uses the OS keyring (Linux `secret-tool` / libsecret or Python `keyring`
  if installed).
- Explicit development/headless override reads `CYBERSENTINEL_SECRET_<SAFE_REF>` from env.
- Fails closed when storing a secret if no OS keyring backend is available (never falls
  back to plaintext disk storage).
- Provides deterministic secret redaction for logs, error messages, and LLM prompts.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Protocol

from app.core.exceptions import ServiceUnavailableError, ValidationAppError

_SAFE_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]{2,95}$")
_KEYRING_SERVICE = "ai.cybersentinel.desktop"

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"(?i)(authorization:\s*bearer\s+)[^\s\"']+"),
    re.compile(r"(?i)(api[_-]?key\s*[:=]\s*['\"]?)[^\s'\",;]+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
)


def validate_secret_ref(secret_ref: str) -> str:
    cleaned = secret_ref.strip().lower()
    if not _SAFE_REF_RE.match(cleaned):
        raise ValidationAppError("Invalid secret_ref format.")
    return cleaned


def redact_secrets(text: str, *, extra_secrets: tuple[str, ...] = ()) -> str:
    """Deterministically redact known secret patterns and explicit secret literals."""
    redacted = text
    for literal in extra_secrets:
        if literal and len(literal) >= 6:
            redacted = redacted.replace(literal, "[REDACTED]")
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 1:
            redacted = pat.sub(r"\1[REDACTED]", redacted)
        else:
            redacted = pat.sub("[REDACTED]", redacted)
    return redacted


class SecretStore(Protocol):
    """Protocol for secure credential storage and retrieval."""

    def set_secret(self, secret_ref: str, secret_value: str) -> None: ...

    def get_secret(self, secret_ref: str) -> str | None: ...

    def delete_secret(self, secret_ref: str) -> None: ...

    def has_secret(self, secret_ref: str) -> bool: ...


class OSKeyringSecretStore:
    """OS keyring store (via libsecret `secret-tool`) with explicit env-var dev overrides."""

    def __init__(self, *, env_prefix: str = "CYBERSENTINEL_SECRET_") -> None:
        self._env_prefix = env_prefix

    def _env_var_name(self, secret_ref: str) -> str:
        safe = validate_secret_ref(secret_ref)
        normalized = re.sub(r"[^A-Z0-9]", "_", safe.upper())
        return f"{self._env_prefix}{normalized}"

    def _secret_tool_bin(self) -> str | None:
        return shutil.which("secret-tool")

    def set_secret(self, secret_ref: str, secret_value: str) -> None:
        safe = validate_secret_ref(secret_ref)
        if not isinstance(secret_value, str) or not secret_value.strip():
            raise ValidationAppError("Secret value must be non-empty.")

        binary = self._secret_tool_bin()
        if binary is None:
            raise ServiceUnavailableError(
                "OS keyring backend (secret-tool / libsecret) is unavailable. "
                "Install libsecret-tools or configure an explicit development environment override "
                f"via {self._env_var_name(safe)}."
            )
        proc = subprocess.run(  # noqa: S603 - fixed binary + argv, no shell
            [
                binary,
                "store",
                f"--label=CyberSentinelAI ({safe})",
                "service",
                _KEYRING_SERVICE,
                "account",
                safe,
            ],
            input=secret_value.strip(),
            text=True,
            capture_output=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode != 0:
            raise ServiceUnavailableError(
                "OS keyring failed to store credential. Ensure the desktop keyring daemon "
                f"is unlocked or use explicit env override {self._env_var_name(safe)}."
            )

    def get_secret(self, secret_ref: str) -> str | None:
        safe = validate_secret_ref(secret_ref)
        # Explicit dev/headless override takes precedence when set
        env_val = os.environ.get(self._env_var_name(safe))
        if env_val is not None and env_val.strip():
            return env_val.strip()

        binary = self._secret_tool_bin()
        if binary is None:
            return None
        proc = subprocess.run(  # noqa: S603 - fixed binary + argv, no shell
            [binary, "lookup", "service", _KEYRING_SERVICE, "account", safe],
            text=True,
            capture_output=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        return proc.stdout.strip()

    def delete_secret(self, secret_ref: str) -> None:
        safe = validate_secret_ref(secret_ref)
        binary = self._secret_tool_bin()
        if binary is None:
            return
        subprocess.run(  # noqa: S603 - fixed binary + argv, no shell
            [binary, "clear", "service", _KEYRING_SERVICE, "account", safe],
            text=True,
            capture_output=True,
            timeout=5.0,
            check=False,
        )

    def has_secret(self, secret_ref: str) -> bool:
        return self.get_secret(secret_ref) is not None


class InMemorySecretStore:
    """Deterministic in-memory SecretStore for isolated unit and integration tests."""

    def __init__(self) -> None:
        self._store: dict[str, str] = {}

    def set_secret(self, secret_ref: str, secret_value: str) -> None:
        safe = validate_secret_ref(secret_ref)
        if not secret_value.strip():
            raise ValidationAppError("Secret value must be non-empty.")
        self._store[safe] = secret_value.strip()

    def get_secret(self, secret_ref: str) -> str | None:
        safe = validate_secret_ref(secret_ref)
        return self._store.get(safe)

    def delete_secret(self, secret_ref: str) -> None:
        safe = validate_secret_ref(secret_ref)
        self._store.pop(safe, None)

    def has_secret(self, secret_ref: str) -> bool:
        safe = validate_secret_ref(secret_ref)
        return safe in self._store
