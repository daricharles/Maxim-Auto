"""Backend-owned Tool LLM Broker core (ADR-009).

Security invariants:
- Tool containers never receive real LLM provider API keys.
- Issues short-lived, execution-scoped bearer tokens bound to one
  `(execution_id, tool_id, provider_id, model)` tuple.
- Enforces ADR-005 external cloud consent, request/token budgets, immediate
  revocation on cancellation, and secret redaction on outbound prompts.
"""

from __future__ import annotations

import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from app.core.exceptions import ConflictError, UnauthorizedError, ValidationAppError
from app.domain.llm import BrokerTokenLease, LLMProviderLocality, LLMProviderRecord
from app.services.llm_manager.secret_store import redact_secrets


@dataclass
class _ActiveLeaseState:
    lease: BrokerTokenLease
    requests_used: int = 0
    tokens_used: int = 0
    revoked: bool = False
    external_consent_granted: bool = False


class ToolLLMBroker:
    """Manages execution-scoped, revocable, budget-bounded LLM credentials for tools."""

    def __init__(self, *, now_fn: Callable[[], datetime] | None = None) -> None:
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._leases: dict[str, _ActiveLeaseState] = {}

    def issue_execution_token(
        self,
        *,
        execution_id: str,
        tool_id: str,
        provider: LLMProviderRecord,
        model: str | None = None,
        external_consent_granted: bool = False,
        ttl_seconds: int = 900,
        max_requests: int = 50,
        max_tokens: int = 100_000,
    ) -> BrokerTokenLease:
        if not provider.is_enabled:
            raise ConflictError(f"LLM provider '{provider.name}' is disabled.")
        if provider.locality is LLMProviderLocality.EXTERNAL_CLOUD and not external_consent_granted:
            raise ConflictError(
                f"External cloud LLM provider '{provider.name}' requires explicit "
                "engagement data-sharing consent (ADR-005)."
            )
        if ttl_seconds < 10 or ttl_seconds > 3600:
            raise ValidationAppError("Broker token ttl_seconds must be within [10, 3600].")
        if max_requests < 1 or max_tokens < 256:
            raise ValidationAppError("Invalid broker budget limits.")

        now = self._now_fn().astimezone(UTC)
        token_id = str(uuid4())
        token_secret = f"csbrk_{secrets.token_urlsafe(32)}"
        lease = BrokerTokenLease(
            token_id=token_id,
            token_secret=token_secret,
            execution_id=execution_id,
            tool_id=tool_id,
            provider_id=provider.id,
            model=(model or provider.default_model).strip(),
            max_requests=max_requests,
            max_tokens=max_tokens,
            issued_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
        )
        self._leases[token_id] = _ActiveLeaseState(
            lease=lease,
            external_consent_granted=external_consent_granted,
        )
        return lease

    def verify_lease(
        self,
        *,
        token_id: str,
        token_secret: str,
        expected_execution_id: str | None = None,
    ) -> BrokerTokenLease:
        """Validate token, execution binding, revocation, and expiry without consuming budget."""
        state = self._leases.get(token_id)
        if state is None or not hmac.compare_digest(state.lease.token_secret, token_secret):
            raise UnauthorizedError("Invalid or unknown Tool LLM Broker credential.")
        if expected_execution_id is not None and state.lease.execution_id != expected_execution_id:
            raise UnauthorizedError(
                "Tool LLM Broker credential is not authorized for this execution."
            )
        if state.revoked:
            raise UnauthorizedError("Tool LLM Broker credential has been revoked.")
        if state.lease.is_expired(self._now_fn()):
            raise UnauthorizedError("Tool LLM Broker credential has expired.")
        return state.lease

    def authorize_and_consume(
        self,
        *,
        token_id: str,
        token_secret: str,
        prompt_text: str,
        estimated_tokens: int = 512,
        extra_secrets: tuple[str, ...] = (),
        expected_execution_id: str | None = None,
    ) -> tuple[BrokerTokenLease, str]:
        """Validate token, expiry, revocation, and budget; return redacted prompt text."""
        self.verify_lease(
            token_id=token_id,
            token_secret=token_secret,
            expected_execution_id=expected_execution_id,
        )
        state = self._leases[token_id]
        if state.requests_used + 1 > state.lease.max_requests:
            raise ConflictError("Tool LLM Broker request budget exceeded.")
        if state.tokens_used + estimated_tokens > state.lease.max_tokens:
            raise ConflictError("Tool LLM Broker token budget exceeded.")

        state.requests_used += 1
        state.tokens_used += estimated_tokens
        safe_prompt = redact_secrets(prompt_text, extra_secrets=extra_secrets)
        return state.lease, safe_prompt

    def revoke_execution_tokens(self, execution_id: str) -> int:
        """Immediately revoke all broker tokens associated with `execution_id`."""
        revoked_count = 0
        for state in self._leases.values():
            if state.lease.execution_id == execution_id and not state.revoked:
                state.revoked = True
                revoked_count += 1
        return revoked_count
