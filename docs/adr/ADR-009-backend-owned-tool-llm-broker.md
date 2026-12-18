# ADR-009: Backend-Owned Tool LLM Broker

**Status:** Accepted  
**Date:** 2026-12-18  

## Context

Third-party AI-driven autonomous penetration-testing tools (such as ARTEX) invoke Large Language Models during an assessment to plan steps, interpret responses, and synthesize findings. The legacy prototype `claude_proxy.py` binds unauthenticated on `0.0.0.0:8765` and expects Docker containers to call `http://host.docker.internal:8765/complete` directly.

Allowing untrusted tool containers to hold real LLM provider API keys or to reach unauthenticated host services violates CyberSentinelAI's isolation boundary, risks credential exfiltration, bypasses external data-sharing privacy controls (ADR-005), prevents cost/token bounding, and cannot be revoked cleanly during Emergency Stop.

## Decision

Introduce a **backend-owned Tool LLM Broker** inside `backend/app/services/llm_manager/` as the sole permitted mechanism for containerized tools to invoke LLM providers during an execution:

1. **Zero Provider Secrets in Containers:** Tool containers never receive real provider API keys, OAuth tokens, or direct access to host CLI binaries.
2. **Short-Lived Execution-Scoped Credentials:** For each authorized execution that requires LLM access, the backend mints a single-execution ephemeral bearer token bound to `(execution_id, assessment_id, engagement_id, provider_id, model_id)`.
3. **Provider-Independent Mediation:** The broker exposes a narrow, provider-independent API endpoint reachable only from the execution's isolated container network and translates requests through the configured `LLMProvider` adapter (ADR-004).
4. **Policy, Privacy & Budget Enforcement:** Every brokered call deterministically enforces:
   - Active execution state (rejects calls immediately if the execution is cancelling, cancelled, timed out, or completed).
   - Engagement-level external-LLM data-sharing consent (ADR-005) when targeting non-local cloud providers.
   - Configurable per-execution request-count, token, payload-size, and timeout budgets.
   - Deterministic secret redaction on outbound prompts before external dispatch.
5. **Immediate Revocation & Auditability:** Emergency Stop or execution termination immediately revokes the execution's broker token and aborts in-flight upstream requests. All brokered calls record provider, model, latency, token usage, budget state, and consent metadata (never plaintext secrets) in the audit trail.
6. **No Policy Bypass:** The broker only mediates LLM inference; it must never serve as a general-purpose HTTP proxy, bypass target authorization or scope enforcement, or allow LLM outputs to authorize out-of-scope network actions.

## Alternatives Considered

- **Inject Provider API Keys into Tool Containers via Environment Variables:** Rejected because any compromised or malicious tool could exfiltrate or abuse host credentials, ignore budgets, and bypass ADR-005 privacy controls.
- **Direct Container Access to `claude_proxy.py` on `host.docker.internal`:** Rejected due to unauthenticated exposure, lack of per-execution identity/revocation, and violation of host-control isolation.
- **Forbid In-Container LLM Calls Entirely:** Rejected because existing autonomous pentesting tools like ARTEX are architected to call an LLM endpoint from inside their own runtime loop.

## Consequences

- **Positive:** Enables safe orchestration of third-party AI-driven pentesting tools with any configured local or cloud LLM provider while preserving credential isolation, privacy compliance, cost control, and instant Emergency Stop revocation.
- **Negative:** Requires managing a dedicated broker listener/route isolated to the execution network and translating common API dialects (e.g., OpenAI-compatible or Anthropic-compatible tool clients) cleanly to the internal `LLMProvider` abstraction.
