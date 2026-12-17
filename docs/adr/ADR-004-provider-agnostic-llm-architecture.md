# ADR-004: Provider-Agnostic LLM Architecture

**Status:** Accepted  
**Date:** 2026-12-17  

## Context

The workspace includes a 97-line prototype script, `claude_proxy.py`, which binds `0.0.0.0:8765` with no authentication, executes the host `claude` CLI via `subprocess.Popen` with a hardcoded 600s timeout and blocking 20s retry, ignores HTTP request paths, leaks raw errors, and assumes Docker containers call `http://host.docker.internal:8765/complete` directly.

CyberSentinelAI requires:
- Safe, authenticated, cancellable LLM integration initiated **only** by the trusted backend (`AGENTS.md` prohibits untrusted tool containers from reaching host control services).
- Support for multiple LLM backends — including the existing local Claude CLI proxy workflow, Google Gemini API, and OpenAI-compatible/local inference servers (such as Ollama, vLLM, or LM Studio) to enable privacy-preserving local analysis.
- Strict separation between LLM assistance (explanation, classification, bounded repair proposals, summarization) and deterministic code (authorization, scope, Docker isolation, network allowlists, schema validation).

## Decision

Implement a **provider-agnostic `LLMProvider` abstraction** inside `backend/app/services/llm_manager/` while **preserving `claude_proxy.py` untouched** until a hardened replacement/adapter has been implemented and verified:

1. **Unified Internal Contract:** Define typed `LLMRequest` (system prompt, user prompt, model, optional JSON schema, token/temperature limits, timeout, cancellation token) and `LLMResponse` (content, validated parsed payload, provider, model, latency, token usage, proxy metadata) with a structured `LLMError` hierarchy (`AuthError`, `RateLimitError`, `TimeoutError`, `CancelledError`, `MalformedOutputError`, `ProviderUnavailableError`).
2. **Pluggable Adapters:**
   - `ClaudeProxyAdapter`: Connects over loopback (`127.0.0.1`) with bearer token auth to a hardened local proxy (or managed CLI wrapper) with model allowlisting, payload caps, concurrency limits, isolated `cwd`/env, non-agentic CLI flags, and active subprocess termination on cancellation.
   - `GeminiAdapter`: Async `httpx` client for the Google Gemini API supporting structured JSON outputs and OS-keyring API key storage.
   - `OpenAICompatibleAdapter`: Standard `/v1/chat/completions` + `/v1/models` client supporting local inference (Ollama/LM Studio/vLLM) and remote OpenAI-compatible endpoints.
3. **Shared Security Pipeline:** Every provider call passes through mandatory pre-dispatch secret redaction, prompt-injection untrusted-data framing, privacy consent checking (ADR-005), explicit timeouts/bounded retries, and post-response Pydantic schema validation.
4. **No Silent Unsafe Fallback:** Provider failures surface explicit typed errors rather than silently switching providers or lowering privacy protections.

## Alternatives Considered

- **Use `claude_proxy.py` Directly From Backend and Containers:** Rejected due to critical security flaws (`0.0.0.0` unauthenticated exposure, container-to-host trust violation, non-cancellable 600s subprocesses) and lack of Gemini/local-model support.
- **Adopt a Heavyweight Multi-LLM Orchestration Framework (e.g., LangChain):** Rejected per `AGENTS.md` dependency rules — a small, typed `httpx` + Pydantic adapter layer is easier to audit, test, redact, and secure against prompt injection.
- **Delete `claude_proxy.py` Immediately:** Rejected to preserve the existing reference implementation and backward compatibility until the hardened replacement is built and verified in Phase 4.

## Consequences

- **Positive:** Supports Claude, Gemini, OpenAI, and private local models behind one auditable security boundary; prevents untrusted tool containers from reaching host LLM credentials; supports fast cancellation on Emergency Stop.
- **Negative:** Requires maintaining three thin provider adapters and their mocked unit test suites; keeping `claude_proxy.py` during early phases requires documenting clearly that it must **not** be run exposed in production until hardened.
