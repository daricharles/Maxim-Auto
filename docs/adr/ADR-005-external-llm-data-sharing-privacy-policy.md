# ADR-005: External LLM Data-Sharing Privacy Policy

**Status:** Accepted  
**Date:** 2026-12-17  

## Context

CyberSentinelAI inspects untrusted and potentially proprietary source repositories, executes authorized security assessments, and collects raw scan outputs, logs, and vulnerability evidence. Sending private source code, target hostnames, vulnerability proof-of-concepts, or credential fragments to external cloud LLM APIs (Anthropic/Claude, Google Gemini, OpenAI) without explicit operator consent could violate client NDAs, rules of engagement, or internal security policies.

`AGENTS.md` explicitly mandates:
- *"Do not send private source code, scan output, credentials, or personal data to an external LLM unless the user has explicitly configured that data-sharing mode."*
- *"Prefer local models for private data where possible."*
- *"Redact credentials, cookies, tokens, private keys, and sensitive environment values before sending context to an external model."*

## Decision

Enforce a **disabled-by-default external LLM data-sharing policy** in the backend (`llm_manager` and `engagement_policy`):

1. **Default-Off External Transmission:** Transmitting repository contents, assessment logs, or findings to external cloud LLM providers is **disabled by default** (`CYBERSENTINEL_EXTERNAL_LLM_CONSENT_DEFAULT=false`).
2. **Explicit Per-Engagement / Explicit Policy Consent:** Before private code or assessment evidence may be sent to any non-local LLM provider, the operator must explicitly enable external LLM data sharing for that engagement/workflow and acknowledge the destination provider. This consent state is persisted and recorded in the audit log and assessment report metadata.
3. **Local Models Preferred & Allowed Locally:** Local loopback inference providers (e.g., local Ollama/LM Studio/vLLM via `OpenAICompatibleAdapter`) are classified as `local` rather than `external_cloud` (validated strictly against loopback addresses), enabling AI-assisted workflows without external egress.
4. **Mandatory Redaction & Minimization:** Even when external sharing is explicitly consented to, all outbound prompts pass through deterministic secret redaction (API keys, bearer tokens, cookies, PEM private keys, `.env` secrets, high-entropy credentials) and minimum-context truncation before transmission.
5. **Deterministic Core Independence:** Core assessment workflows (engagement validation, repository static profiling, Docker tool execution, raw evidence capture, canonical JSON/HTML reporting) remain fully functional when external LLM sharing is disabled.

## Alternatives Considered

- **Opt-Out Cloud Sharing (Enabled by Default with Redaction):** Rejected because regex/heuristic redaction cannot guarantee 100% removal of sensitive business logic or proprietary findings, and `AGENTS.md` strictly requires explicit user configuration before external transmission.
- **Ban All Cloud LLM Providers Permanently:** Rejected because operators working on permitted targets or sanitized summaries may legitimately choose Claude or Gemini when explicitly authorized by their engagement rules.

## Consequences

- **Positive:** Strong privacy-by-default posture aligned with enterprise pentesting NDAs and `AGENTS.md`; zero accidental leakage of client code or findings; full auditability of every external AI transmission.
- **Negative:** First-time cloud LLM users must explicitly opt in per engagement/setting; UI must clearly explain when LLM-assisted features (such as automated build repair or finding narrative summaries) are paused due to privacy mode and offer local-model or explicit opt-in paths.
