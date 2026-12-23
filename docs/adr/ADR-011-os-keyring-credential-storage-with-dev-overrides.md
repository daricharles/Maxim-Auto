# ADR-011: OS Keyring Credential Storage with Development Overrides

**Status:** Accepted. Amended by [ADR-019](ADR-019-service-account-key-management.md) (proposed): this decision remains in force for the desktop-user backend; for the `system_unix` service-account backend the keyring and environment overrides are superseded by ADR-019.  
**Date:** 2026-12-18  

## Context

Supporting provider-independent LLM integration (ADR-004) requires storing sensitive credentials such as Gemini, OpenAI, or Anthropic API keys on the operator's local workstation. Storing plaintext API keys in SQLite (`cybersentinel.db`), JSON configuration files, frontend state, or container environment variables creates unacceptable secret-leakage risks across backups, crash dumps, logs, and untrusted tool containers.

## Decision

Use the **operating system's secure credential store (OS keyring)** as the primary credential storage mechanism for packaged desktop installations, paired with explicit **environment-variable overrides** for development and headless workflows:

1. **Primary Storage (Packaged Desktop):** Store provider API keys in the host OS keyring (e.g., Linux Secret Service / libsecret, macOS Keychain, Windows Credential Manager) keyed by a non-sensitive provider credential reference ID. The SQLite `llm_providers` table stores only provider metadata and the opaque credential reference—never the secret value.
2. **Development / Headless Override:** Allow explicit configuration via backend environment variables (e.g., `CYBERSENTINEL_LLM_*` via `.env` or process environment) for local development, CI, and headless testing. Environment overrides must be clearly marked as non-persisted runtime overrides in provider status summaries.
3. **Zero Plaintext Persistence & Leakage:**
   - Never persist plaintext API keys in SQLite, tool configurations, frontend bundles, application logs, audit metadata, assessment reports, or evidence artifacts.
   - Never transmit provider API keys to the React frontend over Tauri IPC; the frontend may submit a new key for write-only storage and inspect only non-sensitive status metadata (e.g., `credential_configured: true`, masked fingerprint/last-4 if desired).
   - Never pass provider API keys into tool containers (see ADR-009).

## Alternatives Considered

- **Store Encrypted Keys in SQLite with a Local Keyfile:** Rejected as primary storage because managing an encryption key next to the database offers weaker protection than OS-managed keyrings and adds custom cryptographic key-management surface area.
- **Environment Variables Only:** Rejected for packaged desktop installations because desktop users expect in-app provider configuration without manually editing shell profiles or `.env` files.

## Consequences

- **Positive:** Protects provider secrets using native OS security boundaries while preserving ergonomic headless/dev workflows and strict secret isolation from SQLite, React, and containers.
- **Negative:** Requires testing OS keyring availability and surfacing clear fail-closed diagnostics on minimal Linux environments where no Secret Service daemon is running (falling back only to explicit user-configured environment overrides, never to plaintext SQLite storage).
