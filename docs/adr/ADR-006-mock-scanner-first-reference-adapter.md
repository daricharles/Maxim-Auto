# ADR-006: Mock Scanner as the First Reference Adapter

**Status:** Accepted  
**Date:** 2026-12-17  

## Context

CyberSentinelAI requires a typed **Tool Adapter contract** (`execution/adapters/`) decoupling the orchestrator from repository-specific tool behavior, as well as a hardened Docker runtime (`environment_manager`), external egress enforcement, live SSE monitoring, Emergency Stop, results normalization, and canonical reporting.

Building the initial end-to-end orchestration pipeline directly against a complex third-party offensive security tool (such as `nuclei`, `nikto`, or `sqlmap`) introduces external build fragility, large container image pulls, noisy non-deterministic findings, and heavy CPU/RAM usage on the 4-core / ~5.7–6.4 GiB available development workstation — obscuring whether failures stem from CyberSentinelAI's core orchestration/security plumbing or the third-party tool itself.

## Decision

Implement a **lightweight, deterministic mock security scanner** (packaged in a minimal non-root Alpine/Python container) as the **first reference `ToolAdapter`** for the initial end-to-end assessment workflow (Phase 6–8):

1. **Full Contract Exercise:** The mock scanner implements the complete production `ToolAdapter` contract (identity, pinned local/fixture commit metadata, capability profile, validated config schema, bounded CLI args, non-root Docker execution, read-only rootfs, dropped Linux capabilities, resource/timeout limits, structured raw output, parser, and cleanup).
2. **Deterministic Test Scenarios:** Supports safe, bounded test modes against a local deliberately vulnerable/mock HTTP fixture container — including emitting reproducible findings across all severities (`critical` through `minimal`), streaming structured log lines for SSE testing, simulating long-running execution for Emergency Stop (`stopping` → `stopped`) verification, attempting out-of-scope / host / metadata requests to prove external egress blocking, and simulating build/parse errors to verify failure handling.
3. **Real Tool Adapters Follow on Verified Plumbing:** Once the orchestrator, policy engine, container isolation, egress allowlist, Emergency Stop, and report generator are end-to-end verified against the mock scanner, vetted open-source tool adapters (e.g., `semgrep`/`trivy` or safe `nuclei` templates) will be added cleanly using the proven contract.

## Alternatives Considered

- **Start Immediately With `nuclei` or `trivy`:** Rejected because downloading large template/vulnerability databases, debugging upstream CLI quirks, and managing variable scan runtimes would slow early verification and risk masking core security-boundary bugs.
- **In-Process Python Stub Without Docker:** Rejected because it would fail to exercise real container isolation (`--cap-drop=ALL`, non-root UID, read-only rootfs, PID/RAM limits, `--internal` Docker network egress controls, and Emergency Stop container termination).

## Consequences

- **Positive:** Fast, deterministic, offline-capable, low-RAM (<64 MiB container) end-to-end and security-boundary tests; enables explicit negative testing (e.g., verifying that a misbehaving container attempting to hit `169.254.169.254` or an out-of-scope host is blocked externally).
- **Negative:** Does not deliver real-world vulnerability scanning value until a real tool adapter is registered in a subsequent increment; must ensure the mock scanner's simplicity does not hide edge cases like large raw outputs or messy parser errors (mitigated by including stress/malformed-output test modes).
