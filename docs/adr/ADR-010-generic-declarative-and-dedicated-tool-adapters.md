# ADR-010: Generic Declarative Adapters and Dedicated Adapters

**Status:** Accepted  
**Date:** 2026-12-18  

## Context

CyberSentinelAI currently uses a closed, in-memory `ClosedScannerRegistry` (`backend/app/domain/scanners.py`) containing only `MockScannerAdapter`. To support a growing ecosystem of third-party AI-driven penetration-testing repositories without hardcoding every repository into the orchestrator—and without allowing untrusted repositories to execute arbitrary Python code inside the trusted backend—the platform needs a safe, extensible adapter architecture.

## Decision

Support **two complementary adapter tiers** behind a single typed `ToolAdapter` contract:

1. **Generic Declarative Adapters:**
   - Generated or configured from static repository inspection metadata (image digest, entrypoint/command template, validated configuration JSON schema, capability declarations, required network/LLM policies, resource limits, and output format/parser mapping).
   - Stored as structured declarative manifests persisted in the Tool Registry rather than executable Python code.
   - Treated as **untrusted input** until they pass strict schema validation, capability validation, policy compliance checks, and explicit operator approval.
2. **Dedicated Application-Managed Adapters:**
   - First-party Python adapters authored, reviewed, and shipped within CyberSentinelAI (`execution/adapters/`) for tools requiring specialized argument construction, multi-step interaction, or custom result parsing (including `MockScannerAdapter` as the permanent deterministic reference/test adapter per ADR-006, and future flagship tool integrations).
3. **Strict Trust Boundary:**
   - Imported repositories must **never** be allowed to register arbitrary Python modules, dynamically import host code, or inject executable adapter logic into the trusted backend process.
   - Neither generic nor dedicated adapters may alter engagement policy, expand target scope, weaken container isolation, or bypass Checkpoint A/B and prelaunch verification.
   - Both adapter tiers execute exclusively inside isolated containers managed by the Isolated Runtime Manager.

## Alternatives Considered

- **Dedicated Python Adapter Required for Every Tool:** Rejected because it would prevent operators from onboarding newly discovered GitHub pentesting repositories without writing and shipping backend Python code.
- **Dynamic Python Plugin Loading from Imported Repositories:** Rejected as a critical remote-code-execution risk in the trusted backend process.

## Consequences

- **Positive:** Enables rapid onboarding of arbitrary compatible repositories via reviewed declarative manifests while retaining first-class custom integration quality for flagship tools and zero untrusted code execution in the backend.
- **Negative:** Requires designing a strict, versioned declarative manifest schema and safe output-parser pipeline (e.g., JSON/SARIF/XML/structured text extractors) with bounded resource/size limits.
