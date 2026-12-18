# ADR-008: Hybrid Automatic and Manual Tool Management

**Status:** Accepted  
**Date:** 2026-12-18  

## Context

CyberSentinelAI discovers, analyzes, prepares, configures, and orchestrates third-party AI-driven autonomous penetration-testing tools imported from Git repositories (such as ARTEX and other compatible open-source tools). These imported repositories are the **tools** used to perform authorized assessments, not the targets being assessed.

Relying exclusively on manual setup creates high operational friction when evaluating new or updated tools, while fully unsupervised automatic import-and-execute workflows create severe supply-chain and host-compromise risks when dealing with untrusted third-party repositories.

## Decision

Adopt a **hybrid automatic and manual tool-management model** with explicit trust gates between discovery, preparation, approval, and execution:

1. **Automatic Workflows (Bounded & Deterministic):**
   - Automatic repository ingestion, commit SHA pinning, static file/manifest/Dockerfile/README inspection, capability classification, and risk analysis.
   - Automatic preparation of disposable, isolated build environments and health checks where policy permits.
   - Automatic bounded LLM-assisted diagnosis of build failures (subject to ADR-004 and ADR-005 consent/redaction rules), producing typed repair proposals rather than arbitrary shell execution.
2. **Manual Operator Controls:**
   - Operators can inspect every repository profile (clearly distinguishing author claims, source-observed facts, inferences, and unknowns with file-path evidence).
   - Operators can manually configure tool parameters, approve or reject tool registration and deployment, trigger environment rebuilds, switch pinned versions, and remove tools or environments.
3. **Hard Security Boundaries:**
   - Untrusted repository code, install hooks, package lifecycle scripts, and README commands must **never** execute on the host.
   - Automatic repository analysis or environment preparation **never** implies automatic trust or execution approval; a tool cannot run against any target until explicitly approved and bound to an authorized engagement.
   - Automatic steps must never bypass engagement authorization, scope enforcement, Checkpoint A/B, or prelaunch verification.

## Alternatives Considered

- **Fully Automatic Import-to-Execution:** Rejected because untrusted repositories could exploit build scripts, prompt-inject README instructions, or deploy unreviewed capabilities without operator oversight.
- **Strictly Manual Configuration Only:** Rejected because requiring manual Dockerfile authoring and manual dependency inspection for every repository undermines CyberSentinelAI's value as an AI-assisted tool-orchestration platform.

## Consequences

- **Positive:** Combines rapid, repeatable onboarding of third-party security tools with explicit operator accountability and defense-in-depth against supply-chain attacks.
- **Negative:** Requires modeling explicit tool and environment lifecycle states (`imported`, `analyzed`, `approved`/`rejected`, `building`, `ready`, `failed`, `removed`) and exposing both automated progress and manual override controls in the UI.
