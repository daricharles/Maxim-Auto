# ADR-013: Multi-Tool Orchestration Architecture

**Status:** Accepted  
**Date:** 2026-12-18  

## Context

CyberSentinelAI is an orchestration platform for discovering, analyzing, preparing, configuring, and orchestrating multiple independent third-party AI-driven autonomous penetration-testing tools (such as ARTEX, PentAGI, Shannon, and other compatible open-source repositories) against explicitly authorized targets.

The existing Phase 3C/3D persistence model was built for single-tool verification:
- `AssessmentModel` (`backend/app/domain/assessments.py`) represents one Checkpoint A policy-gated request (`POLICY_VERIFIED`, `POLICY_DENIED`, `POLICY_INDETERMINATE`, `CANCELLED`) with `allows_execution = False`.
- `AssessmentExecutionModel` (`backend/app/db/models/execution.py`) models one execution attempt linked to `assessment_id`, but enforces a partial unique index `uq_assessment_executions_one_active` on `(assessment_id)` that permits at most **one active execution per assessment** at any time.

Treating one assessment as strictly one tool execution prevents operators from selecting multiple prepared tools for a single authorized assessment, independently monitoring or cancelling individual tools, preserving partial success when one tool fails, or generating a single consolidated multi-tool report.

## Decision

Establish **multi-tool orchestration as a first-class architectural capability** using the smallest coherent extension of the existing audited persistence and policy foundation:

1. **Parent / Child Orchestration Hierarchy (`Assessment` → `AssessmentRun` → `AssessmentExecution`):**
   - **`Assessment` (Retained Checkpoint A Parent):** Remains the immutable Checkpoint A policy-gated entity binding one engagement, one authorized target, scope context, and `checkpoint_a_snapshot_id`. Its audited Phase 3C.1 state machine (`allows_execution = False`) is preserved intact without weakening existing SQLite triggers.
   - **`AssessmentRun` (New Parent Orchestration Entity):** Represents one multi-tool orchestration operation launched under a `POLICY_VERIFIED` Assessment. It records the selected tool plan, execution mode (`sequential` default, or `controlled_parallel`), concurrency limit, aggregate orchestration status (`queued`, `running`, `cancelling`, `completed`, `partial_success`, `failed`, `cancelled`), aggregate statistics, and consolidated report provenance.
   - **`AssessmentExecution` (Extended Child Execution):** Remains the per-tool execution record, extended with nullable `run_id`, `tool_slot_index`, `tool_profile_id`, `tool_environment_id`, `tool_commit_sha`, and `llm_provider_id`/`llm_model_id` (preserving backward compatibility with Phase 3D single-tool records). The partial unique index `uq_assessment_executions_one_active(assessment_id)` is evolved in the relevant migration so multiple child executions can coexist under one `AssessmentRun` while preventing duplicate active attempts for the same tool slot.
2. **Independent Per-Child Authorization, Isolation & Lifecycle:**
   - Checkpoint A validates the parent Assessment's engagement, target, authorization, exclusions, and policy context once at creation.
   - **Every child execution** independently undergoes fresh **Checkpoint B** evaluation when queued and fresh **`PrelaunchAuthorizationGate`** verification immediately before container launch (including fresh DNS resolution/pinning and authorization/revocation checks).
   - Every child execution runs in its own isolated container, per-job internal Docker network with non-bypassable egress control, ephemeral output volume, and (where required) execution-scoped Tool LLM Broker credential.
   - No implicit tool-to-tool communication, shared container filesystem, shared secrets, or cross-tool evidence access is permitted.
3. **Conservative Default Concurrency & Partial-Success Semantics:**
   - Default concurrency is **1** (sequential execution across selected tools) to respect workstation CPU/RAM limits (ADR-001). Controlled parallelism is supported architecturally behind configurable, resource-aware limits and tool compatibility checks.
   - Child executions fail, time out, or cancel independently. A failed or cancelled child never erases successful results or evidence from sibling executions; the parent `AssessmentRun` reports `partial_success` accurately.
   - Operators may cancel an individual child execution or trigger Emergency Stop on the entire `AssessmentRun` (cancelling all queued children, terminating all active containers, revoking their network/broker access, and verifying cleanup for each).
4. **Consolidated Results with Preserved Provenance:**
   - Results are collected independently per child execution, preserving raw output and SHA-256 evidence artifacts per tool.
   - Findings are normalized into a common schema while retaining `tool_id`, `tool_version`, `tool_commit_sha`, `execution_id`, and `evidence_id`.
   - Cross-tool duplicate detection flags likely overlapping findings without silently treating duplicates as independently verified vulnerabilities or overwriting differences in severity, confidence, or verification status.
   - Consolidated reports present both aggregate statistics and per-tool sections, keeping LLM-assisted interpretation strictly separate from primary tool evidence.

## Alternatives Considered

- **Force Multi-Tool Orchestration Directly onto `AssessmentModel` Statuses:** Rejected because adding `running`, `partial_success`, and `completed` directly to `AssessmentModel` would require rewriting the audited Phase 3C.1 Checkpoint A state machine and SQLite triggers and would conflate Checkpoint A authorization with runtime orchestration.
- **Keep Strictly One Tool Per Assessment and Require Separate Assessments Per Tool:** Rejected because it breaks the core product workflow (one authorized assessment orchestrating multiple tools with unified monitoring, cancellation, and consolidated reporting).
- **Build an Unrestricted Plugin/DAG Workflow Engine From Day 1:** Rejected as premature complexity violating ADR-001; a structured parent-run / child-execution model covers sequential and controlled-parallel multi-tool assessments cleanly and can add DAG dependencies later if needed.

## Consequences

- **Positive:** Makes multi-tool orchestration native without rewriting the audited Checkpoint A/B, Prelaunch Gate, CleanupVerifier, or EvidenceStore foundations; cleanly isolates per-tool failures, credentials, and network egress; enables consolidated multi-tool reporting in the first usable release.
- **Negative:** Requires introducing `assessment_runs` and relaxing the single-active-per-assessment index in Milestone 3/4, plus modeling parent/child monitoring and partial-success UI states in **Assessments** and **Execution Monitor**.
