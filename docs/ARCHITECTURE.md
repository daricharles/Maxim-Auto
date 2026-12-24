# CyberSentinelAI — System Architecture Blueprint

**Status:** Authoritative Blueprint (supersedes historical Phase 0 planning in `PROJECT_RECONNAISSANCE.md`)  
**Last Updated:** 2026-12-18  
**Architecture Style:** Local-First, Hybrid-Ready Modular Monolith ([ADR-001](adr/ADR-001-local-first-hybrid-ready-architecture.md))

---

## 1. Product Definition

**CyberSentinelAI** is a local-first desktop **multi-tool orchestration platform** for discovering, analyzing, preparing, configuring, and orchestrating multiple independent third-party AI-driven autonomous penetration-testing tools obtained from Git repositories (candidate examples include ARTEX, PentAGI, Shannon, and other compatible open-source repositories; actual compatibility is established strictly through static inspection rather than assumed).

- **Imported repositories are the tools**, not the assessment targets. CyberSentinelAI orchestrates existing penetration-testing tools rather than replacing them.
- **Multi-tool orchestration is foundational ([ADR-013](adr/ADR-013-multi-tool-orchestration-architecture.md)):** An operator can import and prepare multiple independent tools in a central **Tool Library**, select one or multiple ready tools for a single authorized **Assessment**, run and monitor their independent child executions, and receive one consolidated report with full per-tool provenance.
- **Hybrid automatic and manual tool management ([ADR-008](adr/ADR-008-hybrid-automatic-and-manual-tool-management.md)):** Automated workflows handle bounded deterministic inspection and isolated environment preparation, while operators retain explicit inspection, configuration, approval, deployment, rebuild, and removal controls.
- **Mock Scanner Role ([ADR-006](adr/ADR-006-mock-scanner-first-reference-adapter.md)):** `mock-scanner` is retained permanently as a deterministic offline reference and regression adapter. It does **not** count toward the real tool integrations required for the first usable release.

---

## 2. Retained Security & Platform Foundation

The following implemented subsystems form CyberSentinelAI's verified security spine and must remain intact:

- **Desktop Shell & Authenticated IPC (`src-tauri/`):** Tauri 2 spawns the local FastAPI backend on loopback (`127.0.0.1`), runs Alembic migrations, injects an ephemeral per-session bearer token (`CYBERSENTINEL_API_TOKEN`), and mediates all frontend calls via a closed `BackendEndpoint` enum and strict `deny_unknown_fields` DTOs. Frontend JavaScript never accesses backend tokens or raw HTTP.
- **Deterministic Policy & DNS Engine (`backend/app/domain/`, `backend/app/services/engagement_policy/`):** Default-deny evaluation, RFC 3986 URL canonicalization, Tier 1 hard-blocked address classes, engagement-scoped `allow_private_targets` opt-in, scope exclusions, bounded `dnspython` resolution and IP pinning, SHA-256 canonical policy snapshots, and Checkpoint A / Checkpoint B orchestration.
- **Prelaunch Authorization Gate (`prelaunch_authorization.py`):** Fresh re-validation of authorization, scope, exclusions, and DNS immediately before any container launch; cached Checkpoint A/B results are never trusted as permanent launch authorization.
- **Execution Lifecycle & Cleanup Boundary (`executions.py`, `docker_runtime.py`, `execution_worker.py`):** Fail-closed execution state machine with SQLite integrity triggers, single-concurrency local worker with crash reconciliation, and authoritative `DockerCleanupVerifier` receipts.
- **Evidence Store & Audit Trail (`evidence_store.py`, `audit_service.py`):** Application-owned atomic SHA-256 evidence storage and append-only audit logging.
- **Crystalline UI (`frontend/`):** React 19 + TypeScript + MUI 7 Crystalline design system ([ADR-002](adr/ADR-002-cybersentinelai-branding-crystalline-design-system.md), [ADR-007](adr/ADR-007-desktop-theme-persistence-strategy.md)).

---

## 3. Eight Core Subsystems & Module Boundaries

CyberSentinelAI is organized as a modular monolith (`backend/app/`) with clear domain, service, repository, and runtime boundaries:

| # | Subsystem | Primary Modules | Core Responsibility |
|---|---|---|---|
| 1 | **Tool Intelligence & Repository Manager** | `domain/tools.py`, `services/repository_analyzer/` | Safe Git ingestion, commit pinning, static inspection, capability profiling, risk analysis, persistent Tool Library & readiness lifecycle. |
| 2 | **Tool Environment Manager** | `domain/environments.py`, `services/environment_manager/` | Disposable isolated build environments, image digest pinning, health checks, environment versioning, rebuild/cleanup, bounded LLM build-repair proposals. |
| 3 | **Engagement & Authorization Manager** | `domain/engagements.py`, `domain/source_targets.py`, `services/engagement_policy/` | Engagements, authorization records, revocation, network targets, separate source-code targets, exclusions, policy snapshots, Checkpoint A/B. |
| 4 | **LLM Provider Manager & Tool LLM Broker** | `domain/llm.py`, `services/llm_manager/` | Provider-agnostic LLM adapters, OS-keyring credential references, ADR-005 consent gate, redaction, prompt-injection framing, and backend-owned Tool LLM Broker. |
| 5 | **Execution Orchestrator** | `domain/assessments.py`, `domain/executions.py`, `services/orchestrator/`, `services/execution_worker.py` | Multi-tool `AssessmentRun` orchestration, compatibility validation, per-child Checkpoint B queueing & prelaunch gating, live progress/log streaming, per-child and full-assessment Emergency Stop. |
| 6 | **Isolated Runtime Manager** | `services/docker_runtime.py`, `execution/adapters/`, `execution/policies/` | `ToolAdapter` contract enforcement, per-child isolated container execution, independently enforced egress control, read-only source mounts, verified cleanup. |
| 7 | **Results Intelligence** | `domain/findings.py`, `services/results_analyzer/` | Independent per-child output parsing, canonical finding normalization, provenance tracking, cross-tool duplicate detection without false verification, optional LLM commentary (tagged as analysis). |
| 8 | **Reporting & Assessment History** | `domain/reports.py`, `services/report_generator/` | Consolidated multi-tool JSON and escaped HTML reports with individual tool sections, atomic export to OS-resolved Desktop/configured directory, immutable history, reruns, and diffs. |

**Deterministic vs. LLM Responsibility Rule:** Deterministic application code owns all authorization, scope, network egress, container isolation, credential, rate/budget, lifecycle, and schema-validation decisions. LLMs only assist with explanation, classification, bounded repair proposals, and summarization—never direct execution or policy modification.

---

## 4. Tool Library & Readiness Model

The **Tool Library** manages many independent repository-backed tools without introducing a premature marketplace or unrestricted plugin framework.

### 4.1 Tool Readiness Lifecycle
Every registered tool progresses through an explicit, audited lifecycle:

1. `imported` — Repository URL validated, cloned safely, and pinned to a commit SHA.
2. `analyzing` — Static-only inspection in progress.
3. `analysis_completed` — Capability profile, target compatibility, runtime/LLM requirements, and security warnings recorded.
4. `configuration_required` — Operator input required (e.g., reviewing declarative manifest, selecting LLM requirement, or resolving missing parameters).
5. `preparing_environment` — Isolated disposable build environment constructing the tool image.
6. `validating_environment` — Non-privileged startup and health checks executing against the pinned image digest.
7. `ready` — Environment validated, configuration valid, and explicitly approved by the operator; **only `ready` tools are selectable for assessments**.
8. `needs_attention` — Tool requires manual review (e.g., upstream update, expired health check, or warning acknowledgement).
9. `failed` — Analysis, build, or validation failed (diagnostics and optional bounded LLM repair proposals surfaced).
10. `disabled` — Manually disabled by the operator (excluded from assessment selection; history preserved).
11. `removed` — Soft-removed/cleaned up from active library while retaining immutable historical provenance for past assessments.

### 4.2 Per-Tool Metadata Record
Each tool in the Tool Library maintains its own independent record:
- Repository URL and immutable pinned commit SHA.
- Source analysis and capability profile (strictly separating author claims, source-observed facts with file paths, inferences, and unknowns).
- Supported target types (network targets and/or source-code targets).
- Runtime, dependency, and resource requirements (CPU, RAM, timeout, network mode).
- Environment configuration, pinned image digest (or equivalent environment identity), and health/readiness status.
- LLM integration requirements (whether the tool requires the Tool LLM Broker and compatible API dialect).
- Security warnings and risk analysis findings.
- Adapter binding (generic declarative manifest or dedicated adapter) and validated configuration schema.

---

## 5. Parent / Child Multi-Tool Orchestration Model

Per [ADR-013](adr/ADR-013-multi-tool-orchestration-architecture.md), CyberSentinelAI models multi-tool assessments through a three-level hierarchy that preserves the existing audited Checkpoint A/B foundation:

```text
Engagement (Authorization, Scope, Exclusions, Policy Settings, External LLM Consent)
 └── Assessment (Checkpoint A Parent — Immutable Target, Scope & Policy Context; allows_execution=False)
      └── AssessmentRun (Parent Orchestration Run — Selected Tools, Mode, Concurrency, Aggregate Status)
           ├── AssessmentExecution #1 (Child: Tool A — Independent Checkpoint B, Prelaunch, Container, Logs, Findings, Evidence)
           ├── AssessmentExecution #2 (Child: Tool B — Independent Checkpoint B, Prelaunch, Container, Logs, Findings, Evidence)
           └── AssessmentExecution #N (Child: Tool N — Independent Checkpoint B, Prelaunch, Container, Logs, Findings, Evidence)
```

### 5.1 Why `AssessmentRun` + Extended `AssessmentExecution`
- Preserves `AssessmentModel` (`backend/app/domain/assessments.py`) and its audited Checkpoint A state machine (`POLICY_VERIFIED`, `POLICY_DENIED`, `POLICY_INDETERMINATE`, `CANCELLED`) without altering Phase 3C SQLite triggers.
- Extends `AssessmentExecutionModel` (`backend/app/db/models/execution.py`) with nullable `run_id`, `tool_slot_index`, `tool_profile_id`, `tool_environment_id`, `tool_commit_sha`, and `llm_provider_id`/`llm_model_id` (retaining backward compatibility with Phase 3D single-tool records).
- Relaxes the Phase 3D single-active-per-assessment partial unique index (`uq_assessment_executions_one_active(assessment_id)`) to a per-tool-slot constraint (`(run_id, tool_slot_index)`), enabling multiple child executions under one `AssessmentRun` while preventing duplicate active attempts for the same tool slot.

### 5.2 Multi-Tool Execution Semantics
- **Single vs. Multiple Selected Tools:** Selecting 1 tool or N tools uses the exact same `AssessmentRun` → child `AssessmentExecution` pipeline.
- **Pre-Run Compatibility Validation:** Before creating an `AssessmentRun`, the orchestrator deterministically validates that every selected tool is `ready`, supports the assessment's target type (network vs. source-code), satisfies engagement policy (e.g., private-target opt-in, external LLM consent if a cloud provider is chosen), and fits within workstation resource ceilings. Incompatible tool combinations or unmet requirements are rejected with explicit explanations before launch.
- **Sequential Default & Controlled Parallelism:** Default concurrency is **1** (sequential execution across child executions) to protect workstation CPU/RAM. Controlled parallel execution is supported architecturally behind configurable, resource-aware concurrency limits and explicit tool compatibility flags (not every tool combination can safely run concurrently against the same target or workstation).
- **Overlapping Capabilities:** Tools with overlapping capabilities (e.g., two web/API scanners) may both be selected; each executes independently, and overlapping findings are flagged during results normalization rather than blocked.
- **Independent Failure & Partial Success:** Child executions have independent state machines. If Tool A fails, times out, or is policy-blocked, Tool B still runs to completion (unless the failure is an engagement-wide authorization revocation or operator Emergency Stop). The parent `AssessmentRun` accurately reports `partial_success` and never erases successful results or evidence from sibling executions.
- **Granular & Global Cancellation:**
  - *Cancel One Tool:* Cancels only that child `AssessmentExecution` (stops its container, revokes its network/broker token, verifies cleanup via `DockerCleanupVerifier`), leaving other queued/running children unaffected.
  - *Cancel Entire Assessment (Emergency Stop):* Transitions the `AssessmentRun` to `cancelling`, immediately cancels all queued children, terminates all active child containers, revokes all active egress routes and broker tokens, verifies cleanup for every child, and only reports `cancelled` once termination and cleanup are confirmed.
- **Timeout & Resource Exhaustion:** Each child enforces its own wall-clock timeout and container CPU/memory/PID/disk/output limits; hitting a limit terminates only that child (`timed_out` or `failed`) with verified cleanup and audit logging.
- **Application Shutdown & Crash Recovery:** On startup, `LocalExecutionWorker.reconcile_interrupted_on_startup()` reconciles every active child execution independently (`QUEUED` preserved while the authorization and session allow it; `PREPARING`/`RUNNING` verified cleaned up and marked `FAILED` without automatic retry; `CANCELLING` finalized via `DockerCleanupVerifier`) and recomputes parent `AssessmentRun` aggregate status.

### 5.3 Shared Target & Per-Child Authorization Enforcement
All child executions under an `Assessment` operate under the same authorized engagement and target scope:
- **Checkpoint A (Parent Assessment):** Validates engagement, target, authorization, exclusions, and policy snapshot once at Assessment creation.
- **Checkpoint B (Per Child Execution):** Evaluated independently for each child when queued, producing an immutable per-child Checkpoint B policy snapshot (ensuring authorization, exclusions, and DNS state are not stale when tools run sequentially over time).
- **Prelaunch Authorization Gate (Per Child Execution):** Executed immediately before each child container launches, performing fresh DNS resolution/pinning and re-reading authoritative engagement, authorization, revocation, and exclusion state.
- **Strict Scope & Inter-Tool Isolation:**
  - No tool, discovered URL, redirect, DNS response, or LLM suggestion may expand the parent's target scope, authorize new targets, or alter exclusions/ROE.
  - Every child execution has its own isolated container, per-job internal Docker network with independently enforced egress controls, ephemeral `/output` volume, and short-lived execution-scoped Tool LLM Broker token.
  - **Zero Implicit Tool-to-Tool Communication:** One tool container cannot reach another tool's container, network, secrets, filesystem, or evidence unless an explicitly designed and authorized data-sharing mechanism is introduced in a future phase.

---

## 6. Unified Assessment Workflow & Simplified Navigation

CyberSentinelAI provides **one continuous guided workflow** (**New Assessment**) so operators configure and launch an authorized multi-tool assessment without jumping across separate navigation pages for targets, engagements, authorization, tool selection, and execution launch.

### 6.1 Simplified Primary Navigation (6 Items)

| # | Navigation Item | Primary Responsibility |
|---|---|---|
| 1 | **Overview** | Operational summary, live metrics, backend/runtime health, and recent activity. |
| 2 | **New Assessment** | Single continuous guided stepper/wizard from target definition through validated launch. |
| 3 | **Assessments** | Active, completed, failed, and historical assessments, including the centralized **Assessment Monitor** (overall run progress and per-tool child execution controls). |
| 4 | **Tool Library** | Import, clone, statically analyze, prepare/validate environments, configure, approve, disable, and remove tools. |
| 5 | **Reports** | Individual per-tool and consolidated multi-tool reports, normalized findings, evidence verification, and JSON/HTML export. |
| 6 | **Settings** | LLM provider configuration (OS keyring / dev overrides), application preferences, export directory, resource ceilings, and global security settings. |

**Durable Entity Preservation:** Engagements and Targets remain durable first-class backend entities. Their creation, reuse, and editing are accessible inline inside **New Assessment** as well as through assessment detail views and management interfaces—preserving all existing engagement, target, authorization, and policy-settings functionality without forcing users to navigate away during assessment creation.

### 6.2 Six-Stage Guided Workflow (`New Assessment`)

The **New Assessment** experience is a single continuous stepper/wizard—**not** six separate navigation destinations:

1. **Stage 1 — Target and Scope:**
   - Enter a new target or select an existing durable target.
   - Support web applications, APIs, IP addresses, CIDR ranges, internal/external networks, and separate source-code targets (`local_directory`, `git_repository` per [ADR-012](adr/ADR-012-separate-source-code-target-model.md)).
   - Configure permitted scope and exclusions with target-type-specific inline validation.
2. **Stage 2 — Authorization and Rules of Engagement:**
   - Create a new engagement or reuse an existing one inline.
   - Provide authorization metadata (`authorization_reference`, `authorized_by`, `valid_from`, `valid_until`, notes).
   - Configure permitted testing activities, restrictions, testing windows, engagement policies (including explicit `allow_private_targets` opt-in where required), and external LLM data-sharing consent ([ADR-005](adr/ADR-005-external-llm-data-sharing-privacy-policy.md)).
   - Clearly surface authorization gaps and policy restrictions before continuing.
3. **Stage 3 — Select Pentesting Tools:**
   - Display tools from the **Tool Library** with capabilities, supported target types, readiness status, and compatibility indicators.
   - Allow selecting one or multiple tools for the same assessment.
   - Enforce that **only tools in the `ready` state** may be selected, explicitly explaining why unavailable or incompatible tools cannot be chosen.
4. **Stage 4 — Tool and LLM Configuration:**
   - Present conditional, schema-driven configuration forms for each selected tool (never showing irrelevant fields or assuming all tools require identical settings or an LLM).
   - Support per-tool LLM provider/model selection where the tool requires LLM access, handling credentials securely via OS-keyring references ([ADR-011](adr/ADR-011-os-keyring-credential-storage-with-dev-overrides.md)) and never exposing plaintext secrets.
   - Support reusing saved tool configurations where appropriate.
5. **Stage 5 — Review and Validate:**
   - Display a consolidated summary of target & scope, engagement & authorization, permitted activities & exclusions, selected tools, tool configurations, LLM providers/models, execution strategy (default sequential concurrency 1) & resource requirements, and outstanding warnings.
   - Perform **authoritative backend validation** via Rust-mediated IPC before enabling launch, with explicit operator confirmation prior to launching intrusive tests.
6. **Stage 6 — Launch and Monitor:**
   - Persist the authorized parent `Assessment` and `AssessmentRun` plus independently managed child `AssessmentExecution` records ([ADR-013](adr/ADR-013-multi-tool-orchestration-architecture.md)).
   - Transition directly into the centralized **Assessment Monitor** inside **Assessments**, displaying overall orchestration progress, individual child tool statuses/logs, per-tool cancellation, assessment-wide Emergency Stop, and partial-success preservation.

### 6.3 Guided UX Requirements
- Clear stepper progress indicator with **Back** and **Continue** navigation.
- Inline validation with actionable error messages and ability to review/edit earlier stages.
- Save-draft and resume-later support where feasible (drafts are strictly non-executing).
- Inline reuse of existing targets, engagements, and saved tool configurations.
- Conditional rendering of tool-specific and LLM-specific settings.
- Explicit confirmation before launching intrusive assessments.

### 6.4 Security Boundaries & Checkpoint Mapping in the Guided Workflow
The guided wizard is a **user-experience layer, not a security boundary**:
- **Drafts Never Grant Execution Permission:** Saved or in-progress wizard drafts hold configuration state only and can never launch containers or bypass policy gates.
- **State Invalidation on Edit:** Modifying target, authorization, scope, exclusions, or selected tools in an earlier stage immediately invalidates any prior Stage 5 validation result and requires fresh authoritative re-validation before launch.
- **No Step-Skipping Bypass:** Jumping directly to a later wizard step (or invoking IPC/API directly) cannot bypass prerequisites; Rust IPC and FastAPI independently enforce every domain, schema, authorization, and compatibility check.
- **Checkpoint A / Checkpoint B / Prelaunch Mapping:**
  - *Stages 1–4 (Draft / Inline Setup):* Performs non-executing field validation, target canonicalization, and compatibility previews; creates/updates durable Engagement, Target, and Authorization records as needed.
  - *Stage 5 (Authoritative Pre-Launch Review):* Runs authoritative dry-run/readiness verification against backend policy, tool readiness, and resource ceilings.
  - *Stage 6 — Parent Creation (**Checkpoint A**):* Evaluates and persists the immutable parent `Assessment` (`POLICY_VERIFIED` + `checkpoint_a_snapshot_id`, `allows_execution = False`) and creates the parent `AssessmentRun`.
  - *Stage 6 — Child Queueing (**Checkpoint B**):* Independently evaluates Checkpoint B for **each** selected tool, persisting an immutable per-child `checkpoint_b_snapshot_id` and queueing its `AssessmentExecution` (or recording `POLICY_BLOCKED`).
  - *Execution Start (**`PrelaunchAuthorizationGate`**):* Immediately before each child container starts, re-reads authoritative engagement/authorization/exclusion state and performs fresh DNS resolution and IP pinning; enforces per-child container isolation, non-bypassable egress controls, scoped Tool LLM Broker tokens, and verified cleanup.

---

## 7. Security Architecture & Trust Boundaries

```mermaid
flowchart LR
    UI["React Crystalline UI\n(No Tokens / No Direct HTTP)"] -->|"Typed Tauri IPC"| Rust["Rust BackendManager\n(Closed BackendEndpoint + Session Token)"]
    Rust -->|"Loopback HTTP"| API["FastAPI Modular Monolith"]

    subgraph TrustedBackend["Trusted Local Backend"]
        API --> Policy["Policy Engine\n(Checkpoint A + Per-Child Checkpoint B & Prelaunch)"]
        API --> Repo["Repository Analyzer\n(Static Only, No Code Exec)"]
        API --> Env["Environment Manager\n(Disposable Isolated Builds)"]
        API --> Orch["Multi-Tool Orchestrator\n& Worker (Default Concurrency=1)"]
        API --> Broker["Tool LLM Broker\n(Per-Child Scoped Token + Consent + Redaction)"]
        API --> Results["Results Intelligence\n& Consolidated Report Generator"]
        Policy --> DB[("SQLite WAL\n(PostgreSQL-Ready)")]
        Results --> Evidence[("Local Evidence Store\n(Atomic SHA-256)")]
    end

    Broker -->|"OS Keyring / Dev Env"| LLM["External / Local LLM Providers"]
    Orch -->|"Per-Child Isolated Runtime"| ChildA["Tool Container A\n(Non-Root, Read-Only, No Host Mounts)"]
    Orch -->|"Per-Child Isolated Runtime"| ChildB["Tool Container B\n(Isolated From Tool A)"]
    ChildA -->|"Scoped Token A"| Broker
    ChildB -->|"Scoped Token B"| Broker
    ChildA -->|"Forced Isolated Net A"| Egress["Independently Enforced\nEgress Control"]
    ChildB -->|"Forced Isolated Net B"| Egress
    Egress -->|"Pinned Authorized IPs Only"| Target["Authorized Target"]
```

### 7.1 Repository Ingestion & Static Analysis
Every submitted Git repository, archive, Dockerfile, Compose file, dependency manifest, script, and README is **untrusted input**:
- **Transport & Destination Controls:** Allow only approved Git transport protocols (e.g., `https://`). Reject `file://`, loopback, private-network, link-local, cloud-metadata endpoints, and unsafe redirects. Protect against SSRF and DNS rebinding using the existing address-policy and DNS-validation rules.
- **Bounded Retrieval & Filesystem Safety:** Enforce bounded clone depth, repository byte-size ceilings, file-count limits, and wall-clock timeouts. Defend against path traversal, symlink escapes, and archive/object bombs.
- **Commit Pinning:** Pin every ingested repository to an immutable full commit SHA, recording URL, ref, commit SHA, and retrieval timestamp.
- **Zero Host Execution:** Static inspection must never execute repository code, package lifecycle scripts, install hooks, `Makefile` targets, or README commands on the host.
- **Prompt-Injection Defense & Epistemic Separation:** Treat README content, source comments, and config files as untrusted data (never instructions). Tool Profiles explicitly separate: (1) **Author claims**, (2) **Source-observed facts** (with exact file paths), (3) **Inferences** (with confidence), and (4) **Unknowns**.

### 7.2 Tool Adapter & Tool Profile Boundaries
Per [ADR-010](adr/ADR-010-generic-declarative-and-dedicated-tool-adapters.md), CyberSentinelAI supports both **generic declarative adapters** (reviewed structured manifests derived from static inspection) and **dedicated application-managed adapters** (`execution/adapters/`):
- A repository-generated declarative manifest is untrusted input until it passes strict schema validation, capability validation, policy compliance checks, and explicit operator approval.
- Imported repositories must **never** register arbitrary Python modules or inject executable adapter code into the trusted backend.
- Automatic repository analysis or environment preparation never grants automatic execution approval ([ADR-008](adr/ADR-008-hybrid-automatic-and-manual-tool-management.md)).

### 7.3 Tool Environment Manager & Build Isolation
Running `docker build` without host mounts is **not** sufficient isolation by itself. Build environments must use a **dedicated disposable, resource-limited build isolation model**:
- **Zero Host Exposure:** No host filesystem mounts, no host secrets or environment variables, and **no Docker socket** exposed to untrusted build processes.
- **Controlled Build Context & Dependency Sources:** Stage only the verified, symlink-checked pinned repository snapshot into an isolated build context; record resolved base-image digests and dependency metadata.
- **Strict Resource & Time Bounds:** Enforce CPU, memory, PID, disk, and wall-clock build timeouts.
- **Build-Time vs. Assessment-Time Network Policy Separation:**
  - *Build-time network policy* is strictly scoped to approved build/dependency retrieval during environment preparation and is completely isolated from assessment targets, host management interfaces, and local control services.
  - *Assessment-time network policy* is governed exclusively by each child execution's Checkpoint B / Prelaunch authorization and never inherits build-time egress.
- **Image Digest Pinning & Cleanup Verification:** Pin built images by immutable `sha256` digest, run non-privileged health checks, and verify cleanup of temporary build containers, contexts, and dangling artifacts.
- **Bounded LLM Build Repair:** Optional LLM-assisted troubleshooting (subject to ADR-004/005) produces typed, constrained repair proposals validated in a fresh disposable build with strict attempt caps and rollback preservation.

### 7.4 LLM Provider Manager, Credentials & Tool LLM Broker
- **Provider Independence ([ADR-004](adr/ADR-004-provider-agnostic-llm-architecture.md)):** Unified `LLMProvider` contract supporting hardened local Claude proxy (`ClaudeProxyAdapter`), Google Gemini (`GeminiAdapter`), and OpenAI-compatible/local inference servers (`OpenAICompatibleAdapter`). The standalone prototype `claude_proxy.py` must never be exposed or integrated in its current unauthenticated `0.0.0.0:8765` state.
- **Privacy & Consent ([ADR-005](adr/ADR-005-external-llm-data-sharing-privacy-policy.md)):** External cloud LLM data sharing is disabled by default (`external_llm_consent_default = False`), requires explicit per-engagement consent, and enforces mandatory outbound secret redaction. Local loopback models are preferred for sensitive data.
- **Credential Storage ([ADR-011](adr/ADR-011-os-keyring-credential-storage-with-dev-overrides.md)):** Packaged desktop installations store provider API keys in the host OS keyring; development/headless workflows may use explicit environment variables. Plaintext API keys are never persisted in SQLite, tool configs, logs, reports, or evidence.
- **Tool LLM Broker ([ADR-009](adr/ADR-009-backend-owned-tool-llm-broker.md)):** Containerized AI tools never receive provider API keys. Each child execution receives its own short-lived execution-scoped broker token enforcing active execution state, ADR-005 consent, secret redaction, request/token budgets, immediate revocation on cancellation, and audit logging.

### 7.5 Engagement, Network-Target & Source-Target Boundaries
- **Network Targets (`TargetModel`):** Retains the audited Phase 3B/3C network policy engine (`hostname`, `ip`, `cidr`, `url`, plus future API metadata) with RFC 3986 canonicalization, Tier 1 hard blocks, RFC 1918 opt-in, DNS validation, and IP pinning.
- **Source-Code Targets ([ADR-012](adr/ADR-012-separate-source-code-target-model.md)):** Separate source-assessment target model under the same `Engagement` and `Authorization` framework supporting `local_directory` and `git_repository` targets with canonical real-path validation, symlink/traversal rejection, sensitive host-path denylist, commit pinning, read-only container mounts, and source-specific policy snapshots.

### 7.6 Assessment Network Isolation (Non-Bypassable Egress Control)
For network-enabled tools, **direct container egress must not be able to bypass the enforcement layer**:
- A proxy does **not** provide security enforcement if a container still has a default route or direct bridge access around it.
- Each network-enabled child container must be attached exclusively to its own **internal/isolated per-job Docker network** with no direct internet or host-LAN routing, forcing all outbound traffic through an independently enforced egress control component (external to the tool process and outside container control).
- The egress enforcement layer deterministically enforces: (1) authorized destination IPs and ports pinned by fresh Checkpoint B / Prelaunch DNS validation, (2) engagement redirect policy with full revalidation of redirect targets, (3) hard blocking of loopback, host-management interfaces, link-local, and cloud metadata (`169.254.169.254`, `fd00:ec2::254`, etc.), and (4) immediate revocation on cancellation, timeout, or invalid authorization.
- Offline tools (e.g., `mock-scanner`, static source analyzers) remain strictly `--network=none`.

### 7.7 Consolidated Results, Provenance & Integrity
- **Independent Collection & Normalization:** Results are collected independently from every child execution. Raw tool outputs are preserved separately as SHA-256-hashed evidence artifacts, and findings are normalized into a common schema retaining `tool_id`, `tool_version`, `tool_commit_sha`, `execution_id`, and `evidence_id`.
- **Duplicate Handling Without False Verification:** Cross-tool duplicate detection flags likely overlapping findings across tools, linking all supporting evidence artifacts. Duplicate reports from multiple tools are **never** automatically treated as independently verified vulnerabilities, and per-tool differences in severity, confidence, and verification status (`verified`, `unverified`, `suspected`, `informational`) are preserved transparently.
- **Consolidated Reporting:** Reports present aggregate assessment statistics, per-tool execution summaries, individual tool sections, and normalized findings. LLM-assisted interpretation/remediation is explicitly separated from primary tool evidence and must never silently convert an unverified observation into a confirmed vulnerability.
- **Accurate Integrity Terminology:**
  - Application-level append-only behavior and SQLite triggers prevent accidental or application-level modification/deletion, but are **not equivalent to cryptographic tamper-proof immutability** against a privileged local host user.
  - SHA-256 verifies artifact content against a recorded digest, but **does not independently prevent coordinated replacement** of both an artifact file and its stored digest.
  - Future enterprise hardening can layer signed hash chains and external/WORM anchoring onto these foundations.

### 7.8 Workstation Resource Constraints
Aligned with [ADR-001](adr/ADR-001-local-first-hybrid-ready-architecture.md) and the verified workstation baseline (4-core/8-thread CPU, 22 GiB RAM with constrained available headroom):
- **Default Concurrency = 1** for active Docker builds and child assessment executions, configurable later with resource-aware ceilings.
- Configurable per-tool and global limits for CPU, memory, PIDs, disk/tmpfs, wall-clock timeout, and output capture size.
- Live execution logs stream via an in-memory/file-backed event channel (SSE) rather than per-line SQLite writes, keeping SQLite transactions short and strictly outside Docker/Git/LLM I/O.

---

### 7.9 Backend Isolation and Transport (ADR-014, ADR-015)

- **Transports:** exactly one of `development_tcp` (mandatory bearer token) or `system_unix` (production, systemd socket activation). No unauthenticated mode and no fallback.
- **Lifecycle and control (ADR-016):** one backend per database, backup before migration, latched emergency stop, runtime authorization expiry, a single controlling desktop session, and idempotent, expiring change requests.
- **Release gate:** an independent container reaper is required before any real third-party tool is run. It reaches the daemon only through a restricted forwarder running under its **own dedicated UID**, and signs attestations and cleanup authorizations asymmetrically (Ed25519; the `cryptography` dependency is pending approval, with **no unsigned fallback**). Designed (not implemented) in [ADR-017](adr/ADR-017-independent-execution-reaper-and-recovery-watchdog.md) and [REAPER_ENGINEERING_DESIGN.md](REAPER_ENGINEERING_DESIGN.md); sequencing in [SYSTEM_MODE_ROADMAP.md](SYSTEM_MODE_ROADMAP.md).
- **Target deployment (not yet installed; feasibility unproven):** the **rootless Docker daemon runs under its own `cybersentinel-runtime` account**, separate from the backend (`cybersentinel`), reaper, forwarder and creation broker (five service accounts in all). The backend has **no daemon socket access**; it reaches Docker only through a **creation broker**: a closed set of typed operations, policy-fixed security options, approved images, labels set by the broker, and an **intent registered with the reaper before any Docker operation**, never a general Docker API proxy (decision Q-12 = Option B; [ADR-014](adr/ADR-014-isolated-service-account-for-backend-and-rootless-runtime.md) Amendment 2, [design §15](REAPER_ENGINEERING_DESIGN.md)). Blocker B-1 is resolved in design and **not closed** until the disposable-host feasibility spike (WP-0S) and trust-separation tests pass. Residual: the broker holds the whole daemon socket (R-5), the daemon-owner account is the remaining evidence trust anchor (R-6).
- **Trust limitation:** processes running as the desktop user retain control of the desktop application.
- **Open gate:** AppArmor is not enforced on rootless containers; rootless mode is not evidence of AppArmor confinement. Designed (not implemented) in [ADR-018](adr/ADR-018-apparmor-confinement-for-rootless-execution.md): no execution unless confinement is verified.
- **Service-account secrets:** the desktop keyring is unsuitable for the `cybersentinel` account; the design in [ADR-019](adr/ADR-019-service-account-key-management.md) (not implemented) narrows ADR-011 to the desktop-user backend.
- **Cutover:** system-mode cutover is refused while any old rootful cleanup row is pending, failed or ownership-unknown; there is no override and no ownership transfer to the rootless daemon.

### 7.10 Assessment Soft Deletion & SQLite Concurrency Guarantees

- **One-way soft deletion (`assessments.deleted_at`, migration `20261223_0019`):** Deleting an assessment sets `deleted_at` and records an `assessment.deleted` audit event (`actor="local_user"`, `deletion_mode="soft"`). Once `deleted_at` is set, the row is immutable (no undelete or mutation).
- **Hard-delete vs. soft-delete protections:** Physical `DELETE` on `assessments` is independently prohibited by `trg_assessments_no_delete` (migration `20261218_0006`). Soft-deletion concurrency and run-lifecycle invariants are enforced by SQLite `BEGIN IMMEDIATE` transactions together with migration `20261223_0019`'s six SQLite triggers (`trg_assessments_no_deleted_insert`, `trg_assessments_immutable_invariants_update`, `trg_executions_block_deleted_assessment_insert`, `trg_executions_block_stopped_run_insert`, `trg_assessment_runs_block_deleted_assessment_insert`, and `trg_assessment_runs_lifecycle_invariants_update`).
- **Preserved records:** Executions, findings, stored evidence files (and SHA-256 digests), policy snapshots, audit events (including Recent Activity and the Activity Log), and shared engagements, targets, and authorizations remain intact.
- **Public read and cancellation visibility:** Normal assessment, run, execution, findings, evidence, logs, evidence verification, and report read endpoints return `404` for soft-deleted assessments via `get_visible_by_id()` and `AssessmentRepository` default filters. Public POST cancellation routes (`POST /executions/{id}/cancel`, `POST /runs/{id}/cancel`, and `POST /runs/{id}/executions/{child_id}/cancel`) likewise pass `require_visible_assessment=True` and return `404` without exposing idempotent status or mutating records/audits. Internal worker, cleanup, recovery, and control-plane paths retain unrestricted repository visibility (`require_visible_assessment=False`).
- **Blocking policy (never cancels or discards work):** Deletion is refused (`409 Conflict`) while an assessment has:
  - an active execution (`queued`, `preparing`, `running`, or `cancelling`),
  - an active multi-tool run (`status IN ('queued', 'running', 'cancelling')` or `preparation_state = 'preparing'`), or
  - unresolved execution cleanup (`execution_cleanup_tasks.state != 'verified'`, or legacy taskless executions with `cleanup_status IN ('pending', 'failed')`).
- **Run preparation & cancellation lifecycle (`assessment_runs.preparation_state`):**
  - Multi-tool run creation persists `preparation_state='preparing'` while preparing tool slots and checks that every expected slot created a valid execution record before atomically transitioning `preparing -> ready` under SQLite `BEGIN IMMEDIATE`.
  - When preparation fails or is cancelled, all `queued` children are cancelled (`QUEUED -> CANCELLED`) inside the same write transaction without deleting child records or cleanup obligations. Any already-running children keep the parent non-terminal (`running` or `cancelling`, `finished_at=NULL`) until termination is confirmed.
  - Authoritative cancellation checks run inside Checkpoint B's `BEGIN IMMEDIATE` write boundary (and are backed by `trg_executions_block_stopped_run_insert`). The worker claim gate independently requires `preparation_state='ready'`, `status IN ('queued', 'running')`, and `cancellation_requested_at IS NULL`.
  - Terminal run statuses and finalized `preparation_state` values are immutable (protected by conditional updates and `trg_assessment_runs_lifecycle_invariants_update`).
  - Finalization runs inside a tracked cancellation-safe helper (`_run_cancellation_safe`) so repeated task cancellations do not abandon DB cleanup, while DB failures are logged and propagated.
- **Startup recovery & single-process deployment assumption:** `LocalExecutionWorker.reconcile_interrupted_on_startup()` recovers runs left in `preparation_state='preparing'` independently per run (cancelling queued children and preserving active children and cleanup obligations). This relies on the ADR-016 **single-process, one-backend-per-SQLite-database lock** and runs during FastAPI `lifespan` before HTTP serving begins. Independently running split API and worker processes against one SQLite database are **not supported**.
- **Emergency-stop policy:** Emergency stop (`control_state.stop_latched`, `require_work_allowed` / `assert_work_allowed`) blocks new execution, multi-tool run, tool-import, environment-build, and test work. Assessment soft deletion intentionally remains permitted while emergency stop is latched because it is a local administrative/data-management action that starts no execution work, preserves all records/evidence/audit history, and continues to enforce all active-execution, preparing/active-run, and unresolved-cleanup blocks. `require_work_allowed` is not weakened on any execution or operational route.
- **Non-SQLite dialects fail closed:** PostgreSQL soft-delete concurrency locking and equivalent database-level triggers are **not** implemented or tested. On any non-SQLite dialect, `upgrade()` adds only the columns and index without SQLite triggers, and `AssessmentService.delete_assessment()` fails closed with `ServiceUnavailableError` (HTTP `503`, code `unsupported_database_dialect`).

---

## 8. Six-Milestone Consolidated Implementation Roadmap

The first usable release (Milestones 1–5, hardened in Milestone 6) must deliver the **complete end-to-end guided user journey**: open **New Assessment** → define or select a target → configure authorization and scope → select **at least two real compatible pentesting tools** (integrated incrementally only after static inspection proves compatibility; `mock-scanner` remains a permanent offline regression/reference adapter and does not count as a real tool integration) → configure those tools → review and pass authoritative validation → launch the assessment → monitor independent child executions in **Assessments** → view consolidated results and export a report in **Reports**. The unified **New Assessment** wizard is part of the core working release, not a deferred cosmetic enhancement. Large-scale parallelism, remote workers, sophisticated cross-tool correlation, and automatic LLM-driven remediation remain post-MVP enhancements. Security controls are never deferred.

### Milestone 1: Tool Intelligence & Repository Management
- **Objective:** Enable importing and statically analyzing multiple Git tool repositories, pinning commits, profiling capabilities/risks, and managing tools in a persistent **Tool Library** with full readiness states—without executing any imported code.
- **Dependencies:** Existing Phase 3D backend, address policy classifier, audit service, Rust IPC, and Crystalline UI foundation.
- **Tangible Deliverable:** Working **Tool Library** workspace (incorporating repository import, static inspection results, capability/risk profiles, and manual approval/disabling/removal controls) supporting multiple imported repositories with zero imported code execution.
- **Essential Security Acceptance Criteria:**
  - Rejects `file://`, loopback, private-IP, link-local, metadata, and unsafe-redirect Git URLs.
  - Enforces bounded clone size/time and rejects path traversal and symlink escapes.
  - Zero execution of repository code, install hooks, lifecycle scripts, or README commands.
  - Prompt-injection untrusted-data framing and epistemic separation (author claims vs. observed facts vs. inferences vs. unknowns).
  - All import, inspection, and lifecycle transitions are audited.

### Milestone 2: Environment Preparation & LLM Troubleshooting
- **Objective:** Introduce the provider-independent LLM Provider Manager (OS-keyring credentials, ADR-005 consent/redaction) and the Tool Environment Manager to build, digest-pin, validate, and manage isolated Docker environments for multiple independent tools, with bounded LLM build troubleshooting.
- **Dependencies:** Milestone 1 (pinned, inspected Tool Profiles in the Tool Library).
- **Tangible Deliverable:** LLM provider management inside **Settings** and isolated environment preparation/validation inside **Tool Library**, building and health-checking at least two statically verified real candidate tools to `ready` status, with rebuild and cleanup controls.
- **Essential Security Acceptance Criteria:**
  - Dedicated disposable, resource-limited build environments with zero host mounts, zero host secrets, and zero Docker socket access.
  - Explicit separation between build-time network policy and assessment-time network policy.
  - `claude_proxy.py` is never exposed on `0.0.0.0`; API keys use OS keyring (or explicit dev env overrides) and are never persisted in SQLite, logs, or frontend state.
  - External cloud LLM transmission disabled by default (explicit consent + redaction required).
  - LLM build-repair proposals are typed patches validated in disposable builds with attempt caps and rollback.

### Milestone 3: Generalized Multi-Tool Execution Architecture
- **Objective:** Evolve `ClosedScannerRegistry` and `DockerCliRuntime` into the generalized `ToolAdapter` architecture (generic declarative + dedicated adapters), introduce the `AssessmentRun` → child `AssessmentExecution` model ([ADR-013](adr/ADR-013-multi-tool-orchestration-architecture.md)), add non-bypassable per-child egress control, the Tool LLM Broker, live log streaming, and verified cleanup.
- **Dependencies:** Milestones 1 and 2 (at least two `ready` real tool environments + LLM Provider Manager).
- **Tangible Deliverable:** Multi-tool execution backend and centralized **Assessment Monitor** inside **Assessments** running `mock-scanner` (regression) plus the first real compatible tool end-to-end, with per-child live logs, elapsed timer, independent failure handling, per-child cancellation, and full-assessment Emergency Stop.
- **Essential Security Acceptance Criteria:**
  - Unapproved or non-`ready` tools, unpinned images, and dynamic Python code injection fail closed.
  - Each child execution independently passes Checkpoint B and `PrelaunchAuthorizationGate` before launch.
  - Network-enabled child containers are confined to per-job internal Docker networks with non-bypassable external egress enforcement (negative-tested against out-of-scope hosts and `169.254.169.254`) and zero inter-tool communication.
  - Containerized AI tools receive only short-lived execution-scoped Tool LLM Broker tokens, immediately revoked on cancellation/Emergency Stop.
  - `DockerCleanupVerifier` verifies container, ephemeral network, and temp volume cleanup for every child.

### Milestone 4: Unified Assessment Workflow & Multi-Tool Autonomous Execution
- **Objective:** Deliver the simplified 6-item primary navigation and the complete 6-stage **New Assessment** guided wizard (inline target/scope, inline engagement/authorization/policy, multi-tool selection of **at least two real compatible ready tools**, conditional tool & LLM configuration, authoritative review/validation, and launch into the centralized **Assessment Monitor**), plus separate source-code targets ([ADR-012](adr/ADR-012-separate-source-code-target-model.md)).
- **Dependencies:** Milestones 1, 2, and 3.
- **Tangible Deliverable:** Working **New Assessment** wizard, simplified 6-item navigation (**Overview**, **New Assessment**, **Assessments**, **Tool Library**, **Reports**, **Settings**), and live **Overview** demonstrating one continuous guided workflow that launches and monitors **at least two real compatible penetration-testing tools** against an authorized target with partial-success and cancellation handling.
- **Essential Security Acceptance Criteria:**
  - Drafts never grant execution permission; editing earlier stages invalidates affected validation state; backend and IPC independently enforce all prerequisites regardless of wizard navigation.
  - Separate source-code target policy model enforces canonical paths, symlink/traversal rejection, sensitive host-path denylist, commit pinning, and read-only container mounts without weakening network-target policy.
  - Engagement external-LLM consent and per-child tool/environment/commit/LLM provenance are captured in immutable Checkpoint A/B snapshots.
  - No tool or LLM output can expand scope, alter ROE, or access sibling tool data; failed children never erase sibling results.

### Milestone 5: Consolidated Results Intelligence & Reporting
- **Objective:** Collect and normalize results independently across all child executions of an `AssessmentRun`, detect likely duplicates across tools without false verification, preserve full provenance and raw evidence, and generate individual and consolidated multi-tool JSON and HTML reports.
- **Dependencies:** Milestones 3 and 4.
- **Tangible Deliverable:** **Reports** workspace presenting per-tool and aggregate statistics, normalized findings with duplicate indicators and verifiable SHA-256 evidence, and one-click atomic export of consolidated schema-validated JSON and XSS-safe HTML reports with individual tool sections.
- **Essential Security Acceptance Criteria:**
  - Raw tool outputs preserved separately per child execution with SHA-256 digests; parser errors explicitly recorded.
  - Duplicate cross-tool findings are flagged without being treated as independently verified; severity, confidence, and verification status differences are preserved.
  - LLM-assisted commentary is strictly tagged as analysis and never converts unverified observations into confirmed vulnerabilities.
  - HTML reports strictly escape untrusted tool/target text; exports use atomic writes.

### Milestone 6: Reruns, Hardening & Release Readiness
- **Objective:** Deliver immutable Assessment History & reruns inside **Assessments** (creating new immutable assessments with fresh Checkpoint A/B), side-by-side finding diff comparisons in **Reports**, workstation resource tuning in **Settings**, PostgreSQL abstraction verification, and desktop release hardening.
- **Dependencies:** Milestones 1–5.
- **Tangible Deliverable:** Complete historical assessment rerun and comparison workflows, expanded **Settings** (export directory, concurrency/resource caps, Docker/LLM diagnostics), full negative-security regression suite, and packaged desktop build readiness.
- **Essential Security Acceptance Criteria:**
  - Reruns always create new immutable assessment, run, snapshot, execution, report, and evidence records—never overwriting prior runs.
  - End-to-end negative security suite passes (SSRF, egress escape, inter-tool isolation, prompt injection, credential isolation, crash recovery, Emergency Stop).
  - Migration compatibility and PostgreSQL-ready repository abstractions verified.

---

## 9. Architecture Decision Records (ADR Index)

| ADR | Title | Status |
|---|---|---|
| [ADR-001](adr/ADR-001-local-first-hybrid-ready-architecture.md) | Local-First, Hybrid-Ready Architecture | Accepted |
| [ADR-002](adr/ADR-002-cybersentinelai-branding-crystalline-design-system.md) | CyberSentinelAI Branding & Crystalline Design System | Accepted |
| [ADR-003](adr/ADR-003-python-3-13-environment-strategy.md) | Python 3.13+ Environment Strategy | Accepted |
| [ADR-004](adr/ADR-004-provider-agnostic-llm-architecture.md) | Provider-Agnostic LLM Architecture | Accepted |
| [ADR-005](adr/ADR-005-external-llm-data-sharing-privacy-policy.md) | External LLM Data-Sharing Privacy Policy | Accepted |
| [ADR-006](adr/ADR-006-mock-scanner-first-reference-adapter.md) | Mock Scanner as the First Reference Adapter | Accepted |
| [ADR-007](adr/ADR-007-desktop-theme-persistence-strategy.md) | Desktop Theme Persistence Strategy | Accepted |
| [ADR-008](adr/ADR-008-hybrid-automatic-and-manual-tool-management.md) | Hybrid Automatic and Manual Tool Management | Accepted |
| [ADR-009](adr/ADR-009-backend-owned-tool-llm-broker.md) | Backend-Owned Tool LLM Broker | Accepted |
| [ADR-010](adr/ADR-010-generic-declarative-and-dedicated-tool-adapters.md) | Generic Declarative Adapters and Dedicated Adapters | Accepted |
| [ADR-011](adr/ADR-011-os-keyring-credential-storage-with-dev-overrides.md) | OS Keyring Credential Storage with Development Overrides | Accepted (amended by ADR-019 for `system_unix`) |
| [ADR-012](adr/ADR-012-separate-source-code-target-model.md) | Separate Source-Code Target Model Under the Engagement Framework | Accepted |
| [ADR-013](adr/ADR-013-multi-tool-orchestration-architecture.md) | Multi-Tool Orchestration Architecture | Accepted |
| [ADR-014](adr/ADR-014-isolated-service-account-for-backend-and-rootless-runtime.md) | Isolated Service Account for the Backend and Rootless Runtime | Accepted |
| [ADR-015](adr/ADR-015-backend-transport-and-authentication-modes.md) | Explicit Backend Transport and Authentication Modes | Accepted |
| [ADR-016](adr/ADR-016-backend-lifecycle-and-execution-control.md) | Backend Lifecycle and Execution Control | Accepted |
| [ADR-017](adr/ADR-017-independent-execution-reaper-and-recovery-watchdog.md) | Independent Execution Reaper and Recovery Watchdog | Proposed |
| [ADR-018](adr/ADR-018-apparmor-confinement-for-rootless-execution.md) | AppArmor Confinement for Rootless Execution | Proposed |
| [ADR-019](adr/ADR-019-service-account-key-management.md) | Service-account Secret Management | Proposed |
