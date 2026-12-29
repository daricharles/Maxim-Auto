# ADR-020: Execution Launch Authority and Runtime Gating

**Status:** Proposed (design only; revision 4, written to the working tree 2026-12-24; not yet committed to Git). The owner approved adding this document to the repository and decisions O-1, O-2, O-4, O-5 and O-6 of the M1/M2 planning review (§17) for M1/M2 planning. Nothing in this ADR is implemented, and real execution stays disabled. Items still open are listed in §15 and §17.
**Date:** 2026-12-24
**Related:** ADR-006, ADR-009, ADR-010, ADR-012, ADR-013, ADR-014 (incl. Amendment 2), ADR-015, ADR-016, ADR-017, ADR-018, ADR-019; `AGENTS.md`; `docs/ARCHITECTURE.md` (release gate, line 284); `docs/REAPER_ENGINEERING_DESIGN.md`; `docs/SYSTEM_MODE_ROADMAP.md`
**Supersedes / amends:** none. Required amendments to ADR-013, `docs/ARCHITECTURE.md` and the ADR-017 contract are listed in §14 and §15. Conflicts with existing decisions are called out, not silently resolved.

**Reading convention.** **[Verified]** means read in the repository on 2026-12-24 (file and line, or document and section). **[Proposed]** means a decision this ADR asks the owner to approve. Numeric limits marked *provisional* are starting values to be measured. Anything I could not verify is in §16. **"Creation broker"** is the ADR-017 component (`cybersentinel-creator`). **"Tool LLM Broker"** is the ADR-009 component.

---

## 1. Context and problem statement

CyberSentinelAI must run authorized security tools safely. Today only a deterministic mock scanner can run, in a container with no network. This ADR answers how a real scanner may ever launch without that depending on omissions in the code.

### 1.1 Verified current behavior

1. **The permission flags are write-only constants.** `allows_execution` is persisted `False` and locked by a DB CHECK (`backend/app/db/models/execution.py:53-56`), domain guards (`app/domain/executions.py:226,278`) and a SQLite update trigger. `allows_runtime_launch` is locked `False` (`app/domain/execution_preparation.py:47-57,70-73`). The prelaunch gate never reads either (`app/services/prelaunch_authorization.py:67-227`). Worker audit events hardcode `"allows_execution": False`, including `execution.started` written just before launch (`app/services/execution_worker.py:304, 589, 1050, 1237, 1291, 1360`).
2. **Real tools are blocked by omission.**
   - The worker resolves only the mock (`execution_worker.py:143-158`; `main.py:150-163` passes no registry).
   - `build_docker_run_argv` refuses any network policy except `NONE`, hardcodes `--network none`, and has no entrypoint, command, mounts or provisioned-network support (`app/services/docker_runtime.py:127-174`).
   - Run creation hardcodes `image_present=False` for non-simulated adapters (`app/services/run_service.py`, `create_run` slot-validation loop).
3. **`ExecutionAdapterRegistry.__init__` uses `adapters or default_adapters`** (`app/domain/execution_adapters.py:~464-472`): an empty tuple silently activates the defaults, including Shannon. `ClosedScannerRegistry` uses `adapters if adapters is not None` and does not have this defect (`app/domain/scanners.py:385`).
4. **`ExecutionService.prepare_execution` never consults any adapter registry** (`app/services/execution_service.py:185`, `_validate_tool_inputs` `:88`). Only the standalone API route resolves through `ClosedScannerRegistry` (`app/api/v1/endpoints/executions.py:64-87`); the run path uses a default `ExecutionAdapterRegistry()` that includes Shannon (`run_service.py:113`). A direct service call with a non-mock tool id would queue a row; the worker would later fail it.
5. **The adapter-plan, network, sidecar, egress and UDS machinery has no production caller** in `backend/app`. `execution.network_id` is read by the cleanup verifier (`docker_runtime.py:526`) and never written.
6. **Pins cannot reach the egress layer.** `PolicyCheckpointResult` has no pin field (`app/domain/policy_checkpoint.py:36-58`). `DNSValidationResult` carries `pinned_destinations`, `effective_ttl_seconds`, `expires_at`, `monotonic_expires_at` (`app/domain/dns_policy.py:259-275`). The worker discards the prelaunch snapshot id and pins (`execution_worker.py:683-697`).
7. **Environment is passed as `-e KEY=VALUE` in argv** (`docker_runtime.py:~169-171`). The Shannon plan puts the broker token and API key in env (`execution_adapters.py:406-412`).
8. **`AdapterMountSpec` rejects only `docker.sock`** (`execution_adapters.py:36-48`). The Shannon plan takes an arbitrary `source_dir_host` (`:376-379`).
9. **The egress proxy** (`app/services/egress_proxy.py`):
   - Uses a per-execution Basic credential (`:172-176, 217-222`), dials pinned IPs without DNS (`:142-147`), blocks redirects unless allowed (`:117-133`), and returns only `pinned_ips[0]` (`:115`).
   - Has no scope expiry, does not check the `Host` header, and ignores `Transfer-Encoding`.
   - Caps request bodies at 1 MiB and header count at 64, with no response-size or total-duration bound (`:361-371, 430-435`).
10. **The Temporal sidecar manager provisions its own network** and tears it down on failure (`app/services/temporal_sidecar.py:263-269, 306-312`). `DockerNetworkPolicyManager.teardown` removes by name or id with no label check (`app/services/network_policy.py:299-305`).
11. **The cleanup verifier is label-aware** and reports `ownership_unknown` rather than touching foreign resources (`docker_runtime.py:426-463, 503-549`).
12. **Emergency stop is consulted only at claim** (`app/services/control_service.py:575-582`, `work_guard.py:38`). After launch, watchers take over (`execution_worker.py:746-753, 895`). Work for an unreachable daemon stays `QUEUED` and is not failed (`_claimable_daemon`, `execution_worker.py:500-522`).
13. **The worker talks to Docker directly** through `DockerCliRuntime` (`main.py:150-156`, `runtime_factory.py:44-48`). Transport sockets live under `work_dir` (`uds_transport.py:130,150`).
14. **ADR-017 and its design document (all design-only; "nothing implemented")**:
    - The creation broker's typed operations are `hello`, `build_image`, `prepare_execution`, `start_execution`, `stop_execution`, `execution_status`, `collect_output`. `prepare_execution` registers the intent with the reaper, then creates the network, containers and sidecars **without starting them**.
    - The broker validates a backend-supplied authorization record for "consistency and bounds". It enforces its own invariants: approved image manifest, fixed security options, network `none` or an approved internal network it creates, mounts only from logical handles under root-configured roots, env allow-list with secret-pattern denial, broker-set labels. It cannot verify that the engagement authorization is true (residual R-7).
    - `register_intent` is callable only by the broker. A signed Ed25519 ack is required before any create. `start_execution` is refused when the latch is set or the intent isn't live.
    - Backend liveness is provisionally 5 s with a 15 s lapse. The reaper takes a per-execution cleanup lease. If the reaper is down, executions are unaffected and the backend halts them via the broker (design §15.2, §15.3, §15.7, §7, §9).
15. **Runtime-directory facts (design §4.1, §15.1, §12)** **[Verified]**:
    - The reaper creates `/var/lib/cybersentinel-reaper/runtime/<execution_id>/`, mode 0700, owned by the reaper, using descriptor-relative operations. It records `(st_dev, st_ino, owner)`.
    - Backend access is *delegated* to that one directory. Candidate A is a POSIX ACL entry for the backend UID. Candidate B is passing a directory descriptor with `SCM_RIGHTS`. Which works is **open (Q-7, WP-5)**, as is whether the rootless daemon can bind-mount a socket from there.
    - The reaper removes only direct children that are sockets or small regular files of expected names, then `rmdir`. Directories, symlinks, mount points or unexpected content become `ownership_unknown`.
    - Reports, evidence, `exec_outputs` and raw tool output are *retained*, never deleted by the reaper.
    - The `register_intent` reply includes the runtime-directory grant, delivered to the broker.
    - Per-execution UDS transport across four UIDs, and the fact that the backend cannot `nsenter` another account's user namespace as `RootlessUdsChowner` did, are open feasibility items F-3 and F-4.
16. **ADR-018** states the current `docker run` arguments set no `apparmor=` and no explicit seccomp option, and requires verified confinement. `execution/` contains only `scanners/mock_scanner` and `templates/uds_loopback_shim.py`. ADR-018 names the modes `development_tcp` and `system_unix`.
17. **An execution row requires a Checkpoint B outcome** (CHECK at `execution.py:57-98`), so a request that never reached Checkpoint B cannot be stored.
18. **Latest migration file is `20261224_0020`.** Earlier migrations add columns with raw `ALTER TABLE ... ADD COLUMN` (`0016`, `0017`, `0019`; `0017` includes a column CHECK) and create SQLite-only triggers. New integrity rules for added columns use *separate* triggers (`0016`, `0017`); `0019` and `0020` had to recreate triggers, and `0020` was a repair.
19. **`AuthorityClock` converts engagement authority to a `CLOCK_BOOTTIME` deadline** (float seconds, process-local cache; `app/services/authority.py`).
20. **The backend's execution gate** requires reaper `ready`, ADR-018 attestation `ok` and verified daemon identity (design §3). The backend unit is ordered after the broker and reaper (design §3).
21. **On restart, reconciliation fails `PREPARING`/`RUNNING` executions** with verified cleanup, and the worker never resumes them (`execution_worker.py`, `reconcile_interrupted_on_startup`).
22. **SQLite foreign keys are enforced** on application connections (`PRAGMA foreign_keys=ON`, `app/db/session.py:54`). **SQLite JSON functions are already a hard requirement** (migration `0010` probes `json_valid`, `json_extract`, `json_type`, `json_each`, `json_array_length`).
23. **Runtime identity is already partly immutable.** `runtime_kind` and `daemon_id` are write-once by trigger, assignable only while leaving `QUEUED` (`0016`, `0017`). The claim writes both, so they are non-NULL by `PREPARING`. `ExecutionService.resolve_runtime_binding()` can return `None` where no runtime is configured, so rows can be created with NULL identity (`execution_service.py:156-167`). `run_id` and `tool_slot_index` are immutable (`0015`), and the `0015` insert trigger checks only that the run's assessment equals the execution's. Runs carry `engagement_id` and `target_id` (`app/db/models/run.py:66-77`).

### 1.2 The problem

A real adapter registered in code becomes launchable the moment someone wires it into the worker. No record says which class an execution belongs to or why a launch was permitted. The audit trail misstates `allows_execution`. The reaper release gate cannot be enforced by code. Simulation is inferred from findings. The network, secret and mount mechanics are built but unwired and partly undecided. The documented target architecture (ADR-014 Amendment 2) is not what the worker does today. The final launch specification depends on facts (object ids, directory identities) that exist only after provisioning, which in turn needs an authorization derived from what is requested.

---

## 2. Goals and non-goals

### Goals
- G1. Checkpoint B `ALLOW` never launches anything by itself.
- G2. Real execution is disabled by default and cannot be enabled by configuration alone before every required control exists.
- G3. Simulation and real execution are distinguishable in every record, report and audit event.
- G4. One pure evaluator, with stage-specific required facts, enforced at six stages with database backstops.
- G5. Every provisioning and launch authorization is an immutable, auditable decision bound to exactly one execution and to the exact artifacts it authorizes.
- G6. Multi-tool orchestration (ADR-013) is preserved within one execution class.
- G7. The existing simulation path keeps working, isolated.
- G8. The creation broker validates authorization independently of any in-process object.
- G9. Provisioning can never extend authorized execution time.
- G10. The final launch specification can never add resources, privileges, attachments, mounts, capabilities or permissions beyond what the provision request authorized.
- G11. A temporary outage never degrades into a fallback, and a startup clamp never lifts without a controlled restart.
- G12. The fence can only preserve or narrow every authority fact the prelaunch decision recorded, and never extends engagement authority, pin validity or execution lifetime.
- G13. Every authorization record, receipt and acknowledgement is single-use, boot-bound, and rejected after any restart or reboot, with the consumption state durable.

### Non-goals
- Enabling Shannon or any real adapter (all default-off).
- Designing the reaper, creation broker or AppArmor profiles (ADR-017, ADR-018).
- A source-code target permission model (deferred, D8).
- Changing Checkpoint A/B semantics, target and scope policy, or private-target protections.
- Protecting against hostile code running inside the backend process (§10).

---

## 3. Decision

Adopt a **class-gated, evaluator-centred launch authority**:

1. Every adapter, execution and run has a code-owned **execution class** (`simulation`, `real`, legacy `unclassified`). Callers cannot choose it.
2. **Eligibility is distinct from authorization.** Only the prelaunch gate and the final fence authorize anything (§4.3).
3. **One pure evaluator** takes a stage and the facts that stage requires. A thin service gathers them (§6.1).
4. **Provisioning is a two-artifact protocol.** A **provision request** (known before any resource exists) is authorized by the prelaunch decision. The broker's authenticated **provision receipt** answers it. The **final launch specification** is derived mechanically from request plus receipt plus verified entry evidence and can add nothing (§7.2).
5. A **final launch fence** repeats every live authorization check, writes an append-only decision bound to the final specification hash and receipt hash, and moves `PREPARING→RUNNING` in one transaction. The fence preserves or strictly narrows every authority fact of the prelaunch decision (§8.2). DB triggers forbid `RUNNING` without a matching permitted decision (§6.3, §8).
6. **Real execution uses the creation broker only. There is no direct Docker fallback.** `DockerCliRuntime` remains the simulation runtime unless a separately approved architecture says otherwise (§7.1).
7. **Startup clamping is sticky until a controlled restart. Temporary outages after startup deny the affected stage and never enable a fallback** (§6.8).
8. **Every record, receipt and acknowledgement is single-use, boot-bound and backed by durable consumption state.** Nothing from a prior process lifetime or boot is accepted (§6.9).
9. **Every runtime-directory entry carries a code-owned permission profile that is declared in, and hashed with, the provision request.** The backend cannot choose permissions (§7.8.3).
10. `allows_execution` and `allows_runtime_launch` stay frozen as historical preparation markers. They are not launch authority.
11. All real controls start **unimplemented**. Real stays unavailable until every control is implemented, tested, released through the gates in §13, and enabled through deployment configuration.

---

## 4. Launch authority model

### 4.1 Execution class

| Value | Meaning | Who sets it |
|---|---|---|
| `simulation` | Deterministic mock-style adapter; network mode must be `none`; findings are simulated | Derived from adapter capabilities in the closed registry, inside the service |
| `real` | Any adapter that scans or analyzes for real | Same |
| `unclassified` | Legacy rows from before this ADR (D11) | Migration default only; rejected on new inserts; immutable |

Services resolve the adapter from the closed registry themselves and ignore any class a caller supplies. `is_simulated` becomes a derived property of the class. The source of the derivation is the existing `AdapterCapabilities.is_simulated` (mock `True`, Shannon `False`) **[Verified]**.

### 4.2 Existing markers

| Marker | Meaning after this ADR |
|---|---|
| `allows_execution=False` **[Verified]** | Frozen Phase 3D marker: checkpoint results and queueing never authorize launch. It is not the launch mechanism because launch depends on facts a checkpoint doesn't have. The DB CHECK and trigger clause stay untouched (changing a SQLite CHECK needs a rebuild of a large cross-field constraint). |
| `allows_runtime_launch=False` **[Verified]** | Truthfully reports "preparation never launches". Distinct from the final launch decision. |
| **Launch decisions** **[Proposed]** | The only artifacts that authorize provisioning (`provision_authorized`) or start (`launch_permitted`). |

### 4.3 Eligibility versus authorization

Stages that run before Checkpoint B cannot require it, so Checkpoint A and B are required only by the stages that authorize. Each stage can yield only its own positive verdict:

| Verdict | Stage | Meaning | Grants | Persisted as a decision? |
|---|---|---|---|---|
| `ELIGIBLE` | Creation, run creation | The request could be accepted: known adapter, class allowed, controls present, capabilities supported. No Checkpoint B yet | Nothing except permission to proceed to Checkpoint B and queueing | No |
| `READY_TO_CLAIM` | Claim | A queued row may be picked up now: class enabled and **all live checks repeated** (§6.8) | Nothing except moving to `PREPARING` | No |
| `PROVISION_AUTHORIZED` | Prelaunch | Fresh Checkpoint A/B `ALLOW`, engagement authority, pins issued, **one exact provision request evaluated** | Creating **not-started** resources exactly as declared in that request, and nothing else | Yes (`prelaunch`) |
| `LAUNCH_PERMITTED` | Final fence | Every live check repeated; receipt verified; entries verified; final specification proven derivable from the request; **every authority fact preserved or narrowed relative to the prelaunch decision** | Starting exactly the containers in the receipt, only through a launch record (real) or a permit (simulation) | Yes (`fence`) |
| `SPAWN_VALID` | Runtime boundary | The permit or launch record is valid for this exact final specification now | The start call | No |
| `DENIED` | Any | Any required fact missing, stale or failing | Nothing | Yes at `prelaunch` and `fence` while the execution exists |

Eligibility and readiness are necessary and never sufficient.

### 4.4 Effective permission

A launch is authorized **only** if, at the fence, all of the following hold. They are evaluated live, not copied from the prelaunch row.

1. **Code-owned controls manifest** complete for the (class, network mode, adapter requirements) (§9).
2. **Deployment ceiling** (effective, after any startup clamp) includes the class (D3, §6.8).
3. **Engagement permitted classes**, re-read live and intersected with the prelaunch value (§8.2), include the class (D2).
4. **Valid Checkpoint A snapshot and fresh Checkpoint B `ALLOW`** (the prelaunch result, revalidated: snapshot not expired, pins unexpired).
5. **Engagement authority** active (existing `AuthorityClock`), re-read live.
6. **Runtime and adapter capabilities**: adapter id and version exact, runtime kind and daemon identity match the frozen binding.
7. **A verified provision receipt** answering the exact request the prelaunch decision authorized, entries verified against their declared permission profiles, and a final specification derivable from request plus receipt plus entry evidence with nothing added (§7.2, §7.8).
8. **Live safety checks**: stop latch clear, no cancellation, assessment and run state valid, time budget remaining (§6.6), and for `real` the broker and reaper ready (§6.8).
9. **Non-widening** of every prelaunch authority fact (§8.2).

Any evaluation error denies.

---

## 5. The twelve decisions

### D1. Homogeneous execution class, multi-tool preserved
A run has exactly one class. It may contain any number of children (current bound 8, `app/db/models/run.py:43` **[Verified]**) using any adapters of that class. Simulation-plus-real is not allowed. ADR-013's parent/child model, per-child Checkpoint B and prelaunch, and partial-success semantics are preserved. Enforced at run creation before any run row or child exists and by DB triggers (§8.3).

### D2. Engagement permissions
Engagements gain `permitted_execution_classes`, default `['simulation']`. Adding `real` is an explicit, audited change and has no effect unless the deployment ceiling and controls also allow it. The value in force is copied into each decision. At the fence the value is re-read live and may only **narrow** relative to the prelaunch decision (§8.2). A later widening affects new executions only. **The permitted classes are not captured in the Checkpoint A/B snapshot (owner decision O-2, §17):** snapshot schema `1.0` is closed and verified by explicit version dispatch (`app/domain/policy_snapshot.py`), so a change would need a version bump. The decision rows record the value instead.

### D3. Deployment ceiling: requested, effective, and live
Three distinct things, never conflated:

- **Requested ceiling:** the setting `execution_classes_enabled` (existing `CYBERSENTINEL_` prefix convention in `app/core/config.py` **[Verified]**), default `{simulation}`. Read once at startup, never API-writable. Changes require a controlled restart.
- **Effective ceiling:** the requested ceiling after the **startup clamp**. Fixed for the life of the process. No code path raises it. Rules in §6.8.
- **Live readiness:** per-stage checks of broker, reaper, daemon and attestation state. Never cached across stages. Never changes the effective ceiling (§6.8).

Every startup emits `deployment.execution_authority_loaded` (requested set, effective set, controls hash, fingerprint, clamp reasons). A malformed value refuses startup. In system mode the setting must live where the backend's own account cannot write it (§16). The **creation broker enforces its own root-owned ceiling** (§6.5), so a backend-side setting alone can never enable real.

The **deployment fingerprint** is the sha256 of canonical JSON over: schema version, effective classes, controls-manifest hash and each registered adapter's capability hash. It contains no secrets.

### D4. One authoritative closed adapter registry
`ExecutionAdapterRegistry` is the single authority.
- An empty registry fails closed: construction with `()` raises. Defaults come only from an explicit factory such as `ExecutionAdapterRegistry.default()`, never from falsiness.
- Resolution requires an exact `(tool_id, tool_version)` match. The id-only fallback is removed.
- A single provider supplies the registry to every consumer (today it is constructed in three places).
- **Compatibility bridge:** `ClosedScannerRegistry` stays as a read-only view over the authoritative registry exposing only `simulation` adapters' inner scanners and raising for anything else. Existing callers (`app/api/deps.py:196-198`, the worker `registry` parameter, tests) keep working. It is deprecated, with removal tracked in M1.
- Registration is not readiness (D9, §9). The adapter-readiness listing endpoint may still list non-simulated adapters, but listing never makes them eligible.

### D5. Separate runtimes and a separate hardened builder
- **Simulation** keeps `build_docker_run_argv` and `DockerCliRuntime` unchanged and isolated. It keeps refusing any non-`NONE` policy **[Verified]**.
- **Real** uses a separate `RealContainerRuntime` interface whose only permitted implementation is `CreationBrokerRuntime`. There is **no adapter, flag or fallback** from `DockerCliRuntime` to the real path. Worker wiring selects the runtime by class. A startup check clamps `real` when the broker client is not ready (§6.8). A test asserts that a `DockerCliRuntime` instance is rejected for the real class.
- The **real launch builder** produces the transport-neutral **provision request** and, later, the **final launch specification** (§7.2). `CreationBrokerRuntime` renders them into typed broker operations. The broker rebuilds every Docker call itself and validates independently (§6.5). The builder never emits `docker run` argv for real.
- ADR-014 Amendment 2 would also apply to simulation in `system_unix`. ADR-020 neither accelerates nor relaxes that (conflict C-1, §14).

### D6. DNS pin lifetime
Pins are valid until the **earliest** of: DNS validation expiry, engagement authorization expiry, and the **lifetime deadline** (§6.6, fixed at the prelaunch decision so provisioning cannot extend it). The proxy never re-resolves and never extends a pin. On expiry the worker stops the execution through the existing cancellation path (**[Verified]** `execution_worker.py:746-753, 788-793`), preserves partial output, runs cleanup, and records `target_pins_expired`. Continuing requires a **new execution** with fresh Checkpoint B and prelaunch authorization. Whether the DNS policy has a TTL floor is unverified (§16).

### D7. Secret delivery
`-e KEY=VALUE` in argv is rejected. Bare `-e NAME` is also not acceptable: the resolved value remains visible through container inspection and the Docker CLI process environment. The creation broker already denies secret-like env values **[Verified, design §15.2]**.

| Class | Examples | Rule |
|---|---|---|
| S0 non-secret identifiers | execution id, in-container paths | Environment is fine |
| S1 execution-scoped, socket-bound credentials | LLM-broker token, proxy credential | **Primary design: identity is the per-execution socket.** The in-container value is a non-authoritative placeholder with no power outside that execution's socket. If a tool needs a token-shaped value, it is minted per execution, limited to the lifetime deadline, revoked at termination, and delivered only through the protected file in §7.8, under the `rt_secret_file_v1` profile. |
| S2 long-lived or third-party secrets | provider API keys, target credentials, cookies | **Never enter a tool container.** Adapters that need them are unsupported until a separate design with threat analysis is approved. |

Exposure analysis:
- Process listing: no values in argv or env.
- Container inspection: a mount path, never content.
- Logs and audit: references only, existing redaction.
- Same-UID host processes: same trust domain as the backend.
- The tool itself: intended recipient, S1 only.
- Persistence after stop: revoked, file removed, verified by cleanup.

The protected file's ownership, permission profile and mapping rules are in §7.8. If they cannot be proven for a launch, no file is created and the launch is denied (`secret_delivery_unavailable`).

### D8. Source mounts: deferred, fail closed
Source mounts are unsupported until a separate source-target permission model is approved. Interim: the only mount handles a request may declare are the **runtime directory** (read-only to the container) and the **output staging** location, both resolved by the creation broker under root-configured roots **[Verified, design §15.2]**, never caller-supplied paths. `source_dir_host` must be `None`. Adapters that need a source mount are denied `source_mount_unsupported`. No arbitrary host paths, home directories, `~/.ssh`, credential paths, `docker.sock` or symlink traversal. Consequence: Shannon (`requires_source_mount_ro=True`, `execution_adapters.py:277, 376-379` **[Verified]**) is unlaunchable.

### D9. Shannon image ownership
Registration says nothing about image readiness.

| Responsibility | Owner (roles; named people are an owner decision) |
|---|---|
| Build | Project maintainers, from a reviewed in-repo definition (to be created, e.g. `execution/images/shannon/`) at the pinned commit (`SHANNON_PINNED_COMMIT_SHA` `ccd96a28…`, `execution_adapters.py:27`). In system mode through the creation broker's `build_image` and its approved-image manifest |
| Verify | Static inspection of contents, base digests recorded, wrapper entrypoint reviewed, vulnerability scan with a tool the owner selects |
| Pin | A committed approved-image manifest records digest, base digests, upstream commit, Dockerfile hash, build date, approver. The runtime and broker refuse any digest not listed. A digest is mandatory for `real` and stored on the execution (`tool_image_digest`, `tool_commit_sha` exist **[Verified]**) |
| Maintain | Rebuild cadence set by the owner. A new upstream commit means a new adapter version, a new manifest entry and re-approval |
| Approve | The owner, recorded through reviewed change to the manifest |
| Provenance | Retained in the tool profile and execution record |

Readiness = manifest entry ∧ local digest match ∧ AppArmor verified (ADR-018) ∧ controls manifest. The wrapper entrypoint, and what starts `uds_loopback_shim.py` inside the container, belong to image ownership. Nothing starts the shim today **[Verified]**. **Shannon stays default-off.** Nothing in this ADR states or implies it is executable.

### D10. Creation denial versus launch denial

| | Creation denial | Launch denial |
|---|---|---|
| When | `ELIGIBLE` is not reached: before Checkpoint B and the durable `QUEUED` row | After the row exists |
| Causes | Unknown adapter or version, unsupported, disabled or **clamped** class, missing controls, unsupported capability (e.g. source mount), mixed-class run, invalid inputs | Revocation, stop, cancellation, fingerprint change, pin expiry, runtime or daemon mismatch, **broker or reaper unavailable**, provisioning failure, budget exhausted, `spec_exceeds_request`, `authority_widening`, `entry_permission_mismatch`, stale or replayed record |
| Result | Typed `ConflictError`/`ValidationAppError` with a stable code (HTTP 409/422). **No execution row** | Execution becomes `failed` (or `cancelled`). A `denied` decision row is written while the execution exists, in the same transaction as the failing transition |
| Audit | `execution.creation_denied`, resource = the assessment | `execution.launch_denied` with stage and reason codes |
| Why | A row requires a Checkpoint B outcome (§1.1 item 17) | The system accepted work and must record what happened |

A denied run slot fails the whole run before any run row or child exists (existing all-or-nothing abort).

### D11. Legacy classification (no exception)
Existing rows keep `unclassified`/`unrecorded`. A **read-time** function labels a row "simulation (inferred)" only when reliable evidence supports it: `tool_id == MOCK_SCANNER_ID` (the closed registry's only id for the mock) and no contradicting evidence (no non-simulated finding for that execution). Otherwise "unclassified". The inferred label is presentation only (`class_basis=inferred_legacy`), never written. **Historical audit events are never rewritten.**

**There is no application-level or database-level path from `unclassified` to any other class.** `execution_class` is strictly immutable in the DB (§8.3). At startup the reconciler cancels every legacy `queued` execution (and queued children of legacy runs) through the existing cancellation path with reason `legacy_unclassified_execution`. The claim predicate also excludes `unclassified`, so a failed sweep still cannot launch them. Executions queued at upgrade are cancelled and must be re-created (owner decision O-4, §17).

### D12. Independent reaper is a hard release gate
`C-REAPER` is required for `real` in every mode. The static flag is `True` only when ADR-017 is implemented and qualified, plus live facts (reaper `ready`, latch clear, attesting) at claim, prelaunch and fence, and independently at the broker. Real therefore runs only in `system_unix`. Lifecycle and failure behavior are in §7.6.

---

## 6. Evaluator, stages and enforcement

### 6.1 One pure evaluator with stage-specific facts

`evaluate(stage, facts) -> LaunchEvaluation` is a pure domain function: no I/O, deterministic. A thin `LaunchPermissionService` gathers authoritative facts and calls it. A stage's required facts are declared in code. **A missing required fact is a denial, never a skip.** Each stage can return only its own positive verdict (§4.3). The service re-gathers every live fact at every stage. No stage reads another stage's decision row *as a substitute for a live fact*. The fence reads the prelaunch row only as the **upper bound** for non-widening (§8.2).

| Fact | 1 Creation | 2 Run | 3 Claim | 4 Prelaunch | 5 Fence | 6 Spawn |
|---|---|---|---|---|---|---|
| Adapter exact resolution, class derivation | ● | ● | ● | ● | ● | ● (bound in request) |
| Persisted class equals registry class | – | – | ● | ● | ● | ● |
| Effective deployment ceiling and fingerprint | ● | ● | ● | ● | ● (equals prelaunch) | ● |
| Engagement permitted classes | ● | ● | – | ● | ● live, then ∩ prelaunch | – (bound in request) |
| Controls manifest (static) | ● | ● | ● | ● | ● | ● |
| Checkpoint A snapshot | – | – | – | ● | ● | – |
| Fresh Checkpoint B `ALLOW` and snapshot id | – | – | – | ● (fresh DNS) | ● (id, not expired post-commit; no DNS under write lock) | – |
| Engagement authority (live deadline `A_live`) | – | – | swept by existing expiry sweeper | ● | ● live, then min with prelaunch | – |
| Pinned-target set issued / unexpired | – | – | – | ● issued | ● unexpired, hash and `valid_until` equal prelaunch | ● in request |
| `hostname_scope_basis` and any Model B attestation | – | – | – | ● | ● equal; attestation unexpired | – |
| Run binding (`run_id` ↔ execution, assessment, engagement, target, run state and class) | – | ● | ● | ● | ● | ● (cancel event) |
| Stop latch, cancellation, assessment and run state | – | ● (run) | ● | ● | ● | ● (cancel event) |
| Runtime kind and daemon identity | – | – | ● | ● | ● | ● |
| **Live checks** (broker, reaper, attestation, daemon; §6.8) | – | – | ● | ● | ● | ● (broker, independent) |
| **Provision request hash evaluated** | – | – | – | ● | ● (equals decision) | ● |
| **Receipt verified** (signature, boot id, expiry, unconsumed) | – | – | – | – | ● | ● (broker) |
| **Entries verified against declared profiles** | – | – | – | – | ● | ● (re-verified at start) |
| **Final spec derivable; no widening** | – | – | – | – | ● | ● |
| **Non-widening of all prelaunch authority facts** | – | – | – | – | ● | – |
| Time budget remaining (§6.6) | – | – | – | ● origin set | ● | ● |
| Permit / launch record | – | – | – | – | issued | ● |

### 6.2 Stage enforcement

| Stage | Where | On denial | Fresh or persisted | Bypass prevention |
|---|---|---|---|---|
| 1 Creation | `ExecutionService.prepare_execution` (`execution_service.py:185`), before Checkpoint B DNS | Creation denial (D10) | Fresh settings; code registry | Class derived inside the service from an injected registry (the prepare path fails closed if none is injected); every creation path goes through this method; DB insert trigger rejects `unclassified` |
| 2 Run creation | `RunService.create_run` (`run_service.py`) | Whole run fails before any run row or child | Fresh | Replaces the hardcoded `image_present=False`; run class set once |
| 3 Claim | `_queued_for_this_runtime` / `claim_next_queued` (`execution_worker.py:465-597`) | Row stays `queued` with a rate-limited deferral reason. The sweep cancels only rows whose class is not in the **requested** ceiling | Persisted class; fresh live checks | Same predicate in the select and the conditional update |
| 4 Prelaunch | `PrelaunchAuthorizationGate.verify_before_launch` (`:67`) | `execution.prelaunch_denied`; `failed`; cleanup computed from real resource state, not `NOT_STARTED` once anything exists | All fresh | Returns the decision bound to the exact provision request and the pinned-target set; authority is computed **before** the prelaunch row, because the row records it |
| 5 Fence | One `BEGIN IMMEDIATE` transaction replacing the bare `_transition_preparing_to_running` (`:1012-1058`) | Fail or cancel finalization, teardown | Fresh, in one transaction | Decision insert and transition are atomic; DB triggers (§8.3) enforce consistency and non-widening; they never substitute for the evaluator; the repository rejects `PREPARING→RUNNING` through the generic `transition_status` |
| 6 Spawn | Real: broker `start_execution` (§6.5). Simulation: `DockerCliRuntime.run_scanner` (`docker_runtime.py:248`) | Refuse before any start | Fresh monotonic check | Request cannot be built without a permit; broker validates a signed record independently |

### 6.3 Final launch fence

The fence is the point at which **live authorization is repeated in full**. The prelaunch decision is never treated as proof of any live fact. Inside one `BEGIN IMMEDIATE` transaction the fence evaluator:

1. **Re-gathers every live fact** (§6.1) independent of the prelaunch row. It re-checks the **emergency-stop latch**, **cancellation** (execution and run), **assessment and run state**, the **run binding** (§8.2), **engagement authority** (`A_live`) and **engagement permitted classes** (`S_live`).
2. Confirms the prelaunch **policy snapshot** is not marked expired post-commit and the **pinned-target set** is unexpired, with hash and `valid_until` equal to the prelaunch values. (The snapshot-expiry check must use a public method of the checkpoint service, not the private one the gate calls today.)
3. Confirms **runtime kind and daemon identity** (non-NULL at this point; §8.3), **adapter identity and version**, **class**, **effective ceiling and deployment fingerprint** (equal to prelaunch's) and the **controls manifest** (equal to prelaunch's hash). It confirms `hostname_scope_basis` is equal and, for Model B, that the attestation is still unexpired.
4. Repeats the **live checks** (§6.8). For `real` it confirms reaper ready and latch clear.
5. Loads the stored **provision request** artifact and confirms its hash equals the prelaunch decision's `provision_request_hash`.
6. Verifies the **provision receipt** (§7.2.4: signature, request hash, boot id, expiry, not consumed, slot sets) and the **entry evidence** (§7.8.4: profile equality, independent verification), then **derives the final launch specification** and confirms it adds nothing beyond the request (§7.2.6). For simulation there is no receipt and no entry; the request must declare network `none`, no mounts, no entries and one scanner slot.
7. **Computes the fence authority facts** `F` from live facts and the prelaunch row `P` by the narrowing rules in §8.2.1 (`authority = min(P, A_live)`, `classes = S_live ∩ S_P`, equality for the rest) and denies if any non-widening predicate fails, if the class is not in the narrowed set, or if the narrowed authority leaves insufficient time: for `real`, less than the minimum useful runtime defined in §6.6; for simulation, remaining time that is not positive.
8. Confirms the **time budget** (§6.6) using `effective_deadline = min(lifetime_deadline, F.authority_valid_until, pins_valid_until)`.
9. Inserts the append-only `fence` decision (`outcome=launch_permitted`) carrying `provision_decision_id`, `provision_request_hash`, `provision_receipt_hash` and `final_spec_hash` and the narrowed values, and stores the final-spec artifact (and the receipt artifact if not already stored).
10. In the **same transaction**, sets `launch_decision_id` and transitions `PREPARING→RUNNING` with the existing conditional update (`container_id` is set as today).
11. Reads back the execution row (`status=RUNNING` and `launch_decision_id` equal to the decision) **before** committing.
12. Commits. Only then does it store the `launch_record` artifact (real) or mint the permit (simulation), and send `start_execution`.

A denial writes a `denied` fence decision and fails the execution in the **same** transaction, so no row is left `PREPARING` without a recorded reason.

**Authority comes from the execution row pointing at the decision**, not from the decision existing. A permitted decision inserted without the matching transition rolls back with its transaction. If one ever exists through a bug or direct SQL, it authorizes nothing and reconciliation reports `execution.launch_decision_orphaned`. `RUNNING` means "launch authorized and in progress". The actual start is evidenced by `execution.container_spawned`.

**Evaluator and trigger agreement.** The evaluator computes `F` and performs live checks. The triggers verify, over stored columns, that the row `F` is consistent with and not wider than the prelaunch row (§8.2, §8.3). The predicate sets are identical by construction: the non-widening predicates in §8.2.1 are specified once, implemented in the domain function and mirrored in SQL, and a property test generates rows with both and requires identical accept/reject results. A row that passes the triggers is **not** evidence that live authorization was repeated. Triggers cannot see live state, and a writer that bypasses the evaluator (direct SQL, a bug) can craft a trigger-valid row. The DB layer defends against accidental and buggy writers, not a compromised backend (§10).

### 6.4 In-process permit (simulation path and backend-side guard)

A frozen in-process object carrying execution id, fence decision id, **`final_spec_hash`**, class, adapter id and version, runtime kind, daemon id, fingerprint, nonce and a short monotonic expiry (provisional default 30 s). Only the issuer can create one (per-process random key). `ContainerExecutionRequest` (`docker_runtime.py:60`) requires it. `DockerCliRuntime` verifies it after daemon and image verification, right before spawn, and checks `cancel_event` immediately before spawn. Permits live in memory, so none survive a restart. **A Python object guards against buggy or accidental callers. It is not a boundary against hostile code in the backend process, and the broker never relies on it** (§6.5). Tests obtain permits from a real issuer with a test key; there is no environment-conditional bypass (owner decision O-6, §17).

### 6.5 Independent broker validation

For `real`, the backend sends the creation broker typed data plus **canonical, versioned, signed records** (data, not objects). Two record kinds:

- **Provision record**: wraps the provision request with the prelaunch decision id and hash and a nonce. It authorizes `prepare_execution` only.
- **Launch record**: binds the fence decision id and hash, `final_spec_hash`, `provision_receipt_hash`, `provision_record_hash` and a nonce. It authorizes `start_execution` only.

Both carry record version, kind, execution id, class, deployment fingerprint, controls hash, `lifetime_deadline` (boot-bound), **`boot_id` (the backend's kernel boot id)**, issued and expiry instants on the boot clock, and the backend's Ed25519 signature. Provisional validity: provision record ≤ 60 s, launch record 30 s, never beyond the effective deadline.

The broker accepts a **provision record** only if all hold:
1. The caller is the backend account (peer credentials, channel check only **[Verified design]**).
2. Strict schema. The signature verifies against the backend public key **pinned in root-owned broker configuration**. If the Ed25519 dependency (Q-10) is not approved, this path is not built and real stays unavailable. There is no unsigned or shared-secret fallback.
3. **Freshness and replay (§6.9):** `boot_id` equals the broker's current boot id; expiry is not reached on the broker's own `CLOCK_BOOTTIME`; the nonce and the execution id are **not present in the broker's durable replay store**, and are durably consumed *before any side effect*.
4. **Every declared slot is checked against the broker's own policy, never taken on trust.**
   - Slot kinds come only from the broker's closed set.
   - No capability additions, privileged mode, devices or host namespaces.
   - Networks only `none` or an internal network the broker creates.
   - Mounts only declared handles.
   - Image digest in its approved-image manifest.
   - Fixed security options and user, and the ADR-018 profile.
   - Env allow-list with secret denial.
   - Resource and concurrency caps and labels set by the broker.
   - **Each runtime entry's declared permission profile id and literal policy equal the broker's own copy of the closed profile table (§7.8.3).**
5. **Class gate from the broker's own root-owned configuration**: `real` accepted only if that configuration enables it and the broker's own build-time capability set covers the controls it implements.
6. Reaper ready and latch clear. Daemon engine id equals the pinned id and the request's `daemon_id`. ADR-018 attestation ok.
7. `lifetime_deadline` does not exceed the root-configured maximum from now.

The broker accepts a **launch record** only if, in addition to items 1 to 3 and 5 to 6 (its own nonce, boot id and expiry):
- Its durable store shows this execution in state `provisioned` (a receipt was issued in **this boot** and its hash equals `provision_receipt_hash`) and not `launch_consumed`, `stopped` or `terminal`.
- `provision_record_hash` matches the stored provision record hash.
- The final specification's `envelope_hash` equals the request's.
- **It re-inspects the created objects**: ids exist, labels, inspected-configuration digest equal to the receipt's, still not started, no attachments or mounts beyond the receipt.
- **It re-verifies the runtime-directory entries** against their declared permission profiles through the independent verifier (§7.8.4).

Any mismatch denies. One provision record and one launch record per execution, ever.

**What the broker cannot verify:** that the engagement authorization, Checkpoint B outcome or pins are true (residual R-7, unchanged). A compromised backend holds the signing key and can mint records. What it can obtain stays bounded by items 4 to 7 and the re-inspection.

> **Signing-key custody (2026-12-26; ADR-019 Part B).** The backend record key (K1) and the broker key (K2) are held under
> ADR-019 Part B: a systemd encrypted credential by default, or a documented weaker service-owned `0600` file where
> `systemd-creds` is unavailable, generated by a root-run tool and pinned by the verifier in root-owned configuration.
> If neither mode is available the path in item 2 is not built and `real` stays unavailable. The Ed25519 dependency of
> item 2 is **no longer pending**: `cryptography` is declared in `backend/pyproject.toml` (commit `7dafed1`).

### 6.6 Timeout accounting: provisioning cannot extend authorized time

- `T_exec` = `min(execution.timeout_seconds, adapter max)` **[Verified existing rule]**.
- `L0` = the boot-clock instant of the prelaunch decision, recorded in the decision and in the provision request.
- `lifetime_deadline = min(L0 + T_exec, A_P)`, where `A_P` is the engagement authority deadline at prelaunch. **Provisioning time consumes the authorized time. It is not added to it.** The deadline is part of the provision request, so the fence cannot change it (equality, §8.2).
- Pins `valid_until` = min(DNS expiry, `A_P`, `lifetime_deadline`), fixed at prelaunch and equal at the fence.
- **Effective deadline at the fence:** `effective_deadline = min(lifetime_deadline, F.authority_valid_until, pins_valid_until)`, where `F.authority_valid_until = min(A_P, A_live)` (§8.2). Because every term is ≤ its prelaunch counterpart, `effective_deadline ≤ min(lifetime_deadline, pins_valid_until)` of the prelaunch decision: **the fence can shorten the run and can never lengthen it.**
- Provisioning has its own cap `T_prov_max` (provisional 60 s, hard cap 300 s). Exceeding it denies `provisioning_budget_exceeded` and tears down.
- At spawn the container timeout is `effective_deadline − now`, derived.
- **Minimum useful runtime (provisional 30 s) applies to `real` only** (owner-approved correction D, §17). A simulation's timeout may legitimately be shorter (the DB allows `timeout_seconds` from 1), so simulation is denied only when the remaining time is not positive. For `real`, less than the minimum denies `insufficient_remaining_time`.
- The deadline is enforced redundantly: runtime wait, pin watcher, authority watcher, the broker's own deadline, and the reaper's intent deadline.
- All deadlines use `CLOCK_BOOTTIME` **[Verified `AuthorityClock`]**, stored as integer nanoseconds, converted from the clock's float seconds by flooring so the conversion can only narrow. Wall time is for audit only and is never compared. Every comparison is within one boot (§6.9). The boot id is read from the kernel boot id (`/proc/sys/kernel/random/boot_id`); like `CLOCK_BOOTTIME`, this is Linux-only.

### 6.7 Restart, revocation, cancellation, retries, concurrency, partial failure

- **Restart:** queued rows re-run all stages. Decisions and artifacts persist as evidence. `PREPARING`/`RUNNING` rows are failed with verified cleanup by existing reconciliation **[Verified]**. Legacy queued rows are cancelled (D11). Rows whose class is not in the requested ceiling are cancelled. Permits, nonces and boot-bound deadlines do not survive. **No request, receipt, final specification, record or fence decision from before the restart is ever used to authorize anything** (§6.9). Reconciliation also calls the broker's `stop_execution` (real) so the broker's durable record for that execution becomes terminal, and reports orphaned decisions.
- **Revocation** (stop latch, authority loss, pin expiry, deployment change, reaper loss): set the cancel event, revoke the permit issuer, revoke the egress and LLM-broker servers, call `revoke_execution_tokens` **[Verified]**, request `stop_execution`. Status stays `cancelling` until confirmed (AGENTS.md).
- **Cancellation** before spawn is honored by the conditional transition **[Verified]** (control moves a `PREPARING` row to `CANCELLING`, so the fence's conditional update loses) plus the explicit pre-spawn check.
- **Retries:** none automatic. A retry is a new execution through all stages. Decisions are unique per (execution, stage). Artifacts are unique per (execution, kind). Records, receipts and permits are single-use. **A lost reply is not recoverable by re-delivery** (§6.9).
- **Concurrent workers:** unsupported (ADR-016 lock **[Verified]**). The design stays correct under it through `BEGIN IMMEDIATE`, the conditional claim and the uniqueness constraints in §8.
- **Failure between provisioning and launch:** every post-provision failure runs teardown and verified cleanup. Ownership was recorded before each creation (§7.4). The current `NOT_STARTED` shortcut at `execution_worker.py:689-697` must compute real state once resources can exist.

### 6.8 Startup clamping versus temporary readiness failures

**Startup clamp (sticky).**
- Computed once, at process start, from: the requested ceiling; the static controls manifest; the mode (`real` requires `system_unix`); presence and validity of broker and reaper client configuration and pinned keys; and a **startup readiness probe** (broker and reaper `hello`, daemon identity, ADR-018 attestation, broker replay-store state) run once with a bounded window (provisional 30 s) to absorb ordering races.
- Any failing condition clamps `real` out of the effective ceiling **for the life of the process**. No timer, retry or later success lifts it. **Recovery requires fixing the cause and a controlled restart**, which re-runs the probe and emits a new `deployment.execution_authority_loaded` event.
- While clamped: creation eligibility denies `real` (`execution_class_clamped`, typed, no row). Already-queued `real` rows stay `queued`, unclaimable, shown as waiting. The sweep cancels `real` rows only if `real` is not in the **requested** ceiling (operator intent) or the row is `unclassified`.

**Temporary outage after startup (non-sticky, per stage).**
- The effective ceiling does not change, in either direction.
- Each stage that needs a live fact denies when that fact is unavailable. Claim defers (row stays `queued`, rate-limited `execution.claim_deferred`). Prelaunch, fence and spawn deny with reasons such as `broker_unavailable`, `reaper_not_ready`, `daemon_mismatch`, `replay_state_unavailable` (D10: the claimed execution fails; no automatic retry).
- **No fallback of any kind:** no `DockerCliRuntime` for a real execution, no direct daemon access, no skipping the reaper ack, no reuse of a stale receipt, request, record or cached readiness.

**Resumption.** Queued work may resume only when, at the moment of a claim attempt, **all** live checks are repeated and pass:
- Reaper `ready` and latch clear.
- Broker handshake fresh (within a readiness window, provisional 5 s), reporting the class as accepted and its replay store available.
- Daemon identity equals the row's frozen binding.
- ADR-018 attestation ok.
- Stop latch clear and session lease live.
- Engagement authority active.
- Deployment fingerprint equals the one currently loaded.

A recovered service earns no grace and leaves no "was ready earlier" state. Later stages repeat their own checks. A row that resumes starts at stage 4 with a **new** provision request and new nonces. Nothing prepared before the outage is reused.

### 6.9 Replay protection, durable state and boot invalidation

**Terms.** `boot_id` is the kernel boot id, read from the host. Every provision record, launch record, receipt and reaper ack carries its **issuer's** `boot_id` and an expiry in that boot's `CLOCK_BOOTTIME`. The boot clock restarts at reboot, so an expiry alone is ambiguous across boots. **The boot id is therefore mandatory and compared first.**

**Single-use items and where consumption is durable:**

| Item | Single use enforced by | Durable state | Consumed |
|---|---|---|---|
| Provision record (nonce, execution id) | Broker replay store, plus backend `execution_launch_artifacts` `UNIQUE(execution_id, kind='provision_record')` | Broker store (fsync); backend DB | By the broker, **before** it calls `register_intent` or touches Docker |
| Reaper ack | Reaper ledger (ack id unique per intent); broker stores the ack id | Reaper ledger; broker store | When the broker adopts it |
| `ProvisionReceipt` | Broker store state machine `provisioned → launch_consumed`; backend `UNIQUE(execution_id, 'provision_receipt')`; one fence per execution | Broker store; backend DB | The broker marks it consumed with the launch record; the backend by the single fence |
| `FinalLaunchSpec` | `UNIQUE(execution_id, 'final_spec')`; one fence per execution | Backend DB | With the fence commit |
| Fence decision | `UNIQUE(execution_id, stage)`; partial unique index on `launch_decision_id`; one-way `NULL → value` trigger | Backend DB | With the `PREPARING→RUNNING` transaction |
| Launch record (nonce, execution id) | Broker replay store; backend `UNIQUE(execution_id, kind='launch_record')` | Broker store (fsync); backend DB | By the broker, **before** it starts any container |

**Consume-then-act.** The broker commits the consumption (fsync) **before** performing the action the record authorizes. If the broker crashes after consuming and before acting, the record is gone and the action did not happen or is incomplete. The execution fails and the reaper cleans partial objects. **There is no "retry the same record".** This deliberately favors single-use over recoverability.

**The durable replay store.**
- Held by the creation broker in its own root-owned state (the C-10(c) record, extended). Per execution: execution id, request hash, receipt hash, consumed nonces, issuing `boot_id`, state in {`provision_consumed`, `provisioned`, `launch_consumed`, `stopped`, `terminal`}, and the reaper ack id. Per boot: the store epoch.
- An in-memory cache may accelerate lookups but is **never** the authority.
- If the store is unreadable, fails an integrity check, or is **absent when an epoch marker shows it existed**, the broker reports `not_ready: replay_state_unavailable` in `hello`, rejects every provision and launch record, and the backend denies the stage (§6.8). There is no in-memory-only mode and no "treat as empty". **How an operator may safely reinitialize a lost store is not defined by this ADR** (U-2(g)).
- **Pruning.** An entry is prunable only (a) when its `boot_id` is not the current boot id (every record from it is void by the boot check, so its nonces can no longer matter), or (b) in the current boot, when the record's expiry plus a clock-skew margin has passed *and* the execution is `terminal`. Per-execution `launch_consumed`/`terminal` markers are retained with the execution ledger so a second record for an old execution id is refused even after nonce pruning.

**Broker process restart (same boot).** The broker reloads the store. Any record whose nonce or execution id is already recorded is rejected `replay`. An execution in state `provisioned` whose backend has not sent a launch record can still be launched only by a **fresh, unexpired, unconsumed** launch record for that exact `final_spec_hash`; re-inspection must pass again, and the reaper intent must still be live. A launch record that was *consumed* before the crash is never honored again. Since a launch record is consumed before containers start and a crash may leave the execution partially started, the broker on restart marks any execution in `launch_consumed` without a confirmed healthy start as needing `stop_execution` reconciliation and never re-starts it.

**Backend process restart (same boot).** Reconciliation fails every `PREPARING`/`RUNNING` execution and asks the broker to `stop_execution` it. The broker marks it `stopped`, and a later record for it is rejected. The backend never re-signs or re-sends an old record. Because the execution is terminal, the fence cannot insert (the insert trigger requires `preparing`, and `UNIQUE(execution_id, stage)` blocks a second row).

**Reboot.** Every artifact from before the reboot carries a different `boot_id` and is rejected by the boot check **before** any expiry or nonce logic. The reaper reconciles first from its own ledger (design §15.7), and the backend fails every non-terminal execution (existing reconciliation). No execution from a prior boot can be resumed.

**Can an old artifact ever be accepted after a restart or reboot?**

| Artifact | Broker restart (same boot) | Backend restart (same boot) | Reboot |
|---|---|---|---|
| Provision request / provision record | **No.** Nonce and execution id in the durable store | **No.** Execution terminal; a restarted worker builds a new request with new nonces for a *new* execution | **No.** Boot id mismatch |
| `ProvisionReceipt` | **No for reuse.** It is consumed once. Never re-delivered after a lost reply | **No.** Execution terminal | **No.** Boot id mismatch |
| `FinalLaunchSpec` | **No** (bound to a consumed receipt) | **No.** The fence is unique per execution | **No** |
| Fence decision | n/a (backend DB row, consumed by the transition) | **No.** A `RUNNING` row is failed by reconciliation; no code path launches from an old fence | **No** (reconciliation, boot id on the derived launch record) |
| Launch record | **No** if consumed. If unconsumed it is accepted only while unexpired, in the same boot, and only if the broker state is still `provisioned` | **No.** The backend that signed it no longer sends it; the broker state is set to `stopped` | **No.** Boot id mismatch |

Request, receipt, final specification and fence artifacts persist in the database as **evidence only**. No code path treats a stored artifact as authority to act.

---

## 7. Runtime and network architecture

### 7.1 Runtime separation and the system-mode broker boundary

| Mode / class | Runtime | Notes |
|---|---|---|
| `development_tcp` or any non-system mode, `simulation` | `DockerCliRuntime` (existing, isolated, unchanged) | Real is unavailable in these modes. Simulation uses network `none` and no sockets or mounts, so the runtime-directory design of §7.8 does not apply. |
| `system_unix`, `real` | `CreationBrokerRuntime` only | No direct-Docker fallback, no group, shared-UID or "temporary" workaround (ADR-017 §2.9: no group, world-readable or shared-UID fallback; ADR-017 §2A: broker-only daemon access) |
| `system_unix`, `simulation` | Governed by ADR-014 Amendment 2 | Not changed by this ADR |

The worker never holds a daemon socket for real. A broker outage or refusal denies the stage (§6.8) and never degrades to `DockerCliRuntime`. The type system keeps the two runtime interfaces separate. The backend sends no Docker API requests, flags or configuration **[Verified design]**.

### 7.2 Provision request, receipt and final launch specification

#### 7.2.1 Why two artifacts and a receipt

Provisioning needs an authorization derived from *what is requested*. The final specification contains identifiers (object ids, directory identities) that exist only *after* provisioning. A single specification would be circular. The protocol therefore has three artifacts with a strictly one-way dependency:

`ProvisionRequest` → (broker) → `ProvisionReceipt` → `FinalLaunchSpec = request ⊕ receipt ⊕ verified entry evidence`

The request never contains the receipt. The receipt contains the request hash. The final specification contains both hashes. There is no cycle.

#### 7.2.2 What is known before any resource exists (the `ProvisionRequest`)

| Group | Contents |
|---|---|
| Identity | Execution, assessment, engagement, target and run ids (`run_id` null for standalone executions); request id (nonce); class; adapter id and version; runtime kind and frozen daemon id |
| Authorization context | Deployment fingerprint, controls-manifest hash, `pinned_target_set_hash`, `lifetime_deadline`, `T_prov_max` deadline, network mode, **`hostname_scope_basis`**, issuing `boot_id`. (The decision id is *not* in the request. It wraps the request in the provision record, avoiding a cycle with the decision's request hash.) |
| **Resource requirements** (closed, declarative list of slots) | Each slot: `slot_id`, `kind` ∈ {`runtime_dir`, `runtime_dir_entry`, `network`, `scanner_container`, `sidecar_container`, `output_staging`} plus parameters. Network: mode (`none` or `internal_only`), deterministic name derived from the execution id, ICC flag. Containers: role, image digest, fixed user, resource limits, security-profile name, static entrypoint id, validated argument list, S0 environment, **mounts as handles with modes**, **network attachments as slot references**, capabilities (explicitly none), privileged (explicitly false). **Entries: name, kind (`socket` or `file`), `permission_profile_id` and the literal resolved permission policy of that profile (§7.8.3).** Output staging: handle id |
| **Envelope** | The container-, network- and permission-affecting subset above (including every entry's permission policy). `envelope_hash` is its hash. `resource_requirements_hash` covers all slots. `request_hash` covers the whole request |

**Not available before creation, therefore never in the request:** Docker object ids, network id, runtime-directory identity (`st_dev`, `st_ino`, owner), the reaper intent ack id, broker-set label values that embed broker request ids, inode identities of entries, the **numeric** host UID/GID that the container's `65532:65532` maps to (the request uses the abstract subject `container_mapped_id`), and the remaining-time value at spawn.

#### 7.2.3 Broker intake, intent, provisioning, verification and receipt

1. **Validate** the provision record (§6.5 items 1 to 7), including durable consumption of its nonce (§6.9).
2. **Register intent** with the reaper, carrying `request_hash`, the declared slots, the **closed set of declared runtime-directory entry names and their permission profile ids**, `lifetime_deadline`, installation, daemon and runtime kind. Nothing is created without the reaper's signed ack. The broker verifies it, including the ack's `boot_id`.
3. **Receive the directory grant** from the ack (§7.8).
4. **Create resources in dependency order** (network, then containers and sidecars, **not started**), each with an intent recorded first (§7.4), with broker-set labels, using `--mount`-style bind semantics so a missing source path fails rather than being created.
5. **Inspect every created object**, then list all objects carrying this execution's labels and confirm the set equals the declared slots exactly (no extras).
6. Report `intent_created(ids)` to the reaper as evidence.
7. Record state `provisioned` durably, then **return the signed `ProvisionReceipt`**. The receipt is returned once. A lost reply is not re-delivered (§6.9).

Any failure aborts without a receipt. The intent remains and the reaper cleans partial objects by its normal rules **[Verified design §7.2–7.3]**. The execution fails.

**`ProvisionReceipt` contents:**
- Version, `request_hash`, execution id, daemon engine id, **broker `boot_id`**, boot-bound issue and expiry (provisional receipt TTL 60 s), nonce.
- `reaper_intent_ack_id` and its hash.
- For **every declared slot**, a binding: slot id, object kind, full 64-hex id or directory identity, name, broker-set labels digest, **inspected-configuration digest** (user, capabilities dropped, read-only root, privileged false, security options, realized mounts, realized network attachments, environment names), state `created_not_started`.
- `all_slots_bound`, and the broker Ed25519 signature (the backend pins the broker's public key from root-owned configuration).

The receipt authenticates what the **broker** observed. It is not independent of a compromised broker (R-5/R-6 unchanged). The reaper's own record of created ids corroborates it where the reaper exposes them.

#### 7.2.4 Backend verification of the receipt

Before the fence the worker verifies:
- The signature.
- `request_hash` equals the stored request's.
- **`boot_id` equals the current boot id and the receipt is unexpired.**
- **Slot sets are identical** (every declared slot bound, no extra binding).
- Each binding's inspected-configuration digest equals the digest the worker computes **from the request envelope**, so widened privileges, mounts, capabilities or attachments change the digest and fail.
- Daemon id equals the frozen binding.
- The ack is present for `real`.
- The execution is `preparing` and no `final_spec` or fence exists yet.

The receipt is stored as an artifact before the fence.

#### 7.2.5 Runtime-directory entries

Sockets and protected files are created by the backend inside the delegated directory *after* the receipt and *before* the fence, only under names declared in the request and the reaper's intent, and only with the permission profile the request declared (§7.8). Their independently verified evidence becomes **entry bindings** in the final specification.

#### 7.2.6 `FinalLaunchSpec`: derived, cannot widen

`FinalLaunchSpec` = {spec version, `request_hash`, `envelope_hash`, `provision_receipt_hash`, slot bindings from the receipt, entry bindings (name, kind, profile id, verified observed identity and permission evidence, verifier id)}. It has no free-form fields. A single constructor accepts only (verified request, verified receipt, verified entry evidence). The invariants, enforced by the constructor, the fence and the broker:

- `final.envelope_hash == request.envelope_hash`.
- The set of bound slots equals the set of declared slots exactly.
- Entry bindings are a subset of the declared entry names, and each entry's **observed permissions equal its declared policy** (never wider; §7.8.4).
- Containers started are exactly the containers named in the receipt, by id. Nothing new is created at start.
- Any item a launch would need that the request did not declare cannot be expressed and is denied `spec_exceeds_request`.

`final_spec_hash` covers the whole structure. The broker re-inspects before starting (§6.5), so a created object altered after the receipt is refused.

**Simulation:** the same artifact types exist for uniformity, with a request declaring network `none`, no mounts, no entries and one scanner slot, and a null receipt (nothing is provisioned). The decisions bind the request hash and `final_spec_hash`. `provision_receipt_hash` is `NULL`. The pinned set is the empty set with a defined empty hash and `pins_valid_until` is `NULL` (equality with `NULL` is by `IS`, §8.2). `hostname_scope_basis` is `not_applicable_no_network` (§7.7). No broker or signature is involved. In M2 the `ReceiptVerifier` interface exists, the simulation path requires that no receipt is present, and `real` is denied (`real_provisioning_unavailable`).

#### 7.2.7 Hash chain

| Artifact | Created by | Authenticated by | Hash | Binds |
|---|---|---|---|---|
| `ProvisionRequest` | Worker | Evaluator verdict, then the signed provision record | `request_hash` (includes `envelope_hash`, `resource_requirements_hash`) | Execution, adapter, class, pinned-set hash, resource requirements (incl. entry permission policies), network mode, lifetime deadline, fingerprint, controls hash, `hostname_scope_basis`, boot id |
| Prelaunch decision | Worker | DB triggers | row | The request hash and every field above, plus authority facts (§8.2) |
| Provision record | Backend | Backend Ed25519 | `provision_record_hash` | Request, prelaunch decision id and hash, nonce, boot id |
| `ProvisionReceipt` | Broker | Broker Ed25519 | `provision_receipt_hash` | `request_hash`, ack, per-slot bindings, broker boot id |
| `FinalLaunchSpec` | Worker | Derived; checked by builder, fence and broker | `final_spec_hash` | `request_hash`, `envelope_hash`, `receipt_hash`, entry bindings |
| Fence decision | Worker | DB triggers | row | Prelaunch decision id, request hash, receipt hash, `final_spec_hash`, narrowed authority facts |
| Launch record | Backend | Backend Ed25519 | `launch_record_hash` | Fence decision, `final_spec_hash`, receipt hash, provision record hash, nonce, boot id |

```mermaid
sequenceDiagram
    participant W as Worker (backend)
    participant CB as Creation broker
    participant RP as Reaper
    participant DK as Rootless daemon
    W->>W: Build ProvisionRequest, hash it, evaluate (prelaunch)
    W->>W: Store request artifact, write prelaunch decision (request_hash)
    W->>CB: provision record (signed, boot-bound) + request
    CB->>CB: validate; durably consume nonce (before any side effect)
    CB->>RP: register_intent(request_hash, slots, entry names + profiles, deadline)
    RP-->>CB: signed ack (boot-bound) + runtime directory grant
    CB->>DK: create network, containers (not started), intent first
    CB->>DK: inspect all, list by labels
    CB-->>W: signed ProvisionReceipt (state provisioned, durable)
    W->>W: verify receipt; create declared entries under declared profiles
    W->>CB: or RP: independent entry verification (U-2)
    W->>W: derive FinalLaunchSpec (no widening); fence transaction (live checks repeated; non-widening)
    W->>CB: launch record (signed, boot-bound) + final spec
    CB->>CB: durably consume launch nonce; re-inspect; re-verify entries
    CB->>DK: start the receipt's containers only
```

### 7.3 Restricted-egress topology

**Decision [Proposed]: the egress proxy is not a container.** It is a backend-hosted per-execution server on a Unix socket. The scanner reaches it only through a bind-mounted socket. No container is attached to both the execution network and any network with an outbound route.

| Component | Where it runs | Network attachments | Outbound reach |
|---|---|---|---|
| Scanner container | Rootless daemon (runtime account), created by the broker | **Exactly one**: `cs-internal-<id>` if a sidecar is required, otherwise network `none`; plus the declared mount handles | None. No gateway, no route |
| Temporal sidecar | Same daemon, created by the broker | `cs-internal-<id>` only; no sockets mounted | None |
| Execution network `cs-internal-<id>` | Created by the broker with `--internal`, labels set by the broker | Contains only the scanner and sidecar | No gateway **[Docker semantics, to be qualified in M4/M6]** |
| Egress proxy | **Backend process, host network namespace** | Not attached to the execution network; socket in the delegated runtime directory | From the host namespace, only to pinned IPs and ports in the scope; application-level enforcement plus optional host-level egress filtering for the backend account (§15) |
| Tool LLM Broker (ADR-009) | Backend process | Same pattern: socket only | To the configured provider upstream only |
| In-container shim | Inside the scanner container, binds `127.0.0.1` in the container's own loopback | Not on the execution network | None |

The scanner's HTTP(S) client talks to the loopback shim, which forwards bytes to the mounted socket. The proxy authorizes each request against the pinned scope and dials the pinned IP from the host namespace. The scanner never gains an interface, route or DNS path to the host network. The slots declared in the request (§7.2.2) fix these attachments. The final specification cannot add one.

**Cleanup ownership:** networks and containers are created by the broker with broker-set labels, registered with the reaper, and removed only by the reaper through the forwarder. The runtime directory and its entries are removed by the reaper (§7.8). The backend stops its proxy and LLM-broker servers and revokes tokens at teardown. Today sockets live under `work_dir` **[Verified]**. Moving them is conflict C-8.

```mermaid
flowchart LR
  subgraph HOST[Host network namespace]
    PX[Egress proxy - backend process]
    LB[Tool LLM Broker socket - backend process]
    UP[Pinned target IPs and LLM upstream]
  end
  subgraph RT[Rootless daemon - runtime account]
    subgraph NET[cs-internal-ID - internal, no gateway]
      SC[Scanner container]
      SD[Temporal sidecar]
    end
  end
  SC --- SD
  SC -. egress socket .-> PX
  SC -. broker socket .-> LB
  PX -- pinned IP and port only --> UP
```

**Alternatives rejected:** a dual-homed proxy container (a container with an outbound route is a bridge to compromise, with its own policy and cleanup); the scanner on a bridge with a host firewall allowlist (needs host netfilter control, unavailable to a rootless account, and puts enforcement beside the tool).

### 7.4 Lifecycle with intent recorded before every creation

`authorize → resolve and pin → request → provision → verify → entries → fence → launch → monitor → terminate → cleanup → verify cleanup`

**For every resource** (runtime directory, each entry, network, scanner container, sidecar container, output staging):
1. Record a durable intent naming the kind and its deterministic name or label.
2. For reaper-governed resources, wait for the reaper's signed ack.
3. Create it.
4. Record evidence (id) as evidence, not authority.
5. Verify it.

A crash between (2) and (4) leaves an intent with no or partial objects that the reaper cleans by its normal rules **[Verified design §7.2–7.3]**. The backend's own cleanup ledger row is already written `PENDING` at claim **[Verified]**. Per-resource intent extends it. Backend-created entries (§7.8) are recorded in the backend ledger **before** each bind or write, and their names and profiles were declared in the reaper's intent at registration.

| Step | Behavior |
|---|---|
| authorize | Stage 4 `PROVISION_AUTHORIZED` for one exact request; `L0` fixed |
| resolve and pin | Fresh DNS in Checkpoint B yields the pinned-target set (§7.5), hashed into the request |
| request and provision | §7.2.3. The worker owns the lifecycle. Sidecar managers **consume the verified network slot** and never create networks (changes `temporal_sidecar.py:263-269`) |
| verify | §7.2.4 |
| entries | §7.8 |
| fence and launch | §6.3, then `start_execution` with the launch record |
| monitor | Cancel, authority and pin-expiry watchers; backend liveness to the reaper; proxy limits (§7.5) |
| terminate | Revoke permit issuer, tokens and proxy; stop via broker; sidecar; servers |
| cleanup / verify | The reaper removes by full id and signs an attestation. The backend adopts only after verifying it |

### 7.5 Pinned-target set and proxy enforcement

A frozen value returned by the prelaunch gate, linked to the **prelaunch policy snapshot id**: engagement and target ids, canonical hostnames, pinned IPs with family, allowed ports, `issued_at`, `valid_until` (§6.6), a monotonic deadline and a content hash. Its hash is part of the provision request. `PolicyCheckpointResult` cannot carry it today **[Verified]**. Extending it must not relax the `allows_execution=False` invariant. (Restricted egress is M4; M2 uses the empty set for simulation.)

`TargetEgressScope` gets one constructor, from the set plus the engagement (private-target opt-in, redirect policy, rate limits). Tools and LLM output never supply hosts or ports. The proxy:
- Rejects every request after the effective deadline. The worker severs open tunnels and stops the execution.
- Rejects host or port mismatches, IPs outside the pins, cloud-metadata, loopback and link-local destinations (existing address policy **[Verified]**), and unapproved redirects. For HTTPS tunnels redirect safety is structural: any new host needs a new `CONNECT`, denied by default.
- Returns every pinned IP deterministically for multi-address hostnames.
- Never resolves DNS.

**Required limits [Proposed; provisional defaults, configurable within hard caps, never exceeding engagement request or concurrency limits]:**

| Limit | Provisional default |
|---|---|
| Request header line | 8 KiB |
| Total header block | 32 KiB |
| Header count | 64 (existing) |
| Request body | 1 MiB (existing) |
| Response body per request | 32 MiB, counted as streamed |
| Total bytes per execution (both directions) | 512 MiB |
| HTTP request duration | `min(300 s, remaining lifetime)` |
| `CONNECT` tunnel | idle 60 s; absolute `min(900 s, remaining lifetime)` |
| Concurrent connections | 32 per execution, 16 per destination |
| New-connection rate | engagement request rate, never higher |
| Client header, connect, upstream header timeouts | 10 s, 10 s, 15 s (existing) |

Over-limit connections are aborted and counted. Sustained violation halts the execution (`egress_limit_violation`). Requests carrying `Transfer-Encoding`, or both `Content-Length` and `Transfer-Encoding`, are rejected until the protocol suite proves a strict implementation.

### 7.6 Independent reaper lifecycle

Vocabulary follows ADR-017 and the design document. Provisional constants are theirs.

| Phase | What happens | Evidence and gate |
|---|---|---|
| 0 Readiness | Backend and reaper `hello` handshake. The execution gate requires reaper `ready`, ADR-018 attestation `ok` and verified daemon identity **[Verified]** | Re-checked live at claim, prelaunch and fence (§6.8). Denial `reaper_not_ready` |
| 1 Registration | After the provision record is verified and its nonce consumed, the **broker** (not the backend) calls `register_intent` with the **request hash**, declared slots, **declared runtime-directory entry names and permission profile ids**, `lifetime_deadline`, installation, daemon and runtime kind, before any Docker operation | `register_intent` is broker-only **[Verified]** |
| 2 Acknowledgement | The reaper commits (fsync), checks latch and readiness, creates the runtime directory and returns a **signed ack, bound to the reaper's `boot_id`,** with the grant. The broker verifies it with the pinned reaper public key. No ack, no creation | The ack id is bound in the receipt and stored as `reaper_intent_ack_id` in the fence decision (required for `real`) |
| 3 Resource intent | Per-resource intent-before-create (§7.4) | |
| 4 Provisioning | Broker creates not-started resources and reports `intent_created` (evidence) | |
| 5 Launch | The fence, then `start_execution`, refused if the latch is set, the intent isn't live or the reaper isn't ready | |
| 6 Monitoring | Backend liveness (provisional 5 s, 15 s lapse). The reaper enforces the intent deadline independently of the backend | |
| 7 Termination | Normal end: backend sends `execution_finished` and `credentials_revoked`. Stop: durable latch, then kill | Latch durable before the first kill **[Verified]** |
| 8 Cleanup and lease | The reaper takes the per-execution cleanup lease, removes by full id through the forwarder, removes the declared entries and the directory, verifies independently, signs an attestation, and **releases the lease** when it is `verified` (otherwise the row stays `pending`, `failed` or `ownership_unknown`) | The backend verifies the signature and adopts. For `real`, cleanup is never `verified` without a verified attestation |

**Reaper loss, with no unsafe fallback.** The backend never removes containers or networks itself, never creates resources without an ack, never continues an execution unsupervised, never resumes a halted real execution, and never reports cleanup `verified` without an attestation.

| When the reaper is lost | Behavior |
|---|---|
| Before registration (not ready, down, latched) | Claim defers. After claim, prelaunch denies `reaper_not_ready`. Nothing was created, so cleanup `NOT_STARTED` is accurate |
| After ack, before creation | The ledger has `registered` and no objects. The broker refuses to create without a live intent. The execution fails. Reconciliation runs when the reaper returns **[Verified design §7.2]** |
| During provisioning | No receipt, or `start_execution` refused. The execution fails. Created objects remain until the reaper removes them. Cleanup stays `pending` |
| At the fence | Denied `reaper_not_ready`. Teardown requested through the reaper channel when available, otherwise `pending` |
| After launch (running) | Within `reaper_loss_grace` (provisional ≤ the 15 s liveness bound) the backend halts the real execution (cancel event, permit and token revocation, proxy revoked, `stop_execution` via the broker as the design requires **[Verified §15.7]**), records `reaper_lost`, and the execution stays `cancelling` until an attestation arrives |
| During cleanup | Cleanup stays `pending`. The reaper resumes on restart. No backend shortcut |
| Backend and reaper both lost | The reaper reconciles first on boot from its own ledger **[Verified]** |

If the reaper stays down, the execution is stopped but unattested. The UI shows `cancelling`, never `stopped` (AGENTS.md). Operator actions are limited to `cybersentinelctl reaper` commands **[Verified design §10]**. This is a *temporary outage* under §6.8: it denies the affected stage and never changes the effective ceiling.

### 7.7 HTTPS hostname-scope release rule

**IP pinning is not hostname authorization.** Enforcement is on the pinned IP. A tool can send a different `Host` header, or a different SNI inside a TLS tunnel the proxy cannot see, and reach other sites on the same IP (shared hosting, CDNs), possibly outside the authorized scope. SNI inspection alone is not enforcement: a tool can send the authorized SNI and a different inner `Host` (domain fronting), and ECH hides SNI.

The rule applies to **hostname and URL targets**. IP-literal and CIDR targets are authorized by the address itself.

| Transport | Rule |
|---|---|
| Plain HTTP | Mandatory `Host` enforcement: the header must equal an authorized hostname (and port) or the request is refused. Absolute-form versus `Host` mismatches refused |
| HTTPS (`CONNECT`) to hostname or URL targets | **Disabled by default.** The proxy refuses `CONNECT` for hostname targets. Adapters that require it are denied `https_hostname_enforcement_unavailable` |

HTTPS may be enabled only by one of two models, each requiring an owner approval recorded as an ADR-020 amendment, with `C-HTTPS-SCOPE` set `True` only in the change that lands it:
- **Model A, enforced:** TLS interception in the proxy with a per-execution authority trusted only by that scanner, verified against Host, SNI, ECH-blocking and domain-fronting tests.
- **Model B, attested residual risk:** the engagement carries an explicit, unexpired attestation, with evidence, that each pinned IP serves only authorized hostnames. The evaluator requires it at prelaunch, and **again, unexpired and unchanged, at the fence**. The decision records `hostname_scope_basis`. Reports and the UI state "HTTPS hostname scope is not technically enforced; IP scope only".

Reports never describe pinning as hostname authorization. Each execution records `hostname_scope_basis`: `http_host_header`, `tls_intercept`, `attested_dedicated_ip`, `not_applicable_ip_target`, **`not_applicable_no_network`** (network mode `none`, as in every simulation; owner-approved correction C, §17), or `not_enforced`. **The basis is part of the provision request and is equal at the fence. It can never change between them** (§8.2).

**Protocol-security suite (required before any restricted egress is enabled):** Host validation; absolute-form mismatch; `Transfer-Encoding` and `Content-Length` conflicts, duplicates, negatives and non-numeric values; request smuggling and response splitting; header and line size limits; `Expect: 100-continue`; HTTP/1.0 and pipelining; `CONNECT` authority parsing (IPv6 brackets, userinfo); redirect parsing (relative, scheme-relative, case, IDN, trailing dot, default ports); slow clients; the limits in §7.5; proxy start failure.

### 7.8 Runtime directory, sockets and protected files: ownership and permissions

This section applies to `real` in `system_unix` only. Nothing here is assumed to work. Items marked **(Q)** are qualification items that gate `C-RTDIR` (§9).

#### 7.8.1 Host ownership versus container mapping

- **Host ownership** is what the kernel checks: the numeric host UID/GID of the file or directory. The accounts are the backend (`cybersentinel`), the reaper (`cybersentinel-reaper`), the creation broker (`cybersentinel-creator`) and the daemon owner (`cybersentinel-runtime`) **[Verified, design §15.1]**.
- **Container mapping**: the container's `65532:65532` is a *different* host UID/GID, a subordinate id in the runtime account's range. It is **read from the daemon's id map, never assumed**. It is unrelated to the backend's UID. In requests and profiles it appears only as the abstract subject `container_mapped_id`.
- **The backend cannot change ownership to a subordinate id in system mode.** The earlier approach entered the daemon's user namespace as the same UID, which a different UID cannot do (F-3 **[Verified design]**). The backend therefore does **not** `chown` or `nsenter` in system mode.
- Giving the mapped id traverse access to the directory and connect access to a socket (or read access to a file) is done by the party the qualification selects, using only the **declared** profile and candidate grants such as per-execution ACL entries. No group, world-readable or shared-UID fallback is permitted **(Q: F-3, Q-7, Q-15)**.

#### 7.8.2 Ownership table

| Resource | Created by | Host owner and permissions | Who may write | Container-visible identity | Removed by | Intent |
|---|---|---|---|---|---|---|
| Runtime directory `…/runtime/<execution_id>/` | **Reaper**, as part of the ack | Reaper; policy `rt_dir_v1` (§7.8.3); identity `(st_dev, st_ino, owner)` recorded **[Verified]** | Reaper; the **backend only inside this directory** through the delegated grant (ACL for the backend UID, or a received directory descriptor **(Q: Q-7)**); no write to `runtime/` itself or other executions | Only through the broker-created mount of the handle `runtime_dir`, mode recorded in the request **(Q)** | Reaper (`rmdir` after children) | The reaper's intent and ack |
| Declared socket entries (egress, LLM broker) | **Backend servers**, which bind them inside the delegated directory, under declared names only | Backend UID; policy `rt_socket_v1`; **the backend applies exactly the declared policy and chooses no mode** | Backend | Connect permission for the mapped id **(Q: F-3)** | **Reaper** (sockets of expected names **[Verified]**) | Declared in the reaper intent; backend ledger entry before each bind |
| Protected file (D7, S1 only) | **Backend**, in the delegated directory, `O_CREAT|O_EXCL|O_NOFOLLOW`, written once | Backend UID; policy `rt_secret_file_v1` | Backend, once | Read-only regular file, link count 1, read for the mapped id by the qualified grant **(Q)** | **Reaper** (small regular file of an expected name). The backend may unlink best-effort at teardown, but only the reaper's removal counts | Declared; backend ledger entry first |
| Network, scanner and sidecar containers | **Creation broker** (not started) | Daemon objects; broker-set labels | Broker | n/a | **Reaper**, via the forwarder, by full id **[Verified]** | Reaper intent and per-resource intent |
| Output staging (retained class) | Broker-resolved root, outside the ephemeral runtime directory | Per ADR-017 (output handling, Q-16) | Container writes into its own staging. The broker collects with `collect_output` | Writable staging handle | **Unresolved** (U-1): reports, evidence and `exec_outputs` are retained and never deleted by the reaper **[Verified]**. Custody and removal of staged output after collection are an open ADR-017 decision | Declared as an `output_staging` slot |
| Backend listening state (proxy, LLM broker) | Backend | n/a | Backend | n/a | Backend closes at teardown; a dead backend takes it with it | n/a |

Because the container sees the whole `runtime_dir` handle, the directory must contain **only the declared entry names**. Any other entry makes the broker deny `start_execution` (`unexpected_runtime_entry`) and makes the reaper's cleanup report `ownership_unknown`. The reaper never deletes directories, symlinks or mount points inside it **[Verified]**.

#### 7.8.3 Entry permission policy: fixed code-owned profile, declared and hashed

**Decision [Proposed]: permissions are a fixed, code-owned profile selected by entry kind. They are not backend-chosen values.** Each runtime entry (and the directory) in the request carries:
- `permission_profile_id`, from a **closed table** that exists in code in the backend builder **and independently in the broker**, and for entry verification in the independent verifier.
- The **literal resolved policy** of that profile, copied into the request. Therefore the policy is covered by `envelope_hash` and `request_hash`, and the prelaunch decision binds it. A policy is an ordered list of `(subject, access)` pairs plus fixed attributes. The mode bits are the *derived consequence* of the policy. The exact encoding (mode bits, ACL entries, mask) is part of qualification.

| Profile | Entry kind | Host owner class | Policy (declaration only; not asserted to work) | Fixed attributes |
|---|---|---|---|---|
| `rt_dir_v1` | runtime directory | `reaper` | owner: full; `backend`: read/write/traverse **within this directory only**, via the delegated grant; `container_mapped_id`: traverse only, **and only if qualification shows it is required**; group: none; other: none; no inheritable (default) entries | type directory; identity `(st_dev, st_ino, owner)` equals the ack's; no symlink in path |
| `rt_socket_v1` | socket | `backend` | owner: read/write; `container_mapped_id`: connect only; group: none; other: none | type socket; name from the declared set; no hardlink |
| `rt_secret_file_v1` | regular file (S1 only) | `backend` | owner: read; `container_mapped_id`: read only; group: none; other: none; no execute for anyone | link count 1; size ≤ 4 KiB (provisional); `O_EXCL|O_NOFOLLOW` creation; no later modification |

**Rules:**
1. **The backend selects a profile id only.** It supplies no mode, no ACL, no owner and no subject. The builder emits the literal policy from the table. Any entry whose literal policy differs from the table (backend side, broker side or verifier side) is denied `entry_profile_mismatch`.
2. **The policy a grant applies can equal, but never exceed, the declared policy.** Adding a subject, a permission bit, a group or other access, an inheritable ACL entry or any other access is a widening and is denied.
3. **Declared in, and hashed with, the request.** Because the policy is in the envelope, a change to any entry's permissions changes `envelope_hash`, the prelaunch decision's binding and the signed provision record. The fence and the final specification cannot differ (§7.2.6, §8.2).
4. **Independently verified before launch** (§7.8.4). Observed ⊆ declared is not accepted. Observed must **equal** declared. Widening and silent narrowing both deny, because the declared policy is the contract.
5. The concrete numeric id for `container_mapped_id` is **not in the request**. It is an observed value, read from the daemon's id map by an independent party and bound in the entry evidence. Which party can read the map, and how it reaches the party applying the grant, are open (U-2(f), §16).
6. **Not assumed to work:** ACL support on the runtime filesystem, descriptor delegation, mapped-id traversal or connect, and whether a read-only mount of the directory permits `connect()` on a socket inside it. The mount mode of the `runtime_dir` handle is a field in the request. If a qualification result requires a different mode or policy, that is an ADR amendment and a new table version (`rt_*_v2`), never a runtime choice.

**Residual:** after launch the backend, as owner of its own socket and file, could change their permissions. The broker and reaper cannot prevent it from outside. This is within the backend's trust domain (§10). The reaper's cleanup and the audit record report unexpected entries, and a periodic entry re-verification during the run is a candidate control left to the ADR-017 contract (U-2).

#### 7.8.4 Order of operations (intent-before-create preserved) and independent verification

1. The request declares the `runtime_dir` slot and each entry's name, kind and permission profile with literal policy.
2. The broker's `register_intent` carries those names and profile ids. The reaper creates the directory and returns the grant (§7.6).
3. The backend verifies the grant: type directory, owner reaper, identity equal to what the ack reports, no symlink in the path, and policy equal to `rt_dir_v1`.
4. The broker creates the containers with the directory handle bind-mounted (the source exists, so `--mount` semantics succeed) and returns the receipt (§7.2.3). Entries do not yet exist at container creation.
5. For each declared entry the backend records its own intent, creates it fd-relative, applies **only the declared policy**, then self-checks by `lstat`: type, owner, mode, link count, name.
6. The qualified access-grant step gives the mapped id exactly the declared access and nothing more.
7. **Entry verification by a party independent of the backend** compares each entry's observed type, owner, mode, ACL entries, link count, size and name with the declared policy. Mismatch denies `entry_permission_mismatch`. The party is either the broker, through read access to the directory, or a new reaper verification method. **No such reaper method exists in the current IPC (design §12), and which party performs it is an open ADR-017 contract decision (U-2).** Until it is decided, `C-RTDIR` cannot flip.
8. The verified evidence becomes the entry bindings of the `FinalLaunchSpec` (§7.2.6) and is checked again by the fence evaluator.
9. At `start_execution` the broker **re-verifies the same entries** through the same independent party (§6.5), covering the window between the fence and the start. Any difference denies.

#### 7.8.5 Qualification items (not assumed)

- **(Q)** Whether the rootless daemon can bind-mount the reaper-owned directory, and whether the container's mapped id can traverse it.
- **(Q)** Whether a read-only bind mount of a directory containing sockets still permits `connect()`. The mount mode is recorded explicitly in the request. If read-only fails, changing it to read-write is an ADR amendment, not an implicit fallback.
- **(Q)** Whether entries created after the container's creation appear inside a directory bind mount.
- **(Q)** Delegation candidate A (ACL) versus B (`SCM_RIGHTS` descriptor) (Q-7).
- **(Q)** Whether the filesystem supports the ACL entries the profiles declare, and how ACL mask interacts with the declared `group: none`.
- **(Q)** Which account can read the daemon's id map, and how the mapped id is communicated to the party that applies the grant.
- **(Q)** Whether the backend's received grant is accessible only within the single execution's directory.

Until these are qualified on a disposable host, the protected-file path and any real execution that needs sockets are unsupported, and the launch is denied (`runtime_dir_unqualified`). The shim, the mounts and the socket permissions are never "made to work" by weakening a mode or adding a group.

---

## 8. Data model and migration

The latest migration is `20261224_0020`. M1 and M2 use **two migrations** (owner decision O-5, §17): `0021` for classification (M1) and `0022` for launch decisions and the fence (M2). Confirm the numbering before writing.

### 8.1 Fields and tables

| Item | Decision |
|---|---|
| `assessment_executions.execution_class` | **Add** (0021). `VARCHAR(16) NOT NULL DEFAULT 'unclassified'`, CHECK in (`unclassified`,`simulation`,`real`) |
| `assessment_executions.network_mode` | **Add** (0021). `VARCHAR(24) NOT NULL DEFAULT 'unrecorded'`, CHECK in (`unrecorded`,`none`,`internal_only`,`restricted_egress`) |
| `assessment_executions.launch_decision_id` | **Add** (0022). Nullable, column-level reference to the decision table (SQLite requires a NULL default for a referencing `ADD COLUMN`; confirm on a scratch database) |
| `assessment_runs.execution_class` | **Add** (0021), same pattern as executions |
| `engagements.permitted_execution_classes` | **Add** (0021), default `['simulation']`, validated against the closed class set |
| **New table** `execution_launch_decisions` | §8.2 (0022) |
| **New table** `execution_launch_artifacts` | (0022) Append-only store of the canonical `provision_request`, `provision_record`, `provision_receipt`, `final_spec` and `launch_record` so the hashes in decisions are verifiable later and backend-side issuance is single-use. All five kinds are in the CHECK from the start so a later milestone needs no table rebuild; in M2 only `provision_request` and `final_spec` are used. Columns: `id`; `execution_id`; `assessment_id`; `engagement_id`; `target_id`; `kind`; `canonical_json` (bounded size, **no secrets, references only**); `sha256`; `boot_id`; `signature` and `signer_key_id` (signed kinds); `created_at`. `UNIQUE(execution_id, kind)`; composite foreign key as in §8.2. The `launch_record` row is written after the fence commit and before the broker call. |
| Rejected | `adapter_contract_version`, `is_simulated` on executions (derived) |

### 8.2 Launch-decision table (append-only)

**Columns:** `id`; `execution_id`; `assessment_id`; `engagement_id`; `target_id`; `run_id` (nullable); `stage` (`prelaunch`, `fence`); `outcome`; `reason_codes_json`; `execution_class`; `adapter_id`; `adapter_version`; `network_mode`; `runtime_kind`; `daemon_id`; `deployment_fingerprint`; `controls_manifest_hash`; `boot_id`; `engagement_permitted_classes_json`; `policy_snapshot_id`; `pinned_target_set_hash`; `pins_valid_until_boot_ns`; `lifetime_deadline_boot_ns`; `authority_valid_until_boot_ns`; `hostname_scope_basis`; `provision_request_hash`; `envelope_hash`; `resource_requirements_hash`; `provision_decision_id` (fence rows); `provision_receipt_hash` (fence rows; required for `real`, `NULL` for `simulation`); `final_spec_hash` (fence rows); `reaper_intent_ack_id` (fence rows; required for `real`); `decided_at` (wall time, audit only).

**Comparable instants** are stored as `CLOCK_BOOTTIME` nanoseconds together with `boot_id`. Wall-clock mirrors are display only and never compared. A prelaunch row and its fence row must share one `boot_id` (a restart fails `PREPARING` rows, so a fence in a later boot cannot exist). `NULL` represents "not applicable" (for example no pins for a simulation with network `none`).

**Outcomes and stage pairing** (CHECK): `(prelaunch, provision_authorized)`, `(prelaunch, denied)`, `(fence, launch_permitted)`, `(fence, denied)`. Only `(fence, launch_permitted)` authorizes a start. Spawn-stage refusals are an execution failure plus an audit event, not a second decision.

**What the prelaunch `provision_authorized` row binds:** one exact `provision_request_hash`, its `envelope_hash` and `resource_requirements_hash`, and with them the execution, adapter id and version, class, `pinned_target_set_hash`, network mode, `lifetime_deadline`, `deployment_fingerprint`, `controls_manifest_hash`, runtime identity, **the fresh prelaunch Checkpoint B snapshot id (not the queueing snapshot)** and `hostname_scope_basis`. It also records the authority facts the fence must not widen: `engagement_permitted_classes_json` (`S_P`), `authority_valid_until` (`A_P`), `pins_valid_until` and `run_id`.

#### 8.2.1 Fence non-widening rules (the single authoritative table)

Let `P` be the prelaunch `provision_authorized` row referenced by `provision_decision_id` and `F` the fence row. Let `S_live` and `A_live` be the engagement permitted classes and authority deadline re-read live by the fence evaluator at fence time. For every field below the rule is **exact** and is implemented identically in the domain function and the trigger (§6.3):

| Field | Rule | Meaning |
|---|---|---|
| `execution_id`, `assessment_id`, `engagement_id`, `target_id` | `F = P` and equal to the execution row | Same context |
| **`run_id`** | `F.run_id IS P.run_id` (NULL = NULL; NULL→value or value→NULL is a mismatch) **and**, if not NULL, the **run binding** below | Same run context |
| `execution_class`, `adapter_id`, `adapter_version`, `network_mode`, `runtime_kind`, `daemon_id` | `F = P` and equal to the execution row; runtime kind and daemon id non-NULL | Frozen identity |
| `deployment_fingerprint`, `controls_manifest_hash` | `F = P` | Same deployment and controls |
| `policy_snapshot_id`, `pinned_target_set_hash` | `F = P` | Same Checkpoint B result and pins |
| **`pins_valid_until_boot_ns`** | `F IS P` (**equality**, including NULL) | Pins are fixed at prelaunch. The fence neither extends nor shortens them. Runtime enforcement uses the effective deadline |
| **`lifetime_deadline_boot_ns`** | `F IS P` (**equality**) | Provisioning cannot extend authorized time (§6.6) |
| **`authority_valid_until_boot_ns`** | `F = min(P, A_live)`, therefore `F ≤ P` always; for `real`, require `F > t_F + min_runtime` (the minimum useful runtime defined in §6.6); for simulation, require only `F > t_F` (positive remaining time) | Authority can only narrow. An extension granted after prelaunch is ignored for this execution |
| **`engagement_permitted_classes_json`** | `F = S_live ∩ S_P`, therefore `F ⊆ S_P` always; require `class ∈ F` | Permitted classes can only narrow. A class added after prelaunch is ignored for this execution |
| **`hostname_scope_basis`** | `F = P`, and for `attested_dedicated_ip` the attestation is live and unexpired at the fence | The basis cannot change between prelaunch and fence |
| `provision_request_hash`, `envelope_hash`, `resource_requirements_hash` | `F = P` and equal to the `sha256` of the stored `provision_request` artifact | Same request |
| `boot_id` | `F = P` | Same boot |
| `provision_receipt_hash`, `final_spec_hash` | Equal to the `sha256` of the stored `provision_receipt` and `final_spec` artifacts. `final_spec` has `request_hash = F.provision_request_hash` and `envelope_hash = F.envelope_hash` | Final spec derived from this request and receipt |
| `provision_decision_id` | Refers to a `prelaunch`/`provision_authorized` row for the same execution | Binding |
| `reaper_intent_ack_id` | Required non-null for `real`, equal to the ack in the receipt | Reaper gate |

**Effective consequence.** With `E(x) = min(lifetime_deadline, authority_valid_until, pins_valid_until)` (non-null terms only), `E(F) ≤ E(P)`: the fence never lengthens the run. This is a consequence of `F.authority ≤ P.authority` and equality of the other two, and the trigger need not recompute it.

**Run binding** (when `run_id` is not NULL), required of both prelaunch and fence rows, enforced by the evaluator and by trigger:
- A run `r` exists with `r.id = run_id`.
- `r.assessment_id = execution.assessment_id`, `r.engagement_id = execution.engagement_id` and `r.target_id = execution.target_id` (runs carry both columns **[Verified]**; the existing `0015` trigger checks only the assessment).
- The execution's `run_id` column equals the decision's `run_id`. A standalone execution has `run_id` NULL.
- `r.execution_class = execution.execution_class`.
- At the fence, `r` is not terminal or cancelled (a live check, not a trigger fact).

A composite foreign key `(run_id, assessment_id, engagement_id, target_id)` to runs requires a unique index on those columns of `assessment_runs` (additive); the same predicate is enforced by trigger regardless.

**Integrity:**
- `UNIQUE(execution_id, stage)`; `UNIQUE(id, execution_id)`.
- **Composite foreign key** `(execution_id, assessment_id, engagement_id, target_id)` → `assessment_executions(id, assessment_id, engagement_id, target_id)`, backed by a new unique index on that tuple of the existing table (`CREATE UNIQUE INDEX`, not a table rebuild). `execution_launch_artifacts` uses the same composite key. Foreign keys are enforced on application connections **[Verified]**.
- `policy_snapshot_id` foreign key plus a trigger that the snapshot belongs to the same engagement and target (the existing `trg_executions_snap_b_belongs_to_context` pattern **[Verified]**).
- Triggers: update and delete abort (decisions and artifacts); insert requires the execution to be `preparing`; class, network mode, runtime kind and daemon id equal the execution's; `denied` requires non-empty reason codes; a `launch_permitted` row requires the execution's `launch_decision_id` to be `NULL`.
- **Hash-to-artifact equality (triggers):** a decision's `provision_request_hash`, `provision_receipt_hash` and `final_spec_hash` must equal the `sha256` of the stored artifact of the matching kind for that execution. The artifact must be stored first, in the same or an earlier transaction.
- **Fence-to-prelaunch binding (trigger):** a `fence`/`launch_permitted` row requires the `prelaunch`/`provision_authorized` row of §8.2.1 and enforces **every predicate in that table that can be expressed over stored columns**. The subset rule `F ⊆ S_P` is expressed over canonical sorted JSON arrays with SQLite JSON functions (already a project requirement **[Verified]**). The boot-clock comparisons are numeric.
- For `real`, a fence row requires non-null `provision_receipt_hash` and `reaper_intent_ack_id`.

**Agreement with the evaluator.** The evaluator is the only component that computes `F` from live facts. Triggers recheck the same predicates over stored values. Neither substitutes for the other:
- The evaluator is responsible for everything triggers cannot see (live authority, live classes, the latch, cancellation, snapshot expiry, reaper and broker state, receipt signature and boot id, entry verification, run state, attestation expiry).
- Triggers are responsible for keeping the stored record consistent and non-widening even if a writer bypasses the evaluator by accident.
- A passing trigger set never constitutes authorization (§6.3).

### 8.3 Constraints and triggers on executions and runs (SQLite-only, per project convention)

New triggers are created as **separate** triggers, following `0016`/`0017`; the existing `trg_executions_immutable_and_transitions_update` and `trg_executions_runtime_invariants_update` are not recreated.

**Migration ownership of the triggers.** `0021` (M1) creates items 1, 2, 3 and 5 below (rejection of new `unclassified` rows, class and network-mode immutability, simulation requires `none`, run-class immutability and child-class equality). `0022` (M2) creates item 6 (launch binding, with the `launch_decision_id` partial unique index) and every trigger on `execution_launch_decisions` and `execution_launch_artifacts` (append-only, insert requires `preparing`, hash-to-artifact equality, fence-to-prelaunch binding, run binding, snapshot-belongs-to-context). Item 4 adds no new trigger: the existing `0016`/`0017` write-once triggers stay, and the non-NULL-by-`PREPARING` rule is enforced by the `0022` decision-insert trigger and the fence. Item 7 is a non-change.

1. Reject new rows with `execution_class='unclassified'` (executions and runs).
2. **`execution_class` and `network_mode` are strictly immutable after insert, with no exception.**
3. `execution_class='simulation'` requires `network_mode='none'`.
4. **Runtime identity:** `runtime_kind` and `daemon_id` are already write-once and assignable only while leaving `QUEUED` (`0016`, `0017` **[Verified]**), and the claim writes both. Because `ExecutionService.resolve_runtime_binding()` can return `None`, rows may legitimately be created with NULL identity. **They must be non-NULL by `PREPARING`; this is enforced at the fence and by the decision-insert trigger (owner-approved correction B, §17), not at row insert.**
5. **Run class:** `assessment_runs.execution_class` is immutable after insert (a separate trigger on runs, in addition to the existing `trg_assessment_runs_lifecycle_invariants_update`). A child insert requires the child's class to equal the run's. An `unclassified` run accepts no new children. A run's class is set once, at run creation, before any child exists.
6. **Launch binding:** `launch_decision_id` may change only `NULL → value`, and only in the same `UPDATE` that sets `status` from `preparing` to `running`. That `UPDATE` requires a decision `d` with `d.id = NEW.launch_decision_id`, `d.execution_id = NEW.id`, `d.stage='fence'`, `d.outcome='launch_permitted'`, class, network mode, runtime kind and daemon id equal to the execution's, `d.run_id IS NEW.run_id`, **and** a `final_spec` artifact whose hash equals `d.final_spec_hash` (and, for `real`, a `provision_receipt` artifact whose hash equals `d.provision_receipt_hash`). A **partial unique index** on `launch_decision_id` (where not null) binds each decision to at most one execution. With `UNIQUE(execution_id, stage)` the relation is one-to-one. The repository additionally refuses `PREPARING→RUNNING` through the generic `transition_status`.
7. The `allows_execution = 0` CHECK and trigger clause are untouched.

**One-time use and replay.**
- **Database level:** one prelaunch and one fence decision per execution; one artifact per kind (so one provision record and one launch record per execution on the backend side); one decision per execution.
- **Protocol level (durable):** every record, receipt and ack carries a single-use nonce and a boot id. The **creation broker's durable replay store** (§6.9) consumes each nonce and execution id with fsync *before* the action it authorizes and survives broker process restarts. The reaper's ledger makes each ack single-use per intent.
- **Boot and restart:** records from another boot are rejected by `boot_id` before any other check. Nothing survives a restart as authority (§6.9). The in-memory permit of §6.4 is process-local and unaffected.

### 8.4 Technique, upgrade, downgrade, legacy

- Raw `ALTER TABLE ... ADD COLUMN` with a constant default is the project's convention **[Verified]**, including a column CHECK (`0017`). It avoids row rewrites, so terminal-row triggers never fire. I have not executed it for these columns. Behavior of `ADD COLUMN ... CHECK` / `REFERENCES` against existing rows, `DROP COLUMN` with dependent triggers and indexes, and creating the unique indexes must be confirmed on a scratch database during implementation.
- A **declarative composite foreign key cannot be added to the existing table by `ADD COLUMN`** (it needs a rebuild). The executions-to-decision link and the run binding are therefore enforced by triggers and the partial unique index. The new tables can declare their composite foreign keys directly.
- Non-SQLite dialects fail closed (as soft-delete does).
- Order: columns, tables, indexes, then triggers (so defaults never trigger them).
- **Legacy rows** keep the defaults. D11 governs presentation and the startup sweep cancels queued legacy rows.
- **Downgrade of `0022`** refuses if any decision or artifact row exists. **Downgrade of `0021`** refuses if any `real` execution or any non-default engagement permission exists. Both use the `migration_guard` pattern (`require_nothing_to_lose`, ADR-016); triggers and indexes are dropped before columns (the `0017` precedent). After the first launch under this scheme downgrade is effectively impossible, by design.
- Never edit `0019` or `0020` in place. Migration tests use temporary databases only (existing fixtures; the protected real databases are never opened).

---

## 9. Controls manifest

Static flags are code-owned. Every `real` flag starts `False`. A flag flips only in the change that lands the control with its tests. Several have a **live fact** checked at each launch.

| Control | Static requirement | Live fact |
|---|---|---|
| C-FENCE | Decision and artifact tables, binding triggers, fence with repeated live checks and non-widening rules (§6, §8) | n/a |
| C-PROVISION | Request, receipt and final-spec protocol with no-widening checks (§7.2) | Receipt verified; final spec derivable |
| C-REPLAY | Durable broker replay store, boot-bound records, consume-then-act (§6.9) | Broker replay store available and consistent; boot id matches |
| C-TIME | Lifetime deadline accounting (§6.6) | Time budget remaining |
| C-READINESS | Clamp and per-stage live-check discipline (§6.8) | Live checks repeated at each stage |
| C-PLAN | Plan consumed into a typed request | n/a |
| C-BUILDER | Separate real launch builder (D5) | n/a |
| C-BROKER-RT | `CreationBrokerRuntime`, no direct-Docker path for real | Broker reachable, handshake fresh |
| C-BROKER-VAL | Independent broker validation, including entry permission profiles (§6.5) | Records and receipts verified |
| C-MOUNTS | Declared handles only (D8) | Per-launch re-inspection |
| C-RTDIR | Runtime-directory ownership, **fixed permission profiles**, independent entry verification and qualified access grant (§7.8) | Entries verified by an independent party at the fence and again at start |
| C-SECRETS | D7 and §7.8 | Token revocation reachable |
| C-APPARMOR | ADR-018 profile registry and verification | Confinement verified for this container |
| C-ROOTLESS | Rootless runtime, daemon identity binding | Daemon matches the frozen binding |
| C-NET | Worker-owned lifecycle and receipts (§7.3, §7.4) | Slot verified |
| C-EGRESS | Proxy wired with scope, limits and protocol suite (§7.5, §7.7) | Proxy healthy, scope unexpired |
| C-HTTPS-SCOPE | Model A or B approved (§7.7), required only for HTTPS egress to hostname targets | Attestation or interception active |
| C-UDS | Sockets, shim, in-container bridge | Sockets validated |
| C-LLMBROKER | ADR-009 integration | Tokens issuable and revocable |
| C-SIDECAR | Sidecar lifecycle (adapters that need it) | Healthy |
| C-IMAGE | Approved-image manifest (D9) | Digest matches |
| C-REAPER | ADR-017 implemented and qualified; intent lifecycle (§7.6) | Reaper ready, attesting, latch clear |
| C-AUDIT | Events in §11 | n/a |

A regression test asserts that `real` is denied while any required flag is `False`, whatever the settings and engagement say.

---

## 10. Security considerations and failure behavior

- **Default deny and fail closed:** any evaluation error, missing fact, unknown adapter or version, `unclassified` class, unreadable setting, unverifiable receipt, boot-id mismatch, unavailable replay store, mismatched entry permissions or unqualified runtime directory denies.
- **No bypass:** class derived inside the service; one creation path; a repository-wide test fails if any code constructs a launch request without a permit or any real path references `DockerCliRuntime`; DB triggers back the key rules.
- **No widening:** the final specification is derived, never authored. The fence, the DB and the broker each check it against the request. The fence only preserves or narrows prelaunch authority facts.
- **Honest limits:**
  - The in-process permit and the triggers protect against bugs and accidental bypass, not against code running inside the backend process.
  - A trigger-valid fence row is not proof the evaluator ran.
  - The broker's independent validation bounds what a compromised backend obtains (§6.5). Receipts are only as independent as the broker.
  - The backend can alter its own entries after start (§7.8.3).
  - `AuthorityClock` keeps its cache in-process, so a wall-clock rollback made while the backend is stopped is not detectable **[Verified]**.
  - Trust separation is the job of ADR-014/017 and none of it is proven until the WP-0S and WP-5 gates pass.
- **LLM and tools** cannot name a class, profile, mount, network, host, port, slot or permission.
- **Emergency stop** wins at every stage.
- **Scope:** a decision never widens engagement scope. Pins can only narrow what Checkpoint B validated.
- **Cleanup truthfulness:** an unverifiable cleanup is `pending`, `failed` or `ownership_unknown`, never `verified`.

---

## 11. Audit and result integrity

All new events carry `audit_schema_version` and reference fields that exist in §8. Existing `allows_execution` stays in metadata only as the documented frozen marker. Nothing hardcodes it `true`, and nothing reports a real execution merely because an adapter is registered. Events are written with `commit=False` in the same transaction as the state they describe (the existing pattern **[Verified]**).

| Event | Content (fields from §8) |
|---|---|
| `deployment.execution_authority_loaded` | Requested and effective classes, controls hash, fingerprint, clamp reasons |
| `execution.creation_denied` | Assessment id, adapter id and version, class, reason codes (including `execution_class_clamped`) |
| `execution.provision_requested` | `provision_request_hash`, `envelope_hash`, `resource_requirements_hash`, network mode, `lifetime_deadline`, `hostname_scope_basis` |
| `execution.provision_authorized`, `execution.launch_permitted`, `execution.launch_denied` | Decision id, stage, class, adapter, network mode, runtime identity, fingerprint, controls hash, policy snapshot id, pinned-set hash and `pins_valid_until`, `authority_valid_until`, permitted classes, `hostname_scope_basis`, run id, request, receipt and final-spec hashes, `reaper_intent_ack_id`, boot id, reason codes |
| `execution.fence_narrowed` | Which authority fact narrowed (`authority`, `classes`) and prelaunch versus fence values. Emitted when `F ≠ P` |
| `execution.authority_widening_denied` | Which predicate of §8.2.1 failed |
| `execution.provision_receipt_verified` | `provision_receipt_hash`, slot count, signer key id |
| `execution.final_spec_bound` | `final_spec_hash`, entry-binding names |
| `execution.spec_exceeds_request` | Which comparison failed (denial detail) |
| `execution.record_replay_rejected` | Record kind, execution id, reason (`nonce_consumed`, `execution_consumed`, `boot_id_mismatch`, `expired`, `store_unavailable`); rate-limited |
| `execution.replay_store_unavailable` | Broker reported `replay_state_unavailable`; stage denied |
| `execution.claim_deferred` | Reason code (rate-limited) |
| `execution.launch_decision_orphaned` | Decision id (reconciliation finding) |
| `execution.pins_issued`, `execution.pins_expired` | Set hash and deadlines |
| `execution.time_budget_exceeded` | Which budget, remaining time |
| `execution.reaper_intent_registered`, `_acked`, `_refused`, `execution.reaper_lost`, `execution.halted_reaper_loss` | Ack id (no key material), reason |
| `execution.resource_intent_recorded` | Resource or entry kind, deterministic name or label |
| `execution.runtime_entry_created`, `_verified` | Entry name, kind, profile id, verifying party |
| `execution.entry_permission_mismatch` | Entry name, profile id, which attribute differed (names only) |
| `execution.network_provisioned`, `_verified`, `_teardown` | Slot id, outcome |
| `execution.sidecar_started`, `_stopped` | Health and outcome |
| `execution.broker_token_issued`, `_revoked` | Reference id only |
| `execution.container_spawned` | Container id, image digest |
| `execution.egress_limit_exceeded` | Limit name, counts (rate-limited) |
| `execution.started` (existing) | Class and `launch_decision_id` |
| Cancellation and stop (existing) | Cites the control-plane stop event id |
| Reaper actions | Recorded by the reaper (ADR-017). The main audit stores attestation ids |

**Results.** `execution_class` and `simulated` come from the persisted row, not from findings (today `results_service.py:190, 225-227` derive them from findings **[Verified]** and must change). A zero-finding simulation is labelled simulated. Reports state the class, `class_basis` (`recorded` or `inferred_legacy`), `hostname_scope_basis`, and the launch decision id. Execution API schemas (`ExecutionRead`) gain `execution_class`, `network_mode`, `class_basis` and `launch_decision_id`. Audit events lacking `audit_schema_version` keep their original meaning and are never rewritten. Any UI change follows the `bv-redesign` reference (AGENTS.md), which must be inspected first.

---

## 12. Alternatives considered

| Alternative | Why rejected |
|---|---|
| Repurpose `allows_execution` as a tri-state | CHECK, trigger and domain asserts hardcode `0` (25 application files and 16 test files reference it); changing a SQLite CHECK needs a rebuild of a large constraint; blurs "queueing" with "launch" |
| Boolean `is_simulated` plus a settings boolean | No per-class controls, engagement scope or provenance |
| Adapter-level enabled flag only | No engagement dimension or provenance |
| Per-engagement signed launch grants | Excessive for the local MVP; a possible later input to the evaluator |
| Config-only enablement | Lets a flag enable real before controls exist |
| Mixed-class runs | Simulated findings could sit inside a real aggregate |
| Persist blocked rows for creation denials | A row needs a Checkpoint B outcome |
| Extend `build_docker_run_argv` for networks | Weakens the simulation boundary |
| Direct-Docker fallback when the broker is unavailable | Contradicts ADR-014 Amendment 2 and defeats trust separation |
| In-process permit as the only validation | Not independent of a compromised backend |
| Dual-homed proxy container, or bridge plus host firewall | §7.3 |
| SNI inspection as hostname enforcement | Bypassable (domain fronting, ECH) |
| One-time `unclassified→simulation` exception | Rewrites classification of history; replaced by cancellation (D11) |
| Declarative composite FK from executions to decisions | Needs a table rebuild in SQLite; triggers and a partial unique index used instead |
| One specification containing receipt-derived data, authorized once | Circular: authorization would depend on identifiers that exist only after the resources it authorizes; replaced by request, receipt, derived final specification (§7.2) |
| Authorizing provisioning with a decision that binds nothing about resources | Lets the later specification add resources; replaced by binding the exact request hash (§8.2) |
| Auto-recovering clamp | Silent re-enabling of real without a controlled restart; replaced by sticky clamp plus per-stage live checks (§6.8) |
| Clamping on every temporary outage | Would cancel or strand queued work and change the ceiling without operator action; replaced by per-stage denial |
| Mounting individual sockets before the container exists | The sockets are created by the backend after the intent ack, so they cannot exist at container creation; a directory handle declared in the request avoids the ordering problem (§7.8.4) |
| Fence recording its own authority facts without a relation to prelaunch | Lets a later live read extend authority, classes or scope; replaced by equality or min/intersection rules (§8.2.1) |
| Fence that only copies prelaunch authority facts | Would ignore a revocation or narrowing that happened after prelaunch; replaced by live re-read then narrowing |
| Backend-chosen modes and ACLs for runtime entries | Backend could widen a grant; replaced by fixed code-owned profiles, declared and hashed (§7.8.3) |
| Permitting observed permissions narrower than declared | A silent mismatch between the contract and reality; replaced by exact equality |
| In-memory nonce cache as replay authority | Lost on restart; replaced by a durable consume-then-act store (§6.9) |
| Re-delivering a lost receipt or retrying a consumed record | Weakens single-use for recoverability; the execution fails instead |
| Expiry-only invalidation across reboot | The boot clock restarts, so an old expiry can look valid; boot id is compared first |
| Capturing permitted classes in the policy snapshot | Snapshot schema `1.0` is closed and version-dispatched; a bump is needed for no added safety, since decisions record the value (§17, O-2) |

---

## 13. Implementation milestones and release gates

**Throughout every milestone no real adapter is enabled and Shannon stays default-off.** The controls manifest keeps `real` denied until M8.

| # | Outcome | Acceptance criteria and tests |
|---|---|---|
| **M0** Decisions | ADR-020 present in the repository as a file (its Git commit is pending separate authorization); ADR-013, `ARCHITECTURE.md` and ADR-017 contract amendments agreed (§14, §15); roles for D9 named; source-target ADR scheduled; HTTPS model chosen or left disabled | Owner decisions in §15 and §17 recorded; no code |
| **M1** Class model and eligibility | Migration `0021` (class, network mode, run class, engagement field); closed registry fix and bridge; creation denial; claim predicate; legacy sweep; audit and results corrections | Empty registry raises and `()` never activates defaults; unknown version denied; caller cannot spoof class; creation denial writes no row; mixed-class run rejected; direct service call and alternate routes denied; zero-finding simulation labelled; `unclassified` rejected on insert; **no path from `unclassified` to another class (DB-level test)**; legacy queued rows cancelled and never claimable even if the sweep is disabled; D11 labels; upgrade, downgrade and refusal on a scratch database; **`real` is denied at every stage while any required control flag is `False`, regardless of configuration settings or engagement permissions** |
| **M2** Decisions, artifacts, fence and time budget (simulation only) | Migration `0022` (decision and artifact tables, composite integrity, binding triggers); fence with repeated live checks and non-widening; in-process permit; runtime-boundary check; `L0`/`lifetime_deadline`; simulation request and derived final spec; `ReceiptVerifier` interface only | See M2 list below |
| **M3** Request, receipt, specification and real builder (host-free) | `ProvisionRequest`, `ProvisionReceipt`, `FinalLaunchSpec` types and constructor; real builder; declared-handle mounts; entry permission profiles; secret classes; AppArmor/seccomp fields; fake creation broker with §6.5 validation, durable replay store and receipt signing | See M3 list below |
| **M4** Network lifecycle, readiness and HTTP restricted egress | Worker-owned lifecycle, slots and receipts, intent-before-create, pinned-target set, pin watcher, hardened proxy, topology per §7.3, **startup clamp and per-stage live checks (§6.8)** | See M4 list below |
| **M5** UDS, shim, LLM broker, sidecar, runtime directory | Reaper-owned runtime directories, entry creation under fixed profiles, independent entry verification, shim startup owned by the image, sidecar consuming a slot, protected file only if needed | See M5 list below |
| **M6** Reaper and creation broker | ADR-017 work packages through qualification; the contract amendments of §14 (C-10 a to g, U-2); backend broker client replacing direct Docker for system mode; real signed-record, receipt and replay-store validation against the real broker | Per ADR-017 and the roadmap; the reaper-lifecycle matrix of §7.6 (loss at each phase); kill-the-backend orphan reaping; ack and attestation verification; no-ack-no-create; broker restart replay tests against the real broker; closes C-1, C-8 and C-10 |
| **M7** HTTPS hostname scope (only if approved) | Model A or B implemented | Host, SNI, ECH and domain-fronting tests (A) or attestation lifecycle and disclosure tests (B); otherwise HTTPS stays disabled and M7 is skipped |
| **M8** Controlled real-adapter enablement | Image provenance and manifest, flip flags one by one, one adapter, default-off | Disposable-host rehearsal; all gates below; recorded owner sign-off |

**M2 tests:**
- `RUNNING` without a matching decision is rejected at the DB. A decision for another execution, assessment or engagement is rejected.
- **Non-widening (each rejected by both the evaluator and the trigger, and a property test shows the two agree):**
  - A fence with `authority_valid_until` later than prelaunch's.
  - A fence whose permitted classes contain a class absent from prelaunch's.
  - A fence with different `pins_valid_until`, `lifetime_deadline`, `pinned_target_set_hash` or `hostname_scope_basis`.
  - A fence with a different `run_id` (NULL↔value included).
  - A fence differing from the prelaunch row in request hash, envelope, resource requirements, fingerprint, controls hash, class, adapter, runtime identity or boot id.
- **Narrowing accepted and recorded:** authority shortened between prelaunch and fence yields `F.authority = A_live` and a shortened container timeout. Authority extended is ignored (`F.authority = P`). A class removed from the engagement between the stages denies. A class added is ignored.
- **Run binding:** a run belonging to another assessment, another engagement, another target, a different class, a terminal run, or not matching the execution's `run_id` is rejected at prelaunch and at the fence.
- **Live checks not delegated to the DB:** with a trigger-valid prelaunch row, an active stop latch, revoked authority, cancelled run, expired snapshot or expired pins at fence time still denies. A hand-written trigger-valid row without evaluator involvement is shown to be accepted by the DB (documenting the honest limit) and flagged by reconciliation if no matching transition exists.
- A decision hash not equal to the stored artifact hash is rejected. One fence decision per execution; one execution per decision. A second prelaunch or fence insert is rejected.
- Run-class and runtime-identity mutation rejected. NULL runtime identity at the fence denied. Stale or forged permit refused. Stop latch, authority, fingerprint and cancel changes between prelaunch and fence deny. Concurrent claims yield one decision. A restart leaves no live permits. Provisioning delay shortens the container timeout and never extends it. Simulation with a timeout under 30 s is not denied for minimum runtime.
- **Denial guarantee:** a runtime spy asserts zero `run_scanner` calls on every denial; every denial writes a `denied` decision in the same transaction as the failing transition.
- **Real denial (M1 and M2 acceptance):** `real` is denied at every stage (creation, run creation, claim, prelaunch, fence, spawn) while any required control flag is `False`, regardless of the configured ceiling, the engagement's permitted classes or any caller input; no M1 or M2 change makes a real adapter launchable.
- **Simulation regression:** the mock path still completes, is labelled simulated (including with zero findings), and `allows_execution` remains `False` everywhere.

**M3 tests:**
- **No-widening:** a final spec adding a mount, network attachment, capability, privileged flag, device, env value, extra container, extra entry or **any entry permission beyond its declared policy** is rejected (`spec_exceeds_request` or `entry_permission_mismatch`).
- A missing slot or extra binding rejected. A receipt for another request hash, another execution, another daemon, expired, with another boot id, replayed or with an invalid signature rejected. A configuration digest that differs from the request-derived digest rejected. A broker creating an extra object yields no receipt. Re-inspection drift before start denies.
- **Profile table:** the builder emits only table-literal policies. A request whose literal policy differs from the broker's own table is refused at provision time. A request in which the backend alters any entry permission changes `request_hash`, so a stale signed record fails.
- A launch record bound to a different `final_spec_hash` or receipt hash rejected. Forged, replayed, expired, wrong-boot or unsigned records rejected. Unapproved image rejected. Broker refuses `real` when its own ceiling is off.
- **Replay, with the fake broker's durable store in a temp directory (never a real data directory):**
  - Process restart (new broker instance over the same store) rejects a re-sent provision record and a re-sent launch record.
  - A crash injected after consume and before `register_intent` leaves no resources and cannot be retried.
  - A lost receipt reply is never re-delivered.
  - A corrupted, truncated or missing store with a present epoch marker yields `replay_state_unavailable` and refuses everything.
  - A simulated reboot (injected boot id) rejects request, receipt, final spec and launch record from the earlier boot before expiry or nonce logic.
  - Pruning removes only prior-boot or expired-terminal entries and never permits reuse of a retained execution id.
- No `DockerCliRuntime` reachable for real. Argument injection and mount-escape cases. Secret scanning of request, receipt, spec, logs and audit. `build_docker_run_argv` still refuses non-`NONE`.

**M4 tests:**
- Topology: the scanner has exactly one attachment and no route to the host namespace. Provision, verify and teardown with failure injection. Pin expiry stops the run. DNS rebinding cannot reach unpinned IPs. Protocol suite. Every §7.5 limit. HTTPS `CONNECT` to hostname targets refused. Proxy start failure. Cleanup never touches another execution's resources.
- **Sticky clamp:** broker or reaper down at startup clamps `real`, and it stays clamped when the service returns until restart. Restart re-probes and re-emits the authority event.
- **Temporary outage after startup:** claim defers; prelaunch, fence and spawn deny; the effective ceiling is unchanged; `DockerCliRuntime` is never invoked for real; `replay_state_unavailable` denies.
- **Resume:** queued work is claimed only after every live check passes at claim time. A stale readiness value, request, receipt or record is never accepted, and a resumed row builds a new request with new nonces. Rows are cancelled only when `real` leaves the requested ceiling.

**M5 tests (with a fake reaper and broker; nothing assumed about mapped ids or ACLs):**
- The backend cannot write outside the delegated directory. Entries only under declared names. An unexpected entry denies start and yields `ownership_unknown`. Symlink, bind-mount or replaced directory detected.
- **Permission profiles:**
  - The backend cannot choose a mode or ACL.
  - Each entry kind is created with exactly its table policy.
  - A widened mode, an extra ACL entry, a group or other bit, an inheritable entry, a wrong owner, a link count above 1 or an oversize file each denies `entry_permission_mismatch`.
  - A silently narrower result also denies.
  - A permission change between the fence and the start is caught by the broker's re-verification.
  - The profile policy is covered by the request hash.
  - Verification is by an independent party in the test harness, not by the creating code.
- Protected-file mode, owner and link count verified. Entry removal only by the reaper. The backend never `chown`s or `nsenter`s in system mode.
- Read-only mount, directory-mount visibility, ACL support, mapped-id access and delegation mechanism are **disposable-host qualification gates** (nothing is assumed).
- Sidecar start and health failure. Revocation severs tunnels. Secrets absent from env, argv and inspect output. Intent-before-create crash-window tests.

**Release gates for real execution (all required):**
- Every applicable manifest flag `True`.
- Creation broker and reaper qualified (WP-0S and WP-5) and ready.
- Direct-Docker use replaced for system mode (C-1 closed).
- **The ADR-017 contract amendments approved and implemented (C-10 a to g closed), including the entry-verification party, permission-profile application and the durable replay store (U-2).**
- **Custody and removal of staged output decided and implemented (U-1).**
- Runtime-directory ownership, entry permissions, entry verification and mapped-id access qualified on a disposable host.
- AppArmor verified on the real runtime. Approved-image manifest entry. Protocol suite passing. HTTPS disabled or an approved model implemented.
- Cleanup verified after every failure mode. Intent-before-create proven by crash-window tests.
- Startup-clamp, outage-resume and **broker-restart/reboot replay behavior** proven.
- An independent security review of the fence, the request-receipt-specification chain, broker validation and egress.
- A disposable-host rehearsal.
- Explicit owner enablement through deployment configuration.

Shannon additionally needs complete image provenance, a source-mount-free plan or the source-target model, wired secrets, sidecar and network lifecycle, and the reaper.

**Cross-milestone regression suite** accumulates: bypass attempts (direct service call, alternate routes, forged class, forged permit or record, direct-Docker path for real); restart behavior; permission revocation at each stage; concurrent workers; stale permits; DNS expiry and rebinding; network, proxy and reaper failures; secret leakage; mount escapes; cleanup failures; database-level launch restrictions; widened-specification and widened-authority attempts; replay across broker restart and reboot. All tests run through `scripts/run_tests.sh` on temporary databases only.

---

## 14. Conflicts with existing decisions

- **C-1: ADR-014 Amendment 2 and ADR-017 §2A versus current code.** They say the backend has no daemon access. The worker uses `DockerCliRuntime` directly **[Verified]**. ADR-020 requires the broker for real and keeps `DockerCliRuntime` for simulation, but does not close the gap. Closed at M6. System mode cannot run any execution until the backend broker client exists.
- **C-2: ADR-013** lacks an execution class on runs. Amended by D1.
- **C-3: ADR-009** describes the Tool LLM Broker as reachable from the container network. The implementation uses per-execution sockets. Minor drift; sockets kept.
- **C-4: ADR-006** (mock first, real adapters later) is consistent. This ADR is the mechanism.
- **C-5: `docs/ARCHITECTURE.md:315`** targets at least two real tools in the first usable release. Real enablement is gated on M6 to M8, and security controls are never deferred (AGENTS.md).
- **C-6: ADR-018** requires verified AppArmor in system mode. ADR-020 additionally requires it for every real launch regardless of mode.
- **C-7:** D12 makes real execution `system_unix`-only. `development_tcp` can never run real tools.
- **C-8:** UDS sockets and output live under `work_dir` today **[Verified]**, while ADR-017 §5 requires reaper-owned runtime directories in the transport path. Moved in M5 and M6. Socket ownership and UID mapping across the four service UIDs are open qualification items (ADR-014 Amendment 2, F-1 to F-9; design Q-7, Q-15, Q-16), not assumed.
- **C-9:** ADR-017/design constants (5 s, 15 s, 120 s) are provisional and still open (Q-5). The budgets in §6.6, §6.8 and §7.6 depend on them.
- **C-10: ADR-017 contract versus this protocol.** The current ADR-017 design has a single `prepare_execution` operation, a `hello` that reports readiness and state but not accepted classes or replay-store state, an authorization record described as "consistency and bounds", no durable broker record of issued receipts or consumed nonces, no reaper method that verifies runtime-directory entries, and no profile-based permission application **[Verified]**. ADR-020 needs the following additions to a Proposed, design-only ADR. None is assumed to exist.
  - (a) A provision request with declared slots, entry names and permission profile ids carried into `register_intent`.
  - (b) A signed receipt carrying the broker `boot_id`.
  - (c) A **durable broker record per execution** (execution id, request hash, receipt hash, consumed nonces, issuing boot id, state, ack id) with consume-then-fsync-then-act semantics.
  - (d) `hello` reporting the broker's accepted classes and replay-store state.
  - (e) An entry-verification mechanism (U-2).
  - (f) **A closed permission-profile table shared by builder, broker and verifier, and the party and mechanism that applies the declared access to the mapped id and reads the id map** (U-2).
  - (g) **The replay-store epoch marker and its safe reinitialization procedure**, and reaper acks carrying a `boot_id` that the broker verifies (U-2).

---

## 15. Consequences, trade-offs and open questions

### Consequences

**Positive:**
- One evaluator and one decision chain. Real cannot launch by configuration alone.
- Eligibility never masquerades as authorization.
- The exact request is authorized and the specification cannot exceed it.
- The fence repeats live authorization and can only preserve or narrow authority, classes, pins and lifetime.
- Provisioning cannot extend authorized time.
- The broker's validation does not depend on the backend's honesty about its own checks.
- Runtime entries cannot carry backend-chosen permissions.
- Every record is single-use across process restarts and reboots.
- The scanner has no network route to the host. Hostname scope is never overstated.
- A temporary outage never becomes a fallback and a clamp never silently lifts.
- Simulation is untouched.

**Negative and trade-offs:**
- More moving parts (evaluator, decisions, artifacts, signed records, receipts, durable replay store, intent lifecycle, permission profiles).
- A migration that is effectively one-way after the first launch.
- Executions queued at upgrade are cancelled.
- Scans longer than the pin lifetime or lifetime deadline are stopped.
- HTTPS to hostname targets is unavailable until Model A or B is approved.
- A transient outage after claim fails the claimed execution (no automatic retry).
- A consumed record cannot be retried. A crash after consumption fails the execution rather than resuming it.
- A lost or corrupted broker replay store halts real execution until an ADR-017-defined recovery.
- A startup clamp can strand queued real work until an operator restarts the backend.
- An authority extension or newly permitted class granted after prelaunch does not apply to the in-flight execution.
- Real is `system_unix`-only and blocked on the reaper and creation broker, which are design-only today.
- Shannon stays unlaunchable until the source-target model exists.
- ADR-013, `ARCHITECTURE.md` and the ADR-017 contract need amendments.
- Test fixtures that create executions directly (eight test files) and that build `ContainerExecutionRequest` (seven) must be updated.

### Genuinely unresolved owner decisions (release gates)

These cannot be made internally consistent without a decision. Both remain explicit release gates (§13).

- **U-1: Custody and removal of staged output.** Reports, evidence and `exec_outputs` are retained and the reaper never deletes them **[Verified]**. The creation broker has no removal operation. The design leaves output extraction open (Q-16, F-4). Who removes broker-staged output after `collect_output`, and whether that removal is part of the verified cleanup set, needs an ADR-017 decision before M8.
- **U-2: ADR-017 contract amendments (C-10 a to g).** Specifically: **(e)** which party independently verifies runtime-directory entries before start (the broker through read access, or a new reaper verification method); **(f)** the shared permission-profile table and who applies and verifies the mapped-id access, and who may read the daemon's id map; **(g)** the durable replay store's epoch marker, its safe reinitialization procedure, and reaper acks carrying a boot id. Without this, `C-RTDIR` and `C-REPLAY` cannot flip and no real execution that needs sockets can run.

### Still open from earlier revisions (not reopened)

1. Named individuals for the D9 roles.
2. Whether the DNS policy gets a minimum-TTL floor, or longer scans are simply stopped.
3. **HTTPS hostname scope:** disabled, Model A or Model B.
4. Migration reversibility: accept a one-way migration after the first launch, or require an export procedure.
5. ~~Whether engagement permitted classes must be captured in the Checkpoint A/B snapshot.~~ Resolved: no (§17, O-2).
6. Confirmation or tuning of the provisional values: permit TTL (30 s), `T_prov_max` (60 s), minimum useful runtime for `real` (30 s), `reaper_loss_grace`, startup probe window (30 s), readiness window (5 s), provision record validity (≤ 60 s), receipt TTL (60 s), the protected-file size bound (4 KiB) and the proxy limits.
7. Where the deployment ceiling and the broker's ceiling live in system mode so the backend account cannot modify them.
8. Backend and broker signing-key custody (ADR-019 key management) and approval of the Ed25519 dependency (Q-10). Without it the broker-validated path is not built. **Decided 2026-12-26:** custody is specified in ADR-019 Part B (owner decisions D-1 to D-8); the dependency is declared. Implementation of the key tool, pin files and the TPM2 question (open) remain.
9. Host-level egress filtering for the backend account (feasibility unverified).
10. The image-scanning tool for D9, now or at M8.
11. Whether to remove `ClosedScannerRegistry` entirely after the bridge period.
12. Confirmation that real execution being `system_unix`-only is acceptable.

---

## 16. Repository facts not verified

- System-mode configuration layout and who can write it (ADR-014/015/019).
- Whether the work or runtime directory is tmpfs on target hosts.
- DNS policy TTL clamping.
- Whether SQLite accepts the exact `ADD COLUMN ... CHECK` / `REFERENCES`, `DROP COLUMN` (with dependent triggers and indexes) and `CREATE UNIQUE INDEX` forms proposed. Not executed; `0017` is the closest precedent. Confirm on a scratch database.
- Docker semantics not tested: `--internal` and ICC on rootless Docker; `--mount` failing on a missing bind source; entries created after container creation appearing inside a directory bind mount; whether a read-only bind mount permits `connect()` on a socket inside it.
- Filesystem ACL support for the declared profiles; delegation mechanics (ACL versus descriptor); which account can read the daemon's id map; how the mapped id is communicated to the party applying the grant.
- Whether the reaper's `register_intent` reply grant can be relayed by the broker to the backend, and what the reaper's `status()` exposes about recorded object ids.
- Where the broker's durable replay store would live, its integrity mechanism and retention policy (ADR-017 contract, U-2(g)).
- Names of existing control-plane stop events.
- Details of the reaper lease and `execution_finished` semantics beyond what I read in design sections 4, 7, 8, 10, 12 and 15.
- Whether the Rust IPC structs in `src-tauri` deserialize execution responses strictly, so that new response fields need matching Rust changes (not inspected).
- The exported name and signature of the canonical-JSON/hash function in `app/domain/policy_snapshot.py` before it is reused for launch artifacts.

**Resolved by the M1/M2 planning review (2026-12-24):** SQLite foreign-key enforcement is on (`app/db/session.py:54`); JSON functions are a project requirement (`0010`); runs carry `engagement_id` and `target_id`; `runtime_kind` and `daemon_id` are already write-once (`0016`, `0017`); `run_id` is already immutable (`0015`).

---

## 17. Owner decisions recorded for M1/M2 (2026-12-24)

The owner replied "Yes, I approve" to the M1/M2 planning review. That approves committing this document and the following. Approval of this ADR as a whole, and of M3 onward, is **not** implied.

| ID | Decision | Status |
|---|---|---|
| O-1 | Add ADR-020 to the repository as `docs/adr/ADR-020-execution-launch-authority-and-runtime-gating.md` with the corrections below. The file has been added to the working tree; its Git commit is pending separate authorization | Approved (file added; Git commit pending) |
| O-2 | Permitted classes are **not** captured in the Checkpoint A/B snapshot; decisions record them | Approved (recommended option) |
| O-3 | Whether the engagement API may set `real` before M8 | **Open.** The review stated this as a question without a recommendation. Until decided, the conservative default for M1 is that the API accepts only `simulation`. Any acceptance of `real` is inert (D2) and needs an explicit decision |
| O-4 | One-way cancellation of queued legacy executions at upgrade (D11) | Approved |
| O-5 | Two migrations (`0021`, `0022`) | Approved |
| O-6 | A sanctioned test permit issuer (real issuer, test key); no environment-conditional bypass | Approved |
| A | §16 facts resolved (foreign keys, JSON, run columns, write-once identity) | Applied |
| B | Runtime identity must be non-NULL by `PREPARING`, enforced at the fence, not at insert (§8.3 item 4) | Applied |
| C | `hostname_scope_basis` gains `not_applicable_no_network` (§7.7) | Applied |
| D | Minimum useful runtime applies to `real` only (§6.6) | Applied |

Implementation of M1 and M2 follows the staged plan in the planning review: Stage 1 (class model, registry fix, `0021`), Stage 2 (eligibility, engagement classes, legacy sweep, reporting), Stage 3 (evaluator, artifacts, `0022`, prelaunch decision), Stage 4 (fence, permit, worker integration), Stage 5 (hardening), each with a review checkpoint before the next.

## 18. Amendment (2026-12-25, WP-0S results; documentation only)

Evidence: `docs/HOST_SPIKE_REPORT.md` (one disposable VM: Ubuntu 26.04.1, kernel 7.0.0-48-generic, Docker 29.10.2). **Nothing
in this amendment is implemented.** The controls manifest is unchanged: every required-control flag stays `False`, `real`
stays denied at every stage, and `MockExecutionAdapter` stays in place. Do not read anything here as permission to
start broker, reaper or egress implementation.

### 18.1 Restricted egress: owner decision, Option A (2026-12-25)

§7.3 stands. The spike confirmed its premises and added rules:

- **Qualified [Measured].** `docker network create --internal` works for the runtime account. A container on it had
  no default route and reached nothing, including a listener on a host-local address. The "[Docker semantics, to be
  qualified]" note in §7.3 is resolved for this host.
- **The default rootless bridge is forbidden [Measured].** A container on it reached a service bound to a host-local
  address. The broker must never create or attach a container to the default bridge or any network other than
  `none` or its own `cs-internal-<id>`. Before `start`, the broker inspects `HostConfig.NetworkMode` and the network's
  `Internal` flag and refuses on any mismatch, in the same way as the AppArmor check in ADR-018 §3.2.
- **Root-owned deny-all backstop [Measured].** The slirp4netns process runs as the runtime account, so container
  traffic carries that UID. An `nft` rule in the output hook of an `inet` table matching `meta skuid <runtime uid>` with
  `drop` blocked container IPv4 and container DNS (timeouts), left the Docker API (a Unix socket) and `none`-network
  containers working, was not editable from inside the container, and did not affect other accounts. The match is
  **per daemon, not per container**, which is acceptable because the rule is deny-all. It is a backstop, not the scope
  control: scope remains the backend proxy (§7.5).
- **IPv6 [Measured].** An IPv6-enabled network gave a container an address but **no default route**; a local IPv6
  target was unreachable with and without the rule. No IPv6 egress path was found. The `inet` table covers both
  families regardless.
- **DNS [Measured].** Container DNS goes through the daemon's forwarder (`10.0.2.3`) to the host resolver. A container
  on `none` or `--internal` has no resolver path. A tool that needs hostname resolution gets it only through the proxy
  (§7.5 pinned IPs).
- **Address overlap [Measured].** slirp4netns defaults to `10.0.2.0/24`, which collided with this host's own NIC. The
  installer must configure a non-overlapping range (whether the setup tool can is **not measured**).

**Consequence: the proxy limitation (accepted).** A tool that cannot reach its target through the HTTP(S) proxy shim
(raw sockets, non-HTTP protocols, tools that ignore proxy settings) is **unsupported**. The network is never loosened to
accommodate it. The adapter manifest declares its transport, and an adapter needing more is refused at registration.

**Consequence: build/assessment phase switch (new, unspecified).** The backstop is deny-all during assessment and
relaxed only for the build phase (image pulls). The switch is a root-owned component that:
1. may change only the runtime account's rule in its own `nft` table;
2. takes the phase from the broker's signed request and writes an audit record for every switch;
3. refuses to relax while any assessment container is registered;
4. has no authority over scope, targets, engagements or policy.
This component, its identity and its key custody (ADR-019) are **not yet specified** and need their own section
before any implementation. Option B (per-execution host-firewall allowlists, serialized executions or a daemon account
per execution) is **rejected** for this ADR; reopening it needs its own review.

### 18.2 Runtime directory subjects (§7.8.1 to §7.8.3)

- **Add `daemon_owner` to the closed subject set.** The daemon must traverse the bind-mount source or the mount fails.
  `rt_dir_v1` becomes: owner full; `backend` rwx within its execution directory only; `daemon_owner` traverse only;
  `container_mapped_id` traverse only (the "only if qualification shows it is required" condition is now resolved:
  **required**); group none; other none; no default entries.
- **Add `rt_root_v1`** for the `runtime/` parent: owner full; `backend` traverse only; `daemon_owner` traverse only;
  group none; other none. Without it the backend cannot reach its own execution directory.
- `rt_socket_v1` is **confirmed unchanged** (owner read/write; `container_mapped_id` connect only), including with a
  read-only bind mount.
- §7.8.1: the mapped id is `subuid_base + container_uid - 1` for the daemon measured (container 65532 -> 265531),
  but remains **read from the live id map** through the pid obtained from the socket's peer credentials, never computed
  from `/etc/subuid` (ADR-017 Q-19). The id map is readable by any account unless `/proc` uses `hidepid`.
- §7.8.4 is unchanged: observed must **equal** declared, and `daemon_owner` is now part of declared.

### 18.3 Output staging and extraction

Output staging needs a provisioning step (bounded `CAP_CHOWN` init container) and a fixed set of extraction rules
(fixed root, never `-L`, no links or special files, stream-level byte and count caps). The rules and the closed
exception are recorded in ADR-017's WP-0S amendment and apply here to the "Output staging" row of §7.8.2.

### 18.4 What this changes for `real`

With ADR-018's amendment, **`real` is unsupported on a rootless daemon of the measured class until an attach mechanism
passes the §3.3 canary** (owner decision, path (a)). The preceding feasibility findings (ACL model, socket transport,
extraction, restart semantics, egress) do not unblock `real` on their own. **An attach mechanism has since passed (§19)**, but
`real` stays denied because S1 is unresolved and other controls are unbuilt.

### 18.5 Tool qualification backlog (held)

Qualification of a first real tool is **on hold until AppArmor attach passes** (owner decision, 2026-12-25). The attach mechanism has passed
on the test host (§19); the hold continues because S1 is unresolved and the owner has not lifted it.
- **Shannon:** the only tool with an adapter. It is refused by the real-request builder today because it needs a
  source mount (deferred, D8), a Temporal sidecar and an LLM broker (ADR-009). None is supported yet.
- **ARTEX:** appears only as a candidate in `docs/ARCHITECTURE.md`, `docs/SYSTEM_MODE_ROADMAP.md` and ADR-013. It has
  **no repository URL and no inspection on record**; nothing may be assumed about it.
- **ADR-019 key custody** (where the Ed25519 signing keys live and who can read them) is still undecided, to be
  confirmed after the VM checks close.

### 18.6 Not measured (recorded so it is not assumed)

Host project quotas on the data-root (ext4, `prjquota` not enabled; enabling changes the host filesystem); concurrent
executions under any option; a non-overlapping slirp range; the phase-switch component. (An AppArmor attach mechanism has since been measured: §19.)

## 19. Amendment (2026-12-26, AppArmor attach mechanism; documentation only)

Evidence: `docs/adr/RESEARCH-AppArmor-rootless-attach.md` §8 to §11 and the matching amendment in ADR-018. One host (Ubuntu 26.04.1, kernel
7.0.0-48-generic, Docker 29.10.2, runc 1.5.3); nothing here qualifies any other tuple. No code, migration, flag or adapter changes;
`REAL_REQUIRED_CONTROLS` stay `False` and `real` stays denied.

### 19.1 What changes for C-APPARMOR and the launch path

- **Attach mechanism:** the root-owned registered runtime wrapper `cs-runc` (ADR-018, last amendment). It is part of the **integrity set**
  that `C-ROOTLESS`/`C-APPARMOR` readiness covers: its hash and path, the `daemon.json` runtime entry and the closed profile-name list.
  A mismatch is "not attested" and blocks readiness.
- **Creation broker (§6.5, §7.2):** it must set `io.cybersentinel.apparmor-profile` from the closed registry and `--runtime cs-runc` for
  assessment, build/probe and sidecar containers. The `FinalLaunchSpec` therefore carries the profile name and the runtime name as
  **frozen, signed fields**, and the fence and the broker's independent validation reject a spec that lacks either or carries a name outside the
  registry. The backend, the LLM and the tool cannot supply them.
- **Verification (replaces any `docker inspect` equality in this ADR):** runtime equals `cs-runc`, annotation equals the approved name,
  host-side read of `/proc/<init pid>/attr/current` equals `<profile> (enforce)`, and the ADR-018 §3.3 canary. Where this ADR (§6, §9,
  §13, the M-gates) refers to "AppArmor verified" or to ADR-018 §3.2, read it as this four-part check.
- **Canary retry:** the canary tolerates the kernel's audit ratelimit by waiting a quiet interval and re-running with a fresh token
  (ADR-018). The retry count is bounded and counts toward the execution's provisioning time (§6.6); exhausting it is a refusal, never a pass.
- **Stop and reaper:** every tool profile allows signal receipt from the daemon and runc peers, canaried on each host through the real
  daemon, so emergency stop (`stopping` until termination is confirmed) and the reaper's removal continue to work. A profile that fails the
  stop canary is rejected at qualification.
- **Refusal reasons:** the wrapper writes runc's JSON `--log` error when it refuses, so the broker records a reason and the audit trail does
  not contain an opaque shim error.

### 19.2 What does not change

- **S1 is an unresolved blocker.** The rootless daemon and its helpers are still unconfined on the measured host; ADR-018's Q-AA-6 default
  (not acceptable for system mode) stands, and this amendment is not an S1 result. `real` is unsupported until S1 has an accepted, measured answer.
- Every flag in the controls manifest (§9) stays `False`; nothing becomes ready because this document changed.
- The qualification hold on a first real tool (§18.5) continues; this amendment does not name or enable a tool.
- The independent reaper, the phase switch, the key-custody tool and the egress backstop are still unbuilt and unmeasured on a target host.

### 19.3 Not tested

A host reboot with the runtime registered; wrapper and profile integrity attestation; the socket (F-3) and output (F-4) paths under a
real tool profile; concurrency; S3 and S4 under the wrapper; other runc, containerd or Docker versions; and S1.

## 20. Amendment (2026-12-26, S1-c runtime and controls; documentation only)

Evidence and review record: `docs/adr/DRAFT-S1c-ADR-revision-notes.md`, `docs/adr/DRAFT-S1c-backlog-specs.md` and the matching amendment in ADR-018 (S1-c).
Nothing here is implemented, installed or tested on any host. **No code, migration, flag or adapter changes. Every required-control flag stays `False`; `real` stays denied; `MockExecutionAdapter` stays.** Read §9 together with 20.1.

### 20.1 Controls manifest

One control is added by this amendment (its flag is **`False`** and stays so until ADR-018's checks exist and are qualified):

| Control | Requirement | Live fact |
|---|---|---|
| `C-VMBOUNDARY` | The host-boundary class is `vm_boundary_verified`, or `operator_attested_lab` for an engagement carrying the owner-set lab flag (ADR-018, S1-c amendment) | The boundary checks pass for this execution; for c0, the host-class record is valid, unexpired and machine-bound |

`C-APPARMOR` continues to cover S2, S3 and S4 only, and its text is read as "S1 is covered by `C-VMBOUNDARY`". Neither control can be satisfied by the other.

### 20.2 `FinalLaunchSpec` and broker validation (§6.5, §7.2)

New **frozen, signed** fields: `host_boundary_class` (closed enum from ADR-018); for `vm_boundary_verified`, `vmm_config_digest`, `guest_image_digest` and
`vm_instance_id`; for `operator_attested_lab`, the digest of the host-class record valid at the fence, and the engagement's lab flag. The fence recomputes the class
and compares. The broker's independent validation rejects a spec that lacks the fields for its class, names an unknown class, or carries `operator_attested_lab`
for an engagement without the lab flag. A mismatch is a launch denial with a stable reason code, **never a downgrade**.

### 20.3 Runtime, egress and stop (§7.1, §7.3, §6.7)

- Under c1a the `real` runtime is a **new implementation behind the existing runtime boundary**. `DockerCliRuntime`, the simulation path and the development modes are
  unchanged, and `real` stays unavailable in them.
- **Egress (§18.1).** Option A stands for c0 (per-daemon deny-all by `meta skuid`, **[Measured]**). Under c1a the deny-all backstop is keyed to the VM's **host-owned
  network device**, which the guest cannot edit. The phase-switch component's matching key is a parameter, not a literal.
- **Phase switch (decided parameters).** The relaxed state is **time-bounded**: a provisional maximum of **15 minutes (900 s)**, set by the root-owned service's own
  configuration and **never exceeding the authorized execution window** (§6.6, §6.8). When it elapses, or on any failure, the component restores deny-all. The
  no-assessment attestation uses its own signing domain, `cybersentinel.reaper-no-assessment.v1\x00`.
- **Stop.** Under c1a an execution can be stopped by destroying the VM. `stopping` is shown until the reaper confirms the VMM process, device, overlay and firewall chain
  are gone. The container-level stop remains the first step.
- **Reaper (§7.6, ADR-017).** It stays outside the guest. Its ledger gains VM resource classes, and "cleanup verified" requires them absent.
- **Provisioning time (§6.6)** includes VM start and the ADR-018 checks; exhausting it is a refusal.

### 20.4 Platform and readiness

The readiness projection gains one stable reason, `platform_unsupported`, for non-Linux hosts. It is a block, and simulation is unaffected.

### 20.5 Signing domains (extends ADR-019 Part B)

K3 serves several contexts under **distinct domains**; a signature in one never verifies in another, and each verifier loads only its own:

| Context | Domain | Verifier |
|---|---|---|
| Cleanup attestation (exists in code) | `cybersentinel.reaper.v1\x00` | Backend |
| Forwarder destructive authorization | `cybersentinel.reaper-forwarder-authz.v1\x00` | Forwarder |
| Forwarder intent snapshot | `cybersentinel.reaper-intent-snapshot.v1\x00` | Forwarder |
| No-assessment attestation (phase switch) | `cybersentinel.reaper-no-assessment.v1\x00` | Phase-switch component |

K2's phase request needs its own domain (`cybersentinel.phase-request.v1\x00`, proposed) and K4's acknowledgement too (`cybersentinel.phase-ack.v1\x00`, proposed); they
are specified in `DRAFT-S1c-backlog-specs.md` and are not decided by this amendment. K3 compromise still reaches every K3 context (ADR-019 B.5); this amendment does not
claim otherwise.

### 20.6 What does not change

Every flag stays `False`. The hold on qualifying a first real tool continues. The independent reaper, the creation broker integration, the forwarder, the phase
switch, the key tool and a real adapter are **unbuilt**. The engagement policy engine, authorization and scope remain deterministic code, untouched by any host-class
value. **Backlog order (owner decision):** the K3 forwarder signing domain first, then `cybersentinel-keys`, then the phase switch; the key tool lives at
`scripts/cybersentinel-keys` with a backend library module so it can be tested host-free.

### 20.7 Not tested

Everything virtualization-related; the lab-flag field and its migration; the host-class record and its machine binding; the `nft` device-keyed backstop; any c1a or c0
deployment; reboot, restart and concurrency behaviour under any of them.

## 21. Amendment (2026-12-27, U-2(e) entry-verification party; owner decision)

**Decided (owner, 2026-12-27): the independent verifier of runtime-directory entries (§7.8.4 step 7) is a new reaper verification method.** The broker-read-access alternative is not used. This closes only U-2(e); it does not close (f) or (g), and it flips no control.

- **Verifier identity.** `verifier_id = "reaper"`. The backend, which creates its own entries, is never an acceptable verifier (`entry_verifier_not_independent`).
- **Mechanism.** Two read-only reaper verbs: `observe_entries` (backend socket) and `verify_entries` (broker socket). Each answers only for an open (`registered`) execution, observes the directory the reaper created and still holds the granted `(st_dev, st_ino)` of, uses `lstat` semantics (no link followed), and reports each entry's name, type, owner class (`reaper`, `backend`, `uid:<n>`), permission bits, link count, size and whether any POSIX ACL attribute is present. The reaper compares nothing and grants nothing.
- **Comparison.** Done by the callers against the declared policy, and **observed must equal declared** (§7.8.3 rule 4): a wider or a silently narrower mode, an extra link, another owner or an undeclared or missing entry each denies. The fence (`entry_permission_mismatch`) and the broker at `start` (§7.8.4 step 9, which also compares an identity digest over everything observed, so a changed object with an identical policy is still detected) both apply it.
- **ACLs fail closed.** A declared policy is the closed mapping `{owner, mode}`; it cannot express an ACL grant. Any POSIX ACL attribute on an entry therefore denies. ACL support and the mapped-id grant remain unqualified (§7.8.5), and nothing is "made to work" by tolerating one.
- **Status.** Implemented and tested host-free only (reaper engine, filesystem observer, both clients, `ReaperEntryEvidence`, `ReaperEntryVerifier`). Not run on any host. `C-RTDIR` stays unflipped: U-2(f) (profile table, mapped-id application and id-map reader), the §7.8.5 qualification items and output custody (§18.3) are open, and the controls manifest is unchanged.

## 22. Amendment (2026-12-27, Session C results: runtime-directory delegation and output cleanup; owner decisions)

This amendment closes the delegation question of §7.8.5 (Q-7) and the mapped-id staging-cleanup problem measured in Session C. It flips **no** control, applies no grant on any host and changes no migration. `real` stays denied.

### 22.1 What Session C measured (wp0s-lab, rootless daemon account 999, container user 65532 mapped to host uid 265531)

- The rootless daemon cannot bind-mount a reaper-owned 0700 directory (`daemon_status_400`). A grant for the daemon account alone lets the container start, but the mapped uid is still refused.
- A named ACL for the mapped uid lets the container list the directory and read a file. `connect()` to a socket through a **read-only** bind mount works. Entries created after the container starts are visible.
- A named ACL makes the group bits of `ls` show the **mask**, and a later `chmod` rewrites the mask (it zeroed the effective permissions in the test).
- A container-created 0700 subdirectory owned by the mapped uid cannot be entered, emptied or removed by the reaper. Top-level files it creates can be unlinked. A default ACL does not help, because the container's own `chmod` resets the mask.
- `/etc/subuid` and the daemon's `/proc/<pid>/uid_map` are world-readable.

### 22.2 Decision #5: Candidate A (narrowed). Candidate B is the recorded fallback

Candidate B (`SCM_RIGHTS`) would only replace the backend's access to the directory. The daemon and the mapped uid still need a grant, and the only mechanism measured for them is an ACL. B therefore does not remove the need for an ACL verifier, and adds descriptor passing to the reaper protocol. **Candidate A is chosen, narrowed to a closed ACL.** If the Session D ACL qualification fails, B is the fallback (an ADR amendment, not an implicit switch).

**This amends §21 "ACLs fail closed".** Any POSIX ACL still denies, **except** an ACL that is exactly equal to the closed ACL declared in the hashed policy of the entry (or fixed by the table below for the directory and its parent). The rule is unchanged for everything else: a missing, extra, wider, narrower, default, unparseable or differently ordered ACL denies. Nothing is made to work by tolerating one.

**Grammar (canonical text, compared by equality).** Entries are `tag:subject:perm`, joined by `,`, in the fixed order `user::`, named `user:`, `group::`, named `group:`, `mask::`, `other::`. Named user subjects are symbolic and resolved by the reaper, never taken from the request:
- `backend`: the configured backend uid;
- `daemon`: the configured rootless daemon account uid;
- `mapped`: the uid the reaper computes as `subuid_start + container_uid - 1` from the runtime account's single `/etc/subuid` range and the configured container user (the approved image user is fixed by the broker's `User` check). Container uid 0 maps to the daemon account itself and is refused. A missing, duplicated or out-of-range subuid line leaves `mapped` unresolved;
- any other uid appears as `uid:<n>` and so can never equal a declared policy; a named group appears as `gid:<n>`.

**Closed table (`*_acl_v1`; any change is a new table version):**

| Object | Owner | Mode | Canonical ACL |
|---|---|---|---|
| runtime directory | reaper | 0700 + ACL | `user::rwx,user:backend:rwx,user:daemon:--x,user:mapped:--x,group::---,mask::rwx,other::---` and **no default ACL** |
| parent of the runtime directories | reaper | | `user::rwx,user:backend:--x,user:daemon:--x,group::---,mask::--x,other::---` (no `r` for anyone else, so execution ids cannot be listed) |
| socket (`rt_socket`) | backend | 0620 | `user::rw-,user:mapped:-w-,group::---,mask::-w-,other::---` |
| secret file (`rt_secret_file`) | backend | 0440 | `user::r--,user:mapped:r--,group::---,mask::r--,other::---` |

The **mask must equal the declared mask exactly**, so a `chmod` that rewrites it is detected as a mismatch rather than tolerated. There are no group, other, default or inheritable entries.

**Verification.** The independent reaper observation (§21) additionally reports, for each entry, the canonical ACL text (`""` for none, `unparseable` when the attribute does not have the closed binary shape), and for the directory and its parent the same text. The callers compare by equality: the fence evidence source raises `EvidenceUnavailable`, and the broker's re-verification at `start` denies `runtime_dir_acl_mismatch` or `entry_permission_mismatch`. A declared `acl` that is not itself in canonical form denies. The reaper, not the backend or the request, resolves `backend`, `daemon` and `mapped`.

**Residual (unchanged in kind).** The backend owns its socket and file and could change them after launch; the periodic re-verification candidate of §7.8.3 covers this.

### 22.3 Decision #3: a flat output directory and no `mkdir` in the container

Chosen: the container writes tool output into a **flat** directory. Directory creation is denied inside the container by seccomp, so a mapped-uid directory the reaper cannot remove is never created.
- `cs-runc` (§19) removes `mkdir` and `mkdirat` from every allow rule of the seccomp profile in the bundle, and, if the profile's default action is not a denial, adds an explicit `SCMP_ACT_ERRNO` rule for them. A bundle with no seccomp profile is **refused** (`seccomp_missing`): unconfined is never accepted. The rest of the daemon's default profile is untouched.
- **Tools that need output subdirectories are unsupported under `real` for now.** This also blocks `mkdir` in the container's temporary directories; that is the accepted cost.
- **Backstop (unchanged):** if a directory still appears, the reaper reports `staging_remaining` / `ownership_unknown`, never marks the execution clean, and the harvest rejects it. A daemon-side janitor is a contingency only and is not designed here.

### 22.4 What does not change

Every control flag stays `False`; `accepted_classes` stays empty; `MockExecutionAdapter` is untouched. The grants are applied by code, host-free and untested on a host: the reaper gives its runtime directory the closed ACL when it creates it and gives the parent directory its closed ACL on every start (the parent lives on a tmpfs, so an install-time `setfacl` would not survive a reboot); the backend creates its socket and protected file fd-relative and applies only the closed profile for the entry kind (`rt_socket`, `rt_secret_file`), after checking that the directory is the reaper's and carries exactly the closed directory ACL. Every apply reads the attribute back. Only symbolic subjects are encodable, so no other ACL can be applied through this path.

### 22.5 Not tested

The exact ACL round trip and mask behaviour under the backend's own operations, the backend confined to one execution directory with a parent that has no `r`, a real container start under `cs-runc` with a seccomp profile that denies `mkdir`, and whether the tool runtime still works without `mkdir` (all Session D).

### 22.6 Amendment (Session D finding 2): output staging under a closed ACL profile

Session D showed that a container with the output-staging mount could not be created: the staging directory is `0700` and reaper-owned, and nothing gave the rootless daemon account access to the bind-mount source. Decision (owner-approved, repo-only until Session D re-qualifies it):

- **Staging is its own state directory**, `/var/lib/cybersentinel-reaper-staging` (a second `StateDirectory=`), not a subdirectory of the ledger's. The daemon account is only ever granted traversal of this one directory, never of the directory that holds the ledger, the epoch marker or any key. With ACL grants configured, the reaper's configuration is refused when `staging_root` is the state directory, inside it or the runtime root, or a parent of either.
- **Two closed profiles** join the table in `posix_acl.py` (versioned like the others; no default ACL anywhere): `RT_STAGING_PARENT_ACL_V1` for the staging root, `user::rwx,user:daemon:--x,group::---,mask::--x,other::---`, and `RT_STAGING_DIR_ACL_V1` for `<staging_root>/<execution_id>`, `user::rwx,user:daemon:--x,user:mapped:rwx,group::---,mask::rwx,other::---`. The backend has no entry in either: it harvests only through the reaper. The mapped id may create and read flat files in its own directory; the seccomp `mkdir` denial of §22.3 keeps it flat, so the reaper can always remove what is there.
- **Applied and compared by the reaper.** It applies the parent profile on every start and the directory profile when it creates the directory, reads each back, and adopts a crash leftover only if it is empty and pristine or already carries exactly that ACL. The "private" checks no longer test the group bits (a stored ACL puts its mask there): they require the reaper as owner, no default ACL, no permission for *other*, and either no ACL and plain `0700` or exactly the closed text. Any other ACL is refused, never replaced.
- **Observed and signed.** `observe` reports the canonical ACL text of the directory and of the root (a default ACL appears as `;default-present`, so it never equals the table). The K3-signed ack carries both texts in `output_staging`. The broker refuses a grant whose texts are not the closed ones (`staging_acl_mismatch`), so staging through the broker is unusable until the reaper has the three subject keys configured.
- **Files and harvest are unchanged.** Files the container creates carry no ACL (no default ACL is set), so harvest still accepts them. The reaper reads them as *other* or as owner: a tool that writes `0600` files as the mapped id makes harvest fail closed (reported per file) while cleanup still works, since unlinking needs only the directory the reaper owns. A default ACL would not help: a later `chmod` rewrites its mask. An entrypoint that sets `umask 022` helps tools that do not change modes themselves.

Not tested on a host: the daemon's bind-mount check on the staging source, the mapped id's writes into it, and the reaper's removal of those files.

### 22.7 Amendment (Session D finding 5): the stop state and failed cleanups

The reply to `stop` was `stop_failed` although the stop had worked. The state was computed over every intent ever recorded, and one intent from an earlier run was `failed` (its cleanup had spent the retry budget while the backend's `credentials_revoked` was missing). A `failed` row is terminal and nothing could revive it, so every later stop reported `stop_failed` and the latch could never be reset.

- `stop_state()` now judges this stop's work: an intent that failed *before* the current latch was set (its last transition precedes the `latch_set` event) is reported separately. It does not make the stop `stop_failed`, but while one exists the answer is never `stopped` (it is `stop_unconfirmed`) and the latch cannot be reset. The `stop` reply carries the ids as `data.older_failed`.
- **`operator_retry`** is a root-only host command (`python -m app.reaper_service.operator_retry`), unreachable from every peer socket, the backend, the broker and any model. It shows the row by default; with `--apply` it records an audited `operator_retry` event (the operator's name) in the hash-chained ledger and moves the row from `failed` to `pending`. It never creates a ledger and refuses any row that is not `failed`.
- **Ordering in `finish`.** The backend sends `credentials_revoked` before `execution_finished`, on the abort path as well as after a harvest, and reports a refused or failed attestation. Cleanup cannot be verified without it, and a cleanup that runs ahead of it fails permanently once its retries are spent. No execution credentials are issued to containers in this build, so the attestation is vacuous today; it must stay first when credentials are added.

### 22.8 Amendment (Part 2 wiring; repo only, `real` still denied)

* **Configuration.** `CYBERSENTINEL_REAL_LAUNCH_CONFIG` names an optional JSON file (strict keys; a
  regular, root-owned file that no group or other can write). Unset: real launch is not configured.
  A configured but unusable file stops the backend at startup. Nothing in it sets
  `accepted_classes` or a controls flag.
* **Gateway.** `POST /api/v1/executions/{id}/real-launch` (API token, work-allowed guard) is
  fail-closed and **not a launch path**. It answers 503 `real_launch_not_configured`, 404, or 409
  with `execution_not_launchable`, `real_adapter_planner_missing` (the seam for the first reviewed
  adapter, Nuclei: flat output directory, harmless loopback fixture) or `launch_handoff_not_built`.
  The claim, decision, fence and `pipeline.run` hand-off is not built.
* **Emergency stop.** With a configuration, `ControlPlane.emergency_stop` also latches the reaper
  (`ReaperStopPort`). `status` shows the reaper's `stop_state` and each `older_failed` cleanup
  (needs the root-only `operator_retry`; audited only in the reaper's hash-chained ledger by owner
  decision). `reset` needs the reaper to release its latch. An unreachable reaper is
  `stop_unconfirmed`, never `stopped`.
* **Protected-file content.** `content_dir` in `entry_grants` names a backend-private store,
  `<content_dir>/<execution_id>/<entry name>`, read with `O_NOFOLLOW` one component at a time and
  refused unless owned by the backend, `0600`, single-link and at most 4096 bytes. Without it, file
  entries stay refused. Approved tool entrypoints should set `umask 022` (no default ACLs); the
  fail-closed `0600` harvest limit is the backstop.

### 22.9 Amendment (launch hand-off and reaper heartbeat; repo only, `real` still denied)

* **Hand-off** (`real_launch/handoff.py`). `RealLaunchHandoff` runs claim (`QUEUED -> PREPARING`,
  real rows only), then the worker's own `authorize_launch` (prelaunch gate, authority deadline,
  recorded `decide_prelaunch` decision, failure on denial), then builds `RealLaunchContext` and
  `RealLaunchFacts` from the database, then `FencedLaunchService.launch`. Fence facts are read
  after provisioning (`gather_for`). A refused or failed launch ends the execution `failed` with
  cleanup `pending` if anything was provisioned, else `not_started`. A started run is bound to its
  FENCE `LAUNCH_PERMITTED` decision (`PREPARING -> RUNNING`); if that cannot be recorded the run is
  finished and failed (`start_not_recorded`).
* **Seams.** Nothing is claimed unless a reviewed `RealLaunchPlanner` (image digest, entrypoint,
  args) and a `RunSupervisor` exist and the runtime is rootless. Both default to "missing", so the
  gateway refuses with `real_adapter_planner_missing` / `real_supervisor_missing` before touching
  state. While any `REAL_REQUIRED_CONTROLS` flag is `False`, a row that is claimed anyway is denied
  by the recorded prelaunch decision before any peer is contacted.
* **Heartbeat** (`real_launch/heartbeat.py`). One generation per process (`GenerationSource`),
  shared with `ReaperStopPort`. `hello` once, then `liveness` with a counter that starts at 1 and
  only grows, every 5 s (reaper lapse: 15 s). Any refusal or outage forces a new `hello`;
  `stale_generation` bumps the generation. `rollback_suspected` is fatal. The gateway refuses with
  `reaper_heartbeat_unhealthy` while the heartbeat is down. No goodbye on shutdown, so the lapse
  cleans up.
* **Unchanged.** The reaper still refuses `register_intent` with `class_not_accepted` unless
  `"real"` is in `accepted_classes` (`engine.py`); it ships empty.
* **Open.** No planner or supervisor exists; the ledger checkpoint is not persisted (`hello`
  carries none; storing it needs a migration or a backend-writable location); the started path is
  tested with fakes only, not against a live broker.

### 22.10 Amendment (first tool, run supervisor, scan state; repo only, `real` still denied)

* **First tool: `cs-http-probe`** (`execution/images/http-probe`, `real_launch/http_probe.py`).
  Owner decision: keep the global seccomp `mkdir`/`mkdirat` denial; Nuclei v3.11.1 stays
  unsupported under flat output. The first real tool is a purpose-built static probe that makes no
  directory, resolves no name and writes one `cs-http-probe/1` line to `/mnt/output/results.jsonl`
  (`O_EXCL|O_NOFOLLOW`, `0644` through the baked `cs-umask-exec` wrapper). The AppArmor profile
  gains one `ixr` rule for it. The Python adapter holds the planner (loopback IP-literal targets
  only, environment checks, no digest shipped: the approved list is empty) and a strict parser
  (exact fields, one line, url equal to the planned target, no duplicates). A tool-reported error
  fails the run; an answer becomes one informational, `unverified` finding.
* **`scan_state` reaper verb** (backend peer only, read-only). The backend has no daemon access in
  `real`, so the reaper reads the execution's containers and answers `running`, `exited` or
  `unknown`. `exited` requires at least one container and every one reporting not running; no
  container, a missing state or a daemon outage is `unknown`, never a confirmation.
* **Run supervisor** (`real_launch/supervisor.py`). After the hand-off marks a run RUNNING it
  polls `scan_state`; only `exited` triggers `finish(scan_stopped=True, destination=<new dir>)`
  (harvest, credentials revoked, cleanup request, in the pipeline's order). The tool interpreter
  turns the harvest into findings or reason codes. The worker records `RUNNING -> COMPLETED`
  (raw evidence, findings) or `RUNNING -> FAILED`; cleanup stays `pending` in both because this
  process has not seen the reaper's attestation. A scan that is never confirmed stopped fails the
  run with `cleanup_pending` and leaves reclamation to the reaper's own lapse/stop path.
* **Still open.** Nothing installs the planner or supervisor (both seams default to missing);
  startup reconciliation of in-flight `real` runs; fetching the cleanup attestation to move
  `pending` to `verified`; the reboot test of the start-up ordering templates; a live run (Session
  G).

### 22.11 Amendment (config-driven install of the first tool; repo only, `real` still denied)

* **Opt-in.** The real-launch configuration may carry an `http_probe` section (reviewed image
  digest, private harvest directory, the broker's `http-probe-v1` argv). `install_http_probe`
  (`real_launch/probe_install.py`) then sets the planner and run supervisor seams on the app. With
  no section, or no fenced launch service, nothing is set and the hand-off refuses with
  `real_adapter_planner_missing` / `real_supervisor_missing` before touching state. A malformed
  section, a mismatching entrypoint or an unsafe harvest directory stops startup.
* **Grants nothing.** The flags, `accepted_classes`, the prelaunch decision and the engagement are
  unchanged. A shutdown cancels supervision; the reaper's lapse reclaims whatever was running.
* **Declared limits.** The backend cannot observe the daemon's image digest, so the planner's
  observed digest is the configured one and the broker's approved-image check is the real gate.
  The pinned target set is the adapter's definition (the one `ip:port` destination, hashed with
  the broker's canonical hashing); Session G confirms the network layer pins the same destination.

### 22.12 Amendment (the egress path of an `internal_only` run; repo only, `real` still denied)

Closes the Session G finding that no `internal_only` run could reach its target (§7.3 was design
only). Nothing here flips a control flag, adds an accepted class or touches the migrations.

* **Request shape.** A plan that carries `egress` (one pinned IPv4 `ip:port`) makes the builder add
  two backend-created runtime-directory entries and a read-only `runtime` mount (`/mnt/runtime`):
  `egress.sock` (socket, profile `rt-socket-v1`, mode 0620, `RT_SOCKET_ACL_V1`) and `egress.auth`
  (protected file, profile `rt-file-v1`, mode 0440, `RT_PROTECTED_FILE_ACL_V1`). The pinned-set hash
  must equal the hash of that `ip:port` (`egress_pin_mismatch`), and the network mode must be
  `internal_only` (`egress_requires_internal_only`). Both views of the request still agree, the
  reaper still verifies the entries independently, and the broker's closed `permission_profiles`
  and `mount_handles` still decide (config examples in `execution/images/http-probe/README.md`).
* **Lifecycle** (`real_launch/egress.py`, hooks in the pipeline). `reserve` runs before anything is
  created: it builds the scope from the pinned destination and the engagement's own
  `allow_private_targets` (unreadable means no) through the proxy's address policy, which refuses
  loopback, link-local and metadata addresses always and private ones without the opt-in. `activate`
  starts serving on the socket the provisioner bound, immediately before `start`. `teardown`
  (idempotent) revokes, severs connections, stops the server and closes a socket that never
  listened; it runs on every refused or failed pass, before the cleanup request in an abort, at the
  start of `finish` (before the credentials-revoked attestation), when supervision ends for any
  reason (finished, failed, cancelled) and at process shutdown. A live scan keeps its proxy
  (`finish` does nothing without `scan_stopped`).
* **Proxy.** It gains a pre-bound mode (`socket_dir=None`, `serve_on`): it creates and unlinks no
  path (the entry is the reaper's directory's). An IP-only scope (no hostname) reaches exactly its
  pinned IP and port. Every refusal the proxy itself generates carries `X-CS-Egress-Error: 1`.
* **Credential.** The per-execution proxy credential reaches the container only through the
  protected `egress.auth` entry, never in the request, an argument or the environment. The proxy's
  `Proxy-Authorization` check is unchanged.
* **Probe.** `cs-http-probe --egress <url>` connects to `/mnt/runtime/egress.sock`, sends an
  absolute-form request with the credential and reports a proxy-generated refusal as
  `connect_failed`, never as a finding (a target could forge the header; the only effect is a false
  `connect_failed`). The planner now accepts a bare `http://<IPv4>:<port>` origin that is not
  loopback; the loopback fixture is therefore no longer plannable, because the proxy's address
  policy forbids loopback by design. A host success run needs a non-loopback fixture address and an
  engagement with `allow_private_targets`.
* **AppArmor.** `cs-tool-v1` needed no change: it already grants `network unix stream`,
  `/mnt/runtime/* r`, `/mnt/runtime/*.sock rw` and the host-path `/run/cybersentinel-reaper/*/*.sock rw`
  (a test pins that nothing else under the runtime mount is writable).
* **Not verified on a host.** That `connect()` from the container reaches the backend socket under
  `cs-runc` and the global seccomp policy, that a read-only bind mount of the runtime directory
  works as designed, and the whole request against a real broker. The next host session checks them.

### 22.13 Decision record (does `http-probe` keep the internal network? repo only, `real` still denied)

**Question.** Session H showed the probe reaches its target only through `egress.sock` on the
read-only `/mnt/runtime` mount. The broker nevertheless creates a `--internal`, `icc=false` bridge
for the run and attaches the scanner to it. §7.3 puts a scanner on that network only when a sidecar
needs it and on network `none` otherwise. Keep or omit?

**Evidence.**
* The internal network carried no traffic in any Session H run; the container never needed an
  interface (the egress path is a unix socket, the proxy runs in the host namespace).
* The rootless daemon could not create the network until `br_netfilter` was loaded
  (`bridge-nf-call-iptables` missing: `daemon_status_500`). It is an extra host prerequisite, a
  loaded kernel module that changes bridged-traffic handling, for a network the tool does not use.
* `network_mode` is not only a Docker setting. The recorded `internal_only` is the policy fact "this
  run may contact its scoped target through the proxy": it is stored on the execution row, bound
  into the prelaunch and fence decisions, compared by the frozen-identity check, and `none` runs
  must use the no-network hostname basis (`R_BASIS_INVALID`, `R_NETWORK_NOT_NONE`).
* The broker derives the declared mode from the network slots (`policy.slot_policy_reason`:
  `network_mode_mismatch`, `network_attachment_with_mode_none`). Its post-create verification already
  accepts a container with no attachment (`attachments_mismatch` expects `["none"]`).

**Decision.** *Keep the internal network for now; the target shape is "no network slot unless a
sidecar needs one" (§7.3).* Omitting it is not a builder-only edit: the builder would have to emit
`internal_only` with no network slot and the broker's closed validation would have to accept exactly
that shape, which changes a security-critical, fail-closed rule. That change is worth making and
needs its own reviewed pass; folding it into this one would loosen a check without its tests. Until
then nothing is weakened: the container keeps one attachment to a per-execution internal network with
no gateway and `icc=false`, and the host prerequisite is documented (deploy README, "Host prerequisite
for `internal_only` runs") rather than worked around (`DOCKER_IGNORE_BR_NETFILTER_ERROR` stays unset).
A test pins today's shape, so changing it is a deliberate act.

**What the omit change must contain** (not done here): (1) the broker accepts `internal_only` with zero
network slots only when the request has an egress socket entry, no sidecar and the scanner mounts
the runtime directory read-only, and still refuses every other mismatch of mode and slots; (2) the
builder omits the `NetworkSlot` and the scanner's `network_slot_ids` for an egress run without a
sidecar; (3) `expected_config_digest`, the receipt bindings and the post-create verification agree
(attachments `["none"]`); (4) tests for each refusal that stays and for the new accepted shape; (5) a
host session that no longer loads `br_netfilter`, and a check that the probe still connects.

### 22.14 Implementation of 22.13 (repo only; host session still owed, `real` still denied)

The omit change is implemented as the five points of §22.13 require, except point (5):

* **Broker (`creation_broker/policy.py`).** `internal_only` with no network slot is accepted only in
  the egress-only shape: the request declares a socket entry, every container is the scanner (no
  sidecar), none is attached to a network, and each mounts the runtime directory read-only. Any other
  mode/slot mismatch still returns `network_mode_mismatch`; an attachment to an undeclared network is
  still `network_reference_unknown`; `none` mode with an attachment is still refused.
* **Builder.** An egress run (`ctx.egress` set) emits no `NetworkSlot` and an empty
  `network_slot_ids`; an `internal_only` run without egress keeps its internal network. The recorded
  `network_mode` stays `internal_only`.
* **Digests and verification.** `expected_config_digest` hashes the empty attachment list, the
  receipt bindings contain no network binding, and post-create verification already expects
  attachments `["none"]` and `NetworkMode none` for a container with no network slot.
* **Tests.** Accepted shape, the five refusals (no socket entry, writable runtime mount, runtime not
  mounted, a sidecar, an attachment) and the unchanged non-egress shape.
* **Not done.** Point (5): no host session has run this shape. Until one does, the lab deployment
  guidance (`br_netfilter` prerequisite) in `deploy/lab/README.md` still applies to any host that
  still runs the previous shape, and the claim that a host no longer needs the module is unverified.

### 22.15 Cleanup-attestation fetch (repo only; `real` still denied)

Until now nothing in the backend asked the reaper for its verdict: a finished run's cleanup stayed
`pending` forever, because `project_attestation` (ADR-017 §7) had no caller.

* **Source.** The supervisor, after the run is recorded and only when the cleanup request was
  accepted, calls `CleanupAttester.attest` (`real_launch/attestation_fetch.py`). A run whose stop was
  never confirmed, or whose cleanup request failed, is not attested: there is nothing to expect.
* **Loop.** `get_attestation` over the reaper's backend socket, then the existing verified projection
  in its own transaction. `registered`/`pending` are polled until a deadline (default 120 s);
  `verified`, `failed` and `ownership_unknown` are final (the last two are reported as
  `cleanup_failed` / `cleanup_ownership_unknown`, an operator's problem, not retried).
* **Fail closed.** The loop never writes a state itself. A refused request, a reply without an
  attestation, a bad signature, another installation or epoch, a `verified` claim without a clean
  witness for every class or for a run that has not finished, an exhausted retry budget on an
  unreachable reaper, and a deadline all leave the cleanup `pending`, with a stable reason code in
  the log (`attestation_refused:*`, `attestation_missing`, `attestation_rejected:*`,
  `attestation_source_unavailable`, `attestation_wait_timeout`). An attestation that is not newer
  than the last projected one (`seq_not_increasing`) is waited out, never trusted and never lowers
  `verified`.
* **Configuration.** Optional `attestation: {k3_pin, installation_id}` in the real-launch file: the
  reaper's K3 public pin (root-owned, domain `cybersentinel.reaper.v1`) and the installation the
  attestations must name; the ledger epoch is the existing `expected_epoch`. Absent: no fetch, the
  cleanup stays `pending` (today's behaviour). An unusable pin stops start-up of the service
  (`RealLaunchConfigError`).
* **Not done.** A restart drops the in-memory wait; attesting runs that were in flight is item 4
  (restart reconciliation). No host session has exercised the fetch against a live reaper.

### 22.16 Restart reconciliation of `real` runs (repo only; `real` still denied)

* **What already happened.** The worker's startup pass (`reconcile_interrupted_on_startup`) fails
  any `PREPARING`/`RUNNING` execution, whatever its class: never retried, never `COMPLETED`.
* **What was wrong.** That pass, and the periodic `retry_outstanding_cleanups`, asked the *Docker*
  verifier about a `real` run's cleanup. In `real` the reaper alone settles cleanup (ADR-017 §7); a
  second, daemon-based answer would be a conflicting authority. `RoutedCleanupVerifier` now returns
  a not-verified receipt for `real` rows without consulting a daemon or writing any state.
* **The pass** (`real_launch/reconcile.py`, `RealRunReconciler`, every 30 s while the heartbeat is
  healthy): for each finished `real` run on the rootless runtime whose cleanup is not `verified`:
  (1) fetch the reaper's attestation once and let the verified projection record it; (2) if it is
  not final, ask `scan_state`; only `exited` lets the backend attest credentials revoked, request
  the cleanup and wait for the attestation. `running`/`unknown` change nothing (a scan nobody
  confirmed stopped is not cleaned up on a guess; the reaper's deadline and lapse paths remain the
  backstop); a reaper with no record of the run is reported (`reaper_has_no_record`) for an
  operator; `failed`/`ownership_unknown` are reported, never retried into `verified`.
* **Never** writes a cleanup state itself, never lowers `verified`, never raises (one stable reason
  per run), and is a no-op without the `attestation` configuration (§22.15).
* **Not done.** Reconciling against persisted ledger checkpoints needs item 3 (design in
  `docs/design/reaper-checkpoint-persistence.md`, awaiting approval). No host session has run the
  pass against a live reaper.

### 22.17 Real-run status and launch/stop UI (repo only; `real` still denied)

* **Pass-through.** The IPC `ExecutionDto` now carries the backend's recorded `executionClass` and
  `networkMode`. A new narrow command `request_real_launch` (Rust `BackendEndpoint::
  ExecutionRealLaunch`, `POST /api/v1/executions/{id}/real-launch`, expects `202`, closed
  allow-list, request id and expiry like every mutation) forwards the request and reports the
  answer. A refusal (`409`) is an error, never a started run; the backend decides, fail closed.
* **UI.** `RealRunControl` (inside the execution panel, only for `executionClass == real`): the
  recorded stage in words, live elapsed time, the cleanup state in words (pending = waiting for the
  reaper's attestation; verified = attested; failed = an operator must check the host), a **Launch
  run** button for a queued run, a refusal shown as a sentence that never echoes a backend body, and
  polling every 3 s while the run or its cleanup is open (the backend is the source of truth).
* **Stop semantics shown honestly.** A queued real run can be cancelled (it never started). A real
  run in flight is **not** offered a per-run cancel: the panel points to the global Emergency Stop
  (the reaper latch) and shows `Stopping` until the backend records termination.
* **Per-run cancel of an active real run: decided (owner), refused.** `ExecutionService.
  request_cancellation` would move a `PREPARING`/`RUNNING` real execution to `CANCELLING`, but nothing
  then stops that run's containers (the supervisor only watches `scan_state`; the reaper has no
  per-execution stop verb, only the global latch) and nothing can finalize `CANCELLING` for `real`.
  So `POST /executions/{id}/cancel` answers `409` with code `real_run_use_emergency_stop` for a real
  run that is `PREPARING` or `RUNNING`, before the service is reached, and the panel offers no such
  button. A queued real run (never started) and every simulation run cancel as before; the control
  plane's emergency stop calls the service directly and is not affected. No per-run reaper stop verb
  is added.

### 22.18 Persisted reaper ledger checkpoint (owner-approved; `real` still denied)

Design, handshake rules, epoch rotation and rollout order: `docs/design/reaper-checkpoint-persistence.md`.

* **Reaper.** A successful backend `hello` returns `data.checkpoint = {epoch, seq, head_hash}` (read
  after the generation bump). The reaper also treats an echoed position at the same `seq` with a
  different head as `rollback_suspected`.
* **Schema** (migration `20261224_0027`, one new table, nothing else changed): `reaper_ledger_checkpoints`
  keyed by `(installation_id, ledger_epoch)`; checks on `seq >= 0`, a lowercase-hex 64-character head
  and a lowercase epoch; triggers allow only a higher `seq` or an identical re-observation, never a
  key change or a delete. Downgrade is guarded like 0025.
* **Backend.** `SqlCheckpointStore` (`FIRST`/`ADVANCED`/`UNCHANGED`/`REGRESSION`) and the heartbeat:
  a lower position, the same position with another head, or another epoch is fatal and sticky; a
  missing or malformed position, or an unreadable/unwritable store, is unhealthy and retried (the
  gateway refuses); the first position of a new `(installation, epoch)` is stored (trust on first use).
  Optional `checkpoint: {installation_id}` config section.
* **Not done.** No host session has run this against a live reaper; the reaper must be upgraded
  before the section is enabled (rollout order in the design doc).

### 22.19 The reaper serves the witnesses it recorded (found in Session I; `real` still denied)

* **Defect.** The backend can only learn the cleanup verdict through `get_attestation`, but that verb
  re-signed the stored state with `witnesses=[]`; only the attestation built inside the cleanup pass
  carried the four per-class witnesses, and it never reached the backend. The backend correctly refused
  every `verified` claim (`verified_missing_classes`), so a real run's cleanup could never become
  `verified`. Host-free tests had used a fake source that supplied witnesses and could not see it.
* **Fix (reaper only; no ledger schema change, no backend change, no relaxed check).** The settle
  transition records the witnesses as canonical JSON in the `detail` of the same atomic, hash-chained
  state event (`reason|witnesses=[...]`), so a state can never exist without the observations that
  justified it. `get_attestation` reads them back from the event that set the current state
  (`Ledger.state_event_detail`) and signs them again with a fresh sequence number. A state set by any
  other path (registration, `operator_retry`, evidence recorded) carries no witnesses; an absent,
  malformed or invalid record yields an empty list, which the backend refuses for `verified`
  (fail closed). The backend still verifies the signature, installation, epoch, sequence and a clean,
  witnessed verdict for each of `containers`, `networks`, `runtime_files` and `credentials`.
* **Rejected.** Accepting an empty witness list in the backend (removes the per-class check) and
  re-observing the daemon on every `get_attestation` (costly; fails when the daemon is down).
* **Not done.** The host session that re-runs the attestation fetch (`pending` -> `verified`, fail-closed
  refusals), the reconciler and the checkpoint handshake against this reaper.

### 22.20 The cleanup task is the source of truth for a finished run's cleanup state (owner decision; `real` still denied)

* **Decision.** For a finished `real` run the `execution_cleanup_tasks` row is the single source of truth for
  its cleanup state. The verified projection (ADR-017 §7) writes only that table; nothing mirrors it back
  into the immutable terminal `assessment_executions` row, whose `cleanup_status` keeps what was known when
  the run finished (after a backend restart: `failed` / cleanup `failed`).
* **How it is read.** Every repository read of a terminal execution (`get_by_id`, `get_visible_by_id`,
  `list_by_assessment`, `get_latest_for_assessment`, `list_by_run`) already presents the task state
  (`ownership_unknown` reads as `failed`), so the API schema, the IPC DTO, `RealRunControl`, the results
  report and the multi-tool panel all show it. A row without a task presents its own value; an active run is
  not overlaid; simulation runs are unchanged. No production code changed for this decision.
* **Guards added.** `backend/tests/test_real_cleanup_presentation.py` covers pending, verified, failed and
  ownership-unknown tasks on every read path for a restarted (`failed`) real run, the untouched raw row,
  the no-task and simulation cases, an active run, and a source scan that no code outside the repository
  reads the raw column. `RealRunControl.test.tsx` covers a failed run with cleanup pending and verified.

---

## 23. Amendment (2026-12-28, owner decisions: path to enabling `real`; repo only, `real` still denied)

**Owner decisions recorded.**

1. **Enablement.** The owner wants `real` switched on. `real_controls_satisfied()` stays all-or-nothing, so no flag is flipped on a promise: **each flag flips only in the change that lands its control together with a test that names it** (§9). Flags with existing evidence flip first; the rest follow their implementation.
2. **Creation.** `real` may be made creatable for the `cs-http-probe` adapter only. No other adapter becomes creatable by this decision.
3. **`C-LLMBROKER` and `C-SIDECAR` are to be implemented, not declared not-applicable.** `ToolLLMBroker`/`BrokerRuntimeService` (ADR-009) and `temporal_sidecar` exist; the work is to wire issue, mount and revoke into the real-launch pipeline (token issued after the fence, revoked in `finish` before cleanup is reported) and the sidecar lifecycle, with live-fact checks (§9) and tests. Adapters that declare `requires_llm_broker` stay denied (`llm_broker_declared`) until that lands.
4. **`C-HTTPS-SCOPE`: both models approved (§7.7).** *Model B* (engagement attestation) first, *Model A* (TLS interception) after. Until a model lands, HTTPS `CONNECT` to hostname targets stays refused and adapters that need it stay denied `https_hostname_enforcement_unavailable`.
   * Model B: the engagement carries an explicit attestation with evidence and an expiry that each pinned IP serves only authorized hostnames; required at prelaunch and again, unexpired and unchanged, at the fence; basis `attested_dedicated_ip`; reports and the UI say "HTTPS hostname scope is not technically enforced; IP scope only". It needs a new table, an API and a UI form.
   * Model A: a per-execution interception authority trusted only by that scanner, with the Host, SNI, ECH and domain-fronting suite. A design amendment precedes code.
5. **Migration authorized.** One new migration under `backend/migrations` for the Model B attestation table (forward-only triggers where the ADR requires them, `migration_guard` downgrade). No other migration is covered.
6. **Nuclei is un-parked** (supersedes the earlier "no new scanner adapter" decision). It follows `DRAFT-nuclei-first-adapter.md`: official checksum file, flags from the pinned binary's `nuclei -h`, license read from the tag, a hashed template subset, our own image, no seccomp weakening. This needs a lab-host session (download of the official release) and a fresh key; nothing is pinned from memory.
7. **Lab rehearsal** of the full production flow on `wp0s-lab` against a fixture the owner owns is authorized once creation is enabled for `cs-http-probe`.

**What does not change.** Scope, exclusions, authorization and rate limits stay deterministic; no LLM or tool output widens them; emergency stop wins; unverifiable cleanup is never `verified`. The seccomp profile is not weakened for any tool. A tool that cannot run safely under the available isolation is marked unsupported.

**Status at this amendment.** All 23 flags `False`; shipped `accepted_classes` empty; nothing creatable as `real`.

---

## 24. Design (2026-12-28, wiring `C-LLMBROKER` and `C-SIDECAR` into the real-launch pipeline; repo only, `real` still denied)

Status: **design, no code yet.** It follows decision 3 of §23. It reuses the egress pattern (§22.12): the backend creates the entries, a per-execution server listens on the socket the provisioner bound, and `finish` revokes before cleanup is reported.

### 24.1 Current state (read from the code)

* `ToolLLMBroker` (token issue, binding to `(execution_id, tool_id, provider, model)`, budgets, revocation, ADR-005 consent) and `BrokerRuntimeService` / `ExecutionBrokerUdsServer` (ADR-009) exist and are tested for simulation-era use. The UDS server **binds its own path** (`<dir>/<execution_id>/broker.sock`), not a socket the provisioner pre-bound, and its leases are held in process memory.
* `builder._check_capabilities` denies `requires_llm_broker` (`llm_broker_unsupported`) and `requires_temporal_sidecar` (`sidecar_unsupported`). No registered `real` adapter declares either (Shannon is refused as unlaunchable).
* The AppArmor profile `cs-tool-v1` allows exactly one runtime socket and one credential file by name (the egress pair). Another name is denied by the profile today.

### 24.2 LLM broker: design

1. **Entries, not a new transport.** An adapter that declares `requires_llm_broker` gets two more runtime-directory entries beside the egress pair: `llm.sock` (socket, profile `0620` closed ACL) and `llm.auth` (protected file, `0440`, the bearer token). The runtime mount stays one read-only handle. The names and profiles are fixed constants in the builder, never taken from a request, an adapter or a model.
2. **Lifecycle (`LlmBrokerLifecycle`, mirroring `EgressLifecycle`):** `reserve` after the fence and before provisioning (checks the engagement's ADR-005 data-sharing consent for the provider locality and refuses `external_cloud` without it, then issues one lease with the budget the engagement allows); `content` serves `llm.auth` from the lease; `activate` listens on the provisioner's bound `llm.sock` (a `serve_on(sock)` variant of the UDS server); `teardown` revokes, severs connections, stops and closes a never-listened socket. Idempotent, run on every exit, ordered before the credentials are reported revoked (as for egress).
3. **No new authority.** The broker serves one execution only (every request is bound to that execution id); the model and provider are chosen by the engagement and the planner, never by the tool; outbound prompts are redacted (existing `redact_secrets`); budgets are enforced by the existing lease; an LLM response is data and never changes scope.
4. **Live fact for `C-LLMBROKER` ("tokens issuable and revocable"):** at the fence the lifecycle must prove it can issue and revoke a lease for this execution (issue, verify, revoke, verify refused, then issue the real one); failure denies with a closed reason.
5. **Restart behaviour.** Leases are in memory, so a backend restart invalidates every lease; the reconciler already treats a restarted real run as interrupted (§22.16) and the lease is gone with the process. That is the intended fail-closed direction and gets a test.
6. **Reaper cleanup.** `llm.sock` and `llm.auth` are runtime-directory entries and fall under the existing `runtime_files` and `credentials` classes; the credential witness must cover the lease revocation (a `credentials_revoked` already precedes cleanup).

### 24.3 Sidecar: design and the open question

The only sidecar in the code is the assessment-scoped Temporal sidecar (`temporal_sidecar.py`), needed by Shannon. It is a **second container on an internal network** that the scanner reaches by name, which the real path does not support: an egress run has deliberately *no* network slot (§22.13), a network slot needs `br_netfilter`, the broker policy accepts a network slot only for specific shapes, and the reaper's `containers` and `networks` classes would have to witness the sidecar and its network. A generic "sidecar lifecycle" without a consumer would be dead code that grows the broker and reaper attack surface.

**Decision for the owner (unresolved):** implement the sidecar lifecycle only together with a real adapter that needs it. Until then `C-SIDECAR` has no honest `True`. Options: (a) keep it `False` and keep `requires_temporal_sidecar` denied (the current behaviour), so `real` stays denied overall; (b) redefine the control as "no sidecar-requiring adapter can be launched as `real`, proved by the denial path" and flip it, accepting that sidecar adapters stay unsupported; (c) build the sidecar path for Shannon, which first needs the Shannon source-mount and isolation questions answered.

### 24.4 Required before code and before any flag flips

* The AppArmor profile change (`llm.sock` / `llm.auth` rules) is a host-qualified change: it needs the profile test updated and a lab-host session, like the egress pair had (§22.14).
* The creation broker's accepted-shape table and the entry-permission profiles get the two new entries, with tests that drift is refused.
* Tests named in `test_controls_manifest_flags.py` (the pending entry for `C-LLMBROKER` moves to `EVIDENCE` in the change that lands it).
* No flag flips in the design change.

---

## 25. Amendment (2026-12-28, `C-SIDECAR` satisfied by denial; owner decision "option (b)")

The owner chose §24.3 option (b): sidecar adapters stay unsupported as `real`, and `C-SIDECAR` is satisfied by proving that no sidecar can be launched. The control's static requirement is therefore read as **"no `real` launch carries a sidecar container"**, enforced in three independent layers, each tested in `backend/tests/test_real_sidecar_denial.py`:

1. **Builder.** `build_real_request` refuses an adapter that declares `requires_temporal_sidecar` (`sidecar_unsupported`) and never emits a `sidecar_container` slot. Every registered adapter that needs a sidecar (Shannon) is refused; the test fails if the registry ever has none, so the proof cannot become vacuous.
2. **Planner.** The probe's environment policy reports `sidecar_declared`.
3. **Broker (the independent party).** `BrokerPolicy.allow_sidecars` defaults to `False` and `slot_policy_reason` returns `sidecar_denied` for any `sidecar_container`, whatever the backend sent. The field is code-owned and is **not** a configuration key (the loader rejects unknown keys and a test pins that), so no deployment file can enable it. The broker's start-order mechanics for sidecars remain only for tests that set the field in code.

**What this does not do.** It does not make sidecar adapters launchable, and it is not evidence for any other control. Supporting a sidecar later (Shannon) reverses this flag in the change that adds the lifecycle, the network shape and the reaper witnesses for it.

**Effect.** `C-SIDECAR` is `True`; the other 22 flags are `False`, so `real` stays denied. The controls-manifest hash changed; any deployed configuration that pins it must be regenerated in the lab session.

## 26. Amendment (2026-12-28, HTTPS Model B hostname attestation; repo only, `real` still denied)

Implements §7.7 Model B as owner-approved in §23 (decision 4). HTTPS to a hostname stays refused unless a valid attestation holds; Model A (TLS interception) is **not** built and stays refused (`tls_intercept_unavailable`).

**Migration.** One new migration, `20261224_0028` (`20261224_0027` untouched). No existing column can hold a structured, expirable, revocable, per-engagement attestation, so one table is strictly needed: `hostname_scope_attestations` (pinned IPv4, hostname list, evidence, attested-by, validity window, content hash, revocation). Triggers freeze every claim column, make the single revocation final, and forbid delete; downgrade is refused while rows exist.

**Evaluator.** `app.domain.hostname_attestation.attestation_reasons` is pure and deny-by-default. It checks engagement, evidence, revocation, window (end exclusive), pinned IP coverage, every requested hostname, and (at the fence) that the content hash equals the one bound at prelaunch (`attestation_changed`). It runs in `build_real_request` (prelaunch) and again in `assess_real_fence`, each time against a fresh database read; a failed read is a denial. Only the newest attestation for an engagement and IP is considered, so a revoked newest row is never bypassed by an older one.

**Surface.** `POST/GET /engagements/{id}/hostname-attestations` and `POST .../{attestation_id}/revoke`; audit events record ids and hashes, never the evidence text. Reports carry `hostname_scope_basis` per execution and, for the attested basis, the standing wording "HTTPS hostname scope is not technically enforced; IP scope only".

**Open owner decision.** `C-HTTPS-SCOPE` stays `False`. Whether Model B with Model A refused satisfies it (as §25 did for `C-SIDECAR`), or Model A must be built first, is for the owner at the flag-flip step.

## 27. Amendment (2026-12-28, `real` creatable for the HTTP probe only; repo only, `real` still denied)

Implements §23 decision 2. **Creatable** means exactly one thing: execution and run creation no longer refuse a `real` row for the adapter `http-probe` version `1.0.0` (the `cs-http-probe` tool, `app.services.real_launch.http_probe`), provided the engagement also lists `real` in its permitted classes.

**What changed.**
* The closed registry (`ExecutionAdapterRegistry.default()`) now holds a third entry, `HttpProbeExecutionAdapter`. Its identity, limits and capabilities live in `app.domain.execution_adapters`, so registration needs no import from `real_launch` (the live-path import guard still holds); `http_probe.py` re-exports them and a test pins the two together.
* `REAL_CREATABLE_ADAPTERS` (code-owned, exact id and version, in `execution_classification.py`) is the only widening. `creation_denial_reasons(..., adapter=...)` accepts `real` for a listed pair; any other adapter, no adapter, another version or a lookalike id keeps `execution_class_not_eligible`; an unregistered adapter is still `adapter_not_registered` (422).
* Execution creation and run creation pass the exact `(tool_id, tool_version)`; a run may still not mix classes (`mixed_execution_class_run`).

**What does not change.**
* `ELIGIBLE_EXECUTION_CLASSES` stays `{simulation}`. The worker's claim predicate and the permit read it, so nothing `real` is ever claimed or run by the legacy path. The prelaunch and fence evaluators call `creation_denial_reasons` without an adapter, so a `real` request is still denied there with `execution_class_not_eligible`, `real_launch_not_supported` and `controls_unmet` (§9). That denial moves only with the flag flips (Item 6) and the real-launch wiring.
* The adapter has no launch path: readiness is always "not ready", `build_execution_plan` and `parse_output` refuse. A real launch can only go through the real-launch pipeline, the fence and the creation broker.
* No flag moved (`C-SIDECAR` True, the other 22 False), shipped `accepted_classes` and the approved-image list stay empty, no migration, Nuclei and Shannon stay refused as `real`, the mock adapter stays `simulation` with network mode `none`.
* **Not a way to permit `real` on an engagement.** No API sets `permitted_execution_classes`; widening an engagement to `real` is a separate owner-controlled change and is **not** part of this item. Until it exists, a default engagement refuses the probe with `execution_class_not_permitted_by_engagement`.

## 28. Amendment (2026-12-28, the owner's opt-in for `real`, recorded launch reasons in the UI; repo only, `real` still denied)

Closes the §27 open decision and makes a real run's state and denial reasons visible. No flag moved (`C-SIDECAR` True, the other 22 False), no migration, shipped `accepted_classes` and the approved-image list stay empty.

**Opt-in.** `permitted_execution_classes` stays the only place an engagement allows `real`, default `["simulation"]`.
* `GET`/`PUT /engagements/{id}/permitted-execution-classes` (Rust IPC `get_permitted_classes`/`set_permitted_classes`, UI section "Real Runs").
* Closed set only (`simulation`, `real`); `simulation` is always present; `unclassified`, unknown values, non-strings and duplicates are refused.
* **Adding `real` needs an explicit confirmation flag** from the caller; the UI states that real runs act on the network within the authorized scope and requires a checked acknowledgement. The Rust client refuses `real` without the flag before sending. Withdrawing needs none.
* A change is **refused while the engagement has a run preparing, running or cancelling** (`engagement_has_active_run`), and the refusal is audited.
* Every change is audited (`engagement.permitted_classes_changed`, before and after lists only). An unchanged request writes nothing.
* The prelaunch and the fence read the stored list afresh, so a withdrawal takes effect before the next decision; a malformed stored list denies there. Only an owner-facing route calls this: no tool or LLM output reaches it.
* This does not authorize anything by itself: creation (§27), prelaunch, fence, scope, authorization and the real controls all still apply.

**Recorded reasons.** `GET /executions/{id}/launch-decisions` returns stage, outcome, reason codes, class and hostname-scope basis only (no hashes, identities or paths). The UI shows the denied decisions' reasons next to a queued real run, in words with a category label (safety controls, engagement permission, scope and authorization, HTTPS hostname scope, stop, tool requirements, other), never by colour alone; an unknown code is shown verbatim.

**Run flow, already present and unchanged.** Backend-driven stage and elapsed time, polling of the recorded state, Emergency Stop guidance with `stopping` until confirmed, `409 real_run_use_emergency_stop` for per-run cancel, report export named with tool, model, target and date to the configured destination without overwriting, the stats and comparison page, and the rerun dialog. The results page now labels each execution `REAL RUN` or `SIMULATION` and shows "HTTPS hostname scope is not technically enforced; IP scope only" for attested runs.

**Still not done.** Real runs remain denied (§27, flags). The Run button for a real run is reachable only after the owner opts in and creation succeeds. End-to-end proof on a host is Item 8.

## 29. Amendment 2026-12-28 (Item 6): flags flipped except `C-LLMBROKER`

**Owner decisions.** Model B (operator attestation of a dedicated IP), with Model A (TLS interception) refused and the report disclosure standing, satisfies `C-HTTPS-SCOPE` for this release gate. `C-LLMBROKER` is held `False` until the production claude-proxy upstream dispatcher exists. Shipped `accepted_classes` for `real` stays empty until the owner's gate review.

**Change.** Twenty-one flags moved to `True` in `controls_manifest.py`, each with named, resolving evidence in `tests/test_controls_manifest_flags.py`; with `C-SIDECAR` (§25) that is 22 of 23. `C-HTTPS-SCOPE` is backed by `test_https_scope_control_model_b_is_disclosed_and_model_a_is_refused` and four existing tests. The pinned manifest hash changed from `bb77488941399f99c207ba2977d80ab8e07c2dd5192b40ae03f6cd74a83201ae` (only `C-SIDECAR` true) to `97977c143776d58db05565dcb462f854557e3efeb5056a9a6179e66369c414d5`; every host broker config that pins `controls_hash` must be regenerated (Item 8).

**Effect.** `real_controls_satisfied()` is all-or-nothing and `C-LLMBROKER` is `False`, so the launch decision, the fence and the factory still deny `real` (`required_controls_unmet`). There is no adapter-scoped bypass. Shipped `accepted_classes` is empty, so even a satisfied manifest would not let the reaper settle a `real` run until the owner approves it.

## 30. Amendment 2026-12-29 (Item 1): the claude-proxy upstream dispatcher

**What exists.** `ClaudeProxyDispatcher` (`app/services/llm_manager/claude_proxy_dispatcher.py`) implements the broker's `BrokerUpstreamDispatcher` against the repository's `claude_proxy.py`: `POST /complete` with `{system_prompt, user_prompt, model}`, answering `{message, latency}` (200) or `{error}` (500). The proxy has no authentication, no model discovery, no streaming and no token counts, and it retries a failed call once after 20 s itself.

**Rules enforced by the dispatcher.** Backend-only configuration (`CYBERSENTINEL_LLM_PROXY_*`, `Settings`); a non-loopback URL is refused unless the operator opts in; no credentials, query or path in the URL; no redirects, no environment proxies; secrets redacted again before sending and in the reply; a total deadline (at most 55 s, below the broker's 60 s), a 128 KiB prompt cap and a response cap (default 256 KiB); retries (at most 2, default 1) only for a failed connect, never for a request that reached the proxy; any other status or a malformed, empty, oversize or `error` reply fails closed; a request for a provider other than the configured one is refused (no fallback or switch); `provider_model` is the requested model because the proxy returns none, and token counts are estimates (4 characters per token); `revoke_execution` cancels the execution's in-flight calls and refuses later ones.

**Not done.** Nothing constructs the dispatcher yet: wiring it into the real-launch pipeline and flipping `C-LLMBROKER` is Item 2 (a test asserts no production module imports it). `C-LLMBROKER` stays `False`, shipped `accepted_classes` stays empty and `ELIGIBLE_EXECUTION_CLASSES` stays `{simulation}`. The shared redactor does not recognise every credential format (for example AWS access key ids); it covers `sk-` keys, `AIza` keys, bearer headers, `api_key=` assignments, private keys and the explicit per-execution literals.

## 31. Amendment 2026-12-29 (Item 2): the dispatcher is wired and `C-LLMBROKER` is `True`

**What changed.** The pipeline already issued, mounted and revoked the lease through `LlmBrokerLifecycle` (§24.2). This item connects the production pieces to it:

* `build_llm_lifecycle` (`services/real_launch/llm_broker.py`) builds the lifecycle from `Settings`, the shared `ToolLLMBroker` and the database: a `BrokerRuntimeService` over `ClaudeProxyDispatcher` (via `dispatcher_from_settings`), a provider lookup from the provider table, and a consent lookup. `main.py` passes it to `build_real_launch_service` only when a real-launch config exists, and `close_all` runs at shutdown.
* **Fail closed.** With no `llm_proxy_url` there is no lifecycle: the pipeline keeps `NoLlmPath` and a run that needs a model is refused (`llm_not_configured`). A configured URL without a provider id stops startup. The dispatcher refuses any provider other than the configured one, so there is no provider fallback.
* **Consent.** No persisted engagement data-sharing consent exists yet, so the production consent lookup answers `no`: an external-cloud provider is refused (`llm_external_consent_required`) and only a provider recorded as local can be served. Adding a consent store is a separate decision.
* **Revoke.** `BrokerRuntimeService.revoke_execution` now also calls the dispatcher's `revoke_execution`, and `LlmBrokerLifecycle.teardown` always goes through it (even with nothing held), so a revoked run's in-flight upstream call is cancelled and later calls are refused. Teardown runs on every exit and before `finish` reports credentials revoked (existing tests, plus `test_real_launch_llm_production.py`).

**Flag.** `C-LLMBROKER` is `True` with named evidence in `test_controls_manifest_flags.py`; all 23 flags are `True` and `PENDING` is empty. The controls hash is `20575b9405f1882afe9e61a3542ff9c86427f5d14f8c333691c67dc8e82e3a4a` (previous `97977c143776d58db05565dcb462f854557e3efeb5056a9a6179e66369c414d5`); host configs that pin the hash must be updated before `real` can be accepted by a broker or reaper.

**Effect.** The manifest is satisfied, so `required_controls_unmet` and the startup clamp's `controls_unmet` no longer appear. `real` is still denied end to end by the other gates, deliberately left in place: the unconditional `real_launch_not_supported` in the prelaunch and fence evaluators (Item 4), `ELIGIBLE_EXECUTION_CLASSES = {simulation}` (Item 5) and the empty shipped reaper `accepted_classes` (Item 8, owner approval). Ten tests that asserted "controls unmet" as part of the denial now assert it is absent while `real_launch_not_supported` remains.

**Not verified on a host.** The LLM path has not run against a live claude-proxy; that is the Session N rehearsal (plan Item 3).

## 32. Amendment 2026-12-29 (Item 4): the unconditional `real_launch_not_supported` is removed

**Change.** The prelaunch and fence evaluators (`app/domain/launch_decision.py`) appended `real_launch_not_supported` to every `real` request, whatever the facts. Both appends are removed. The constant stays defined so earlier recorded decisions and the UI label that reads them still make sense; no evaluator emits it. `R_CONTROLS_UNMET` is unchanged and still appears while any control is `False`. Nothing else in either evaluator was weakened or reordered.

**What still denies `real`.** (1) The class gate: `ELIGIBLE_EXECUTION_CLASSES = {simulation}`, so a fully valid `real` request is denied with exactly `execution_class_not_eligible` at the prelaunch evaluator, at the fence (`assess_real_fence` reports `domain == ("execution_class_not_eligible",)` with the readiness and real-specific layers empty) and at the worker permit; (2) the shipped reaper `accepted_classes`, which is empty; (3) every real-specific condition, each of which still fires on its own: unmet controls, expired authority, insufficient remaining time, checkpoint not allow, stop latched, cancellation, run binding, status not preparing, class not permitted, and in the fence the receipt, entry evidence, readiness, lab flag, host class and attestation layers. A test opens the class gate in memory only to show that these denials are independent and that the class gate is the sole remaining blanket denial.

**Effect.** Item 5 (adapter-aware eligibility for `("http-probe","1.0.0")` only) now owns the last gate in the evaluators. Until it lands and the owner approves shipped `accepted_classes` (Item 8), `real` still cannot be launched. All 23 flags stay `True`.

**Tests.** Eight existing tests that asserted the blanket reason now assert `execution_class_not_eligible` and its absence; `tests/test_real_denials_without_blanket_gate.py` adds the isolated-denial tests; a fully valid `real` fence is denied only by `execution_class_not_eligible`.

## 33. Amendment 2026-12-29 (Item 5): class eligibility is adapter-aware

**Change.** `is_launch_eligible(execution_class, adapter)` (`app/domain/execution_classification.py`) is the one rule. `simulation` is eligible for any adapter; `real` is eligible only for an exact `(adapter id, adapter version)` pair in `REAL_CREATABLE_ADAPTERS` (today `("http-probe", "1.0.0")`); no adapter, a malformed adapter, another id or another version is denied; `unclassified` is never eligible. `creation_denial_reasons` now calls it, the prelaunch and fence evaluators pass the request's (prelaunch's) adapter pair to `creation_denial_reasons`, and `LaunchPermit` verification applies it to the permit's signed adapter pair (a permit cannot be retargeted after issue). `ELIGIBLE_EXECUTION_CLASSES` stays `{simulation}` and is still the adapter-less set (the worker's default claim selection, `is_class_eligible`). Nothing is configurable, per-engagement or caller-supplied.

**Result for a fully valid `real` probe request.** Prelaunch evaluator: `provision_authorized` (the class gate passes; no blanket denial since §32). Fence: the class gate and every real-specific and readiness layer pass, but the domain fence evaluation (`evaluate_fence`) still denies with `domain_evaluation_error`: after the checks it derives the final specification from a simulation-shaped request (`resource_requirements[0]["timeout_seconds"]`, one `scanner_container` slot with no mounts and network `none`) and raises `KeyError` for a `real` request, which `assess_real_fence` catches and turns into a denial (fail closed). **This is an accident of shape, not a designed gate.** Making the fence derive a real final specification is a separate, deliberate change that is not made here. Reaper: the shipped `accepted_classes` is empty, so intent registration answers `class_not_accepted`. In production no `launch` path calls any of this yet (Item 6).

**Other adapters.** `real` for any other adapter or version (for example `nuclei`, which has no creatable pair) is denied by `execution_class_not_eligible` at creation, at both evaluators and at the permit.

**Not changed.** All 23 flags `True`, shipped `accepted_classes` empty, `backend/migrations`, `nuclei.py` and `MockExecutionAdapter` untouched.

**Tests.** `tests/test_real_probe_class_eligibility.py` (truth table, creation and launch agree, both evaluators, fence layers still deny, the shipped reaper refuses, the permit follows the same rule and a retargeted permit is refused); the §32 tests no longer patch the class gate.

## 34. Amendment 2026-12-29 (Item 5b): the fence derives the domain final spec for a `real` request shape

**Problem (found in §33).** After its checks, `evaluate_fence` derived the final specification as if every request were a simulation: it read `request.resource_requirements[0]["timeout_seconds"]` and required exactly one `scanner_container` slot with `network == "none"`, no mounts, no privileged flag and no capabilities. A `real` request records the broker's canonical slots (runtime directory, entry slots, optional network, one container, output staging) and **no per-slot timeout** (`ContainerSlot` has no such field), so the lookup raised `KeyError`, which `assess_real_fence` turned into `domain_evaluation_error`. The denial was an accident of shape.

**Design (minimal, fail closed; the simulation branch is not touched).**

1. The simulation derivation stays exactly as it is, byte for byte, and runs for every non-`real` request. A new branch runs only when the stored request's class is `real` (the class is already proven equal to the prelaunch and persisted class earlier in the function).
2. For `real` the domain derives only two things: the **timeout** and the **effective deadline**. The timeout is `max(1, remaining // 1e9)` where `remaining` is the already narrowed `effective - now` (the request's own lifetime deadline, the live authority and any pin expiry; at least `MIN_REAL_RUNTIME_NS`). This is the same formula `derive_real_final_spec` uses, so the two cannot disagree (a test pins it). There is no slot timeout to read, so none is invented, and nothing can lengthen the run beyond the request's own deadline.
3. A pure helper, `real_slot_shape_reasons`, validates the recorded slots by **kind**, never by position, and returns named reasons instead of raising: the slots must be a non-empty sequence of mappings with a string `kind` (`real_slots_malformed`); every kind must be one the builder can emit — `network`, `runtime_dir`, `runtime_dir_entry`, `output_staging`, `scanner_container` (`real_slot_kind_unknown`); a `sidecar_container` is refused (`real_sidecar_unsupported`, consistent with C-SIDECAR); exactly one `scanner_container` (`real_container_slot_missing`, `real_container_slot_ambiguous`); on that container `privileged` must be `False` (`real_slot_privileged`), `cap_add` must be empty (`real_slot_capabilities`), `read_only_root` must be `True` (`real_slot_rootfs_writable`), and every mount must be exactly `runtime` read-only or `output` read-write, at most once each (`real_slot_mount_invalid`).
4. What the domain evaluator **deliberately does not do** for `real`: it does not judge the network, the entries, the receipt, the host class, the lab flag or the attestation, and it does not authorize any mount. Those stay with the broker's policy, the receipt, `derive_real_final_spec` and `assess_real_fence`'s real layers. The domain spec it returns for `real` carries no mounts and no entries (it adds nothing to the request); the real spec binds them.
5. `assess_real_fence`'s catch-all (`domain_evaluation_error`) stays as the last-resort default deny. A test shows it is no longer reached for a valid `real` request, and that a malformed shape is denied by its named reason, not by the catch-all.

**Security review.** The change removes a denial that existed by accident, so every property it relied on is now stated and tested: only the probe pair is class-eligible (§33); a `real` run still needs the broker's receipt and independently observed entries; the host class and lab flag are still required; readiness is unchanged; the reaper's shipped `accepted_classes` is empty, so a fully valid probe request is still refused at the reaper (`class_not_accepted`); no production `launch` path is wired (Item 6). The domain evaluator can now answer `launch_permitted` for a `real` probe request; that is necessary, not sufficient.

**Not verified.** Whether the database triggers and the fence recorder accept a stored `real` fence decision of this shape has not been exercised against a database in this change; that belongs with the wiring of the production `launch` path.

**Not changed.** All 23 flags `True`, shipped `accepted_classes` empty, `ELIGIBLE_EXECUTION_CLASSES` `{simulation}`, `backend/migrations`, `nuclei.py`, `MockExecutionAdapter`.

## 35. Amendment 2026-12-29 (Item 6): the production `launch` path, verified; Emergency Stop revokes the run's network and model access first

Written before the code. No flag, no `accepted_classes`, no migration changes.

### 35.1 What is wired today (found, not built)

`POST /executions/{id}/real-launch` -> `RealLaunchGateway.launch` (configured, reaper heartbeat, queued `real` row)
-> `RealLaunchHandoff.precheck` (rootless runtime, planner, supervisor) -> `.run`:
`claim_real` (explicit; the worker's default claim stays `{simulation}`) -> `authorize_launch` (shared prelaunch,
authority deadline, recorded prelaunch decision) -> `FencedLaunchService.launch` (`RealLaunchPipeline`: prelaunch,
egress and LLM reservation, provision, entries, readiness, fence, record, activation, start) -> `mark_real_started`
(database refuses RUNNING without a permitted fence decision) -> `HarvestingSupervisor` -> `finish` (teardown of the
egress and LLM paths, harvest, credentials-revoked attestation, cleanup request) -> `attest`.
`install_http_probe` sets planner and supervisor only when the configuration has an `http_probe` section.

### 35.2 Gaps found

1. **Emergency Stop did not revoke the run's egress proxy or LLM lease before the reaper latch.** The reaper kills
   the containers, but the proxy and the model socket stayed up until the supervisor next polled and saw `exited`
   (and the LLM lease was revoked by `cancel_active` only after the latch). AGENTS.md: stop must revoke network access.
2. The persistence of a `real` fence decision of the §34 shape was not exercised against a database.
3. The cleanup task row is created at claim time (`claim_next_queued`), so a supervised run always has one for
   `attest`; the Session N driver skipped the claim, which is why it saw `no_cleanup_task`. This was not asserted.
4. Engagement withdrawal of `real` mid-run, HTTPS attestation read at the hand-off, and the end-to-end refusal by the
   shipped reaper had no host-free test; `gateway.py` still described the pre-§29 world.

### 35.3 Design

* `ControlPlane` takes an optional `real_paths` port (`revoke(execution_id)`, idempotent, never raises).
  `emergency_stop` calls it for every PREPARING or RUNNING execution of class `real` after the latch and permit
  revocation and **before** `request_stop`; the port tears down the egress proxy, then the LLM server and lease.
  `main.py` builds it from the configured `FencedLaunchService` (none without a real-launch configuration, so the
  stop is unchanged there). The port grants nothing and cannot start anything.
* Everything else is verification: tests only, no behaviour change.
* Persistence: the three launch triggers compare the fence row with the prelaunch row and the final-spec artifact;
  none inspects the slot shape. A probe-shaped `real` decision needs no migration (tested, not assumed).

### 35.4 Still denied after this item

The shipped reaper accepts no class (`class_not_accepted`), so a queued `real` probe run is refused at the reaper,
its objects are torn down and the execution ends `failed` (cleanup recorded as not needed). Also still denying on
their own: entry evidence, the engagement lab flag, host class, the provision receipt and readiness. Populating
`accepted_classes` is Item 8 and needs the owner's explicit approval.

### 35.5 Verified against a throw-away database (no migration needed)

* A `real` fence decision with the probe pair (`http-probe`/`1.0.0`) and `internal_only` is accepted by the
  append-only, `fence_not_wider`, final-spec-binding and RUNNING-binding triggers and by `SqlFenceRecorder`. The
  triggers compare the fence row with the prelaunch row and the execution row (`tool_id = adapter_id`,
  `network_mode`, `runtime_kind`, `daemon_id`, `run_id`); none inspects slot shape, so §34's shape needs no schema change.
* The cleanup task row is created at claim time (`pending`); a failure before anything was provisioned records it
  `verified` (nothing to clean), a failure after provisioning leaves it `pending` for the reaper's signed attestation.
* Withdrawing `real` from an engagement is refused (`engagement_has_active_run`) while a `real` run is preparing or
  running; after the run it takes effect at the next prelaunch and fence.
* End to end with the shipped reaper (`accepted_classes` empty): the intent is refused `class_not_accepted`, the egress
  and LLM paths are torn down, the reaper creates nothing, nothing is recorded or started, and the execution is
  `failed` (not stuck) with cleanup `verified`.
* Tests: `backend/tests/test_real_production_path.py`. Emergency Stop's 409 on a per-run cancel remains covered by
  `test_real_cancel_refusal.py`. The scratch rehearsal driver is not imported by any product module or test (AST check).

### 35.6 Not verified here

The `RealPathRevoker` order is tested with fakes; that the live proxy and model socket actually stop on a host is for
Session O. The attestation-states tests exercise the hand-off's database read and the pure evaluator, not a live HTTPS run.

## 36. Amendment 2026-12-29 (Item 8): the backend learns the rootless daemon identity from the broker, signed

Written before the code. No flag, `accepted_classes`, migration or class gate changes.

### 36.1 The gap (Session O, finding 1)

`claim_real` reaches `LocalExecutionWorker._claimable_daemon`, which calls `verify_daemon()` on the backend's own
`RootlessDockerCliRuntime`, bound to `/run/user/<backend uid>/docker.sock`. On the lab the rootless daemon belongs to
`cybersentinel-runtime` (uid 999) and the backend is uid 995: the call fails (`Rootless Docker daemon socket is not
accessible`), the claim returns nothing and the route answers `409 claim_refused`. Creation has the same dependency:
`ContainerRuntimeFactory.binding()` freezes `daemon_id` from the same socket (`None` when unreadable), so a `real` row
is frozen to no daemon at all. The backend must not be given the daemon socket (it is the owner's; AGENTS.md).

### 36.2 Who already knows it

The creation broker (uid 994) talks to that daemon, pins `daemon_id` in its configuration, reads `/info` live, and
already answers the backend on a socket only the backend account may open (mode 0600, `SO_PEERCRED` checked) with an
unsigned `hello` that carries `daemon_id`. The backend already holds the broker's pinned signing key (K2) and verifies
receipts with it.

### 36.3 Design (smallest change on the existing channel)

* A new broker verb `{"verb": "daemon_identity", "nonce": <64 hex>}` answers with a **signed record**
  `DaemonIdentityRecord` (`kind` `daemon_identity`, domain-separated by the existing signing scheme, so it cannot be
  replayed as a receipt or any other record): `installation_id`, `deployment_fingerprint`, `daemon_id` (read from the
  daemon now, and refused unless it equals the broker's pinned id), `runtime_kind` (`rootless` only), `boot_id`,
  `nonce`, `issued_at`, `expires_at` (at most 10 s later). The reply shape gains one key, `identity`.
* The backend (`BrokerBackendClient.daemon_identity`) draws a fresh random nonce per call and accepts the record only if
  the signature verifies against the pinned K2, the nonce is its own, the lifetime is at most 10 s and a fresh `hello`
  reading (the broker's clock, as for receipts) falls inside it with the same `boot_id`. `PinnedDaemonIdentity` then
  requires `runtime_kind == rootless`, the configured deployment fingerprint and the configured `daemon_id`. Anything
  else, including an unreachable broker, raises `RuntimeUnavailableError`.
* `claim_real` uses it and nothing else: the worker takes an optional `real_daemon_identity`. For a claim that names
  only the `real` class the identity comes from it; without one configured the claim refuses (the execution stays
  `queued`). There is no fallback to the backend's own socket for `real`. A simulation claim is unchanged.
* `ContainerRuntimeFactory.binding()` takes an optional `rootless_identity`. When it is configured, a rootless binding
  is frozen to the verified identity and the backend's own socket is not consulted; a failure freezes `None`, as before.
  Rootful and unconfigured paths are unchanged.
* `main.py` wires it only when a real-launch configuration exists (the service exposes `daemon_identity`).

### 36.4 Why it widens nothing

The record states a fact and grants nothing: no scope, authorization, class or flag reads it. A wrong, stale, replayed
or foreign identity can only cause a refusal, because the claim still pins `daemon_id` into the row (a row frozen to
another daemon is not claimable) and `prepare` re-verifies the receipt's `daemon_id` against a fresh broker reading.
The channel exposes no daemon API, container data or secret. A compromised broker could sign a false identity, the
same residual as for receipts (R-5/R-6); it cannot be used to reach the daemon, which the backend never touches.

### 36.5 Still blocking `real` after this item

Session O finding 2 (`system_unix` mode and the desktop control session for a real `python -m app.serve` run), the
shipped reaper's empty `accepted_classes`, and the other fence layers (entry evidence, lab flag, host class, receipt,
readiness). The next host session must run the production process under socket activation with the control session.

### 36.6 Implemented and verified (host-free)

`DaemonIdentityRecord` and `CreationBroker.daemon_identity` (broker), the `daemon_identity` verb and the `identity` reply
key (service and client codecs), `BrokerBackendClient.daemon_identity`, `PinnedDaemonIdentity`, the worker's
`real_daemon_identity` (used only by a claim that names the `real` class) and `ContainerRuntimeFactory(rootless_identity=)`.
`main.py` passes the same verified source to both when a real-launch configuration exists. No configuration field, no
migration, no new socket. Tests (`test_real_daemon_identity.py`): valid record; each broker refusal (peer, nonce, daemon
mismatch, daemon down, no fingerprint); wrong key, replayed record, wrong nonce, extra reply fields, overlong lifetime,
stale clock, other boot; pinned id and fingerprint; fresh nonce per call; a real claim never asks the backend's own
runtime and refuses without a source or with an unverifiable one (the row stays `queued`); a row frozen to another
daemon is not claimed; the simulation claim and the rootful and unconfigured bindings are unchanged.

Not verified here: a live broker answering a live backend on `wp0s-lab` (the next host session).
