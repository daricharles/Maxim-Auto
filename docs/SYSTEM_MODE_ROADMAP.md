# System-mode Safety Foundation: Implementation Roadmap

**Status:** Plan only. No work package below has started. Revised 2026-12-21 after review (WP-0), the forwarder trust-separation review (R-1), and the
**Q-12 decision (Option B: separate daemon-owner account and creation broker)**.
ADR-017, 018 and 019 remain **Proposed** until the user reviews and explicitly accepts them.
**Date:** 2026-12-21
**Designs:** [ADR-017](adr/ADR-017-independent-execution-reaper-and-recovery-watchdog.md),
[ADR-018](adr/ADR-018-apparmor-confinement-for-rootless-execution.md),
[ADR-019](adr/ADR-019-service-account-key-management.md),
[REAPER_ENGINEERING_DESIGN.md](REAPER_ENGINEERING_DESIGN.md)

Nine work packages, each an independently verifiable outcome. "Host-free" means it can be built and
tested through `scripts/run_tests.sh` with `CYBERSENTINEL_TEST_NO_DOCKER=1`, without touching Docker,
systemd, accounts or the protected databases. "Disposable host" means a throw-away Linux VM or machine
with the target kernel that is **not** the developer workstation and holds no real data.

## Work packages and dependencies

```mermaid
flowchart LR
  WP0[WP-0 Decisions] --> WP1[WP-1 Transport and session qualification]
  WP0 --> WP2[WP-2 Secret store]
  WP0 --> WP0S[WP-0S Option B feasibility spike - disposable host]
  WP0 --> WP3[WP-3 Reaper core and forwarder protocol]
  WP0 --> WP3B[WP-3B Creation broker core]
  WP3 --> WP4[WP-4 Reaper service, IPC, broker and backend integration]
  WP3B --> WP4
  WP0S --> WP4
  WP1 --> WP4
  WP4 --> WP5[WP-5 Reaper, forwarder and broker on the real runtime account]
  WP0 --> WP6[WP-6 AppArmor policy and gate]
  WP6 --> WP7[WP-7 AppArmor on real runtime and build confinement]
  WP5 --> WP8[WP-8 Cutover preflight, installer, recovery]
  WP7 --> WP8
  WP2 --> WP8
  WP8 --> WP9[WP-9 System-mode rehearsal and release gate]
```

**Documented graph change (Q-12 = Option B):** two packages were added, **WP-0S** (a disposable-host
feasibility spike that gates integration) and **WP-3B** (the host-free creation broker). WP-4 now depends on
WP-0S and WP-3B; WP-5 qualifies the broker as well. The remaining edges and all gates are unchanged.

| WP | Outcome | Environment | Depends on | Independent of |
|---|---|---|---|---|
| WP-0 | Decisions closed or recorded as pending; ADRs reviewed by the user | none | this design | all others |
| WP-0S | **Option B feasibility spike**: prove, on a disposable host, that a rootless daemon runs under a dedicated lingering `cybersentinel-runtime` account with its own subuid/subgid, that two other accounts can be granted access to its socket without groups, and that per-execution UDS transport, output extraction and mounts work across four UIDs (design §15.10, F-1 to F-4, Q-14 to Q-16, Q-19, Q-20). Produces a written qualification report, **no product code** | disposable host | WP-0 | WP-1 to WP-3B |
| WP-1 | Real peer-credential check; ADR-016 session binding for secret and stop routes; ADR-015 amended; systemd socket activation across UIDs confirmed | host-free code + disposable-host qualification | WP-0 | WP-2, WP-3, WP-6 |
| WP-2 | Encrypted secret store with version high-water mark, write-only routes, env overrides disabled in `system_unix` | host-free (fake credential directory); credential delivery on disposable host | WP-0 (**dependency approval pending**) | WP-3, WP-6 |
| WP-3 | Reaper core and forwarder protocol: ledger, classifier, reconcile loop, leases, asymmetric attestation, runtime-directory ownership, forensic recovery tooling, rollback-detection, fake Docker server | host-free | WP-0 | WP-1, WP-2, WP-6 |
| WP-3B | **Creation broker core**: typed operation schema, policy-fixed container templates, approved-image manifest, invariants, label enforcement, reaper intent-before-create client with signed-ack verification, audit, fake daemon and fake reaper | host-free | WP-0 | WP-1, WP-2, WP-3, WP-6 |
| WP-4 | Reaper service, IPC, forwarder and **creation-broker integration**, **backend broker client replacing all direct Docker use**, reaper-owned runtime directories in the transport path, independent cleanup verification, backend liveness/projection, labels set by the broker, `docker_builder` claim fixed | host-free (mocked daemon, socketpairs) | WP-0S, WP-1, WP-3, WP-3B | WP-2, WP-6 |
| WP-5 | Reaper, forwarder and creation broker qualified against the **real rootless daemon under `cybersentinel-runtime`**; trust-separation and fault-injection tests; Q-5, Q-6, Q-7 answered | disposable host | WP-4 | WP-2, WP-6/7 |
| WP-6 | Approved AppArmor templates; attestation format with limited claims; closed registry; create-inspect-start gate; canary protocol with denial evidence; per-surface result schema | host-free | WP-0 | WP-1 to WP-5 |
| WP-7 | Enforcement proven per surface on the real runtime; every supported build path tested; Q-AA-1 to Q-AA-6 answered | disposable host | WP-6, rootless daemon | WP-2, WP-3 |
| WP-8 | Cutover preflight; installer/uninstaller with rollback; backup/restore for both ledgers, signing keys and secret store; recovery and forensic drills | host-free (fixtures) + disposable host | WP-2, WP-5, WP-7 | none |
| WP-9 | Full rehearsal: install, upgrade, rollback, fault drills; release checklist signed | disposable host | WP-8 | none |

Parallelisable after WP-0: {WP-0S, WP-1, WP-2, WP-3, WP-3B, WP-6}. The disposable-host packages (WP-5, WP-7, WP-9
and parts of WP-1, WP-2, WP-8) serialise on host availability.

## WP-0 Decisions (documentation, no code)

**Closed by this revision** (recorded in the ADRs; to become final on user acceptance):

| ID | Decision | Where |
|---|---|---|
| Q-1, Q-4 | Reaper reaches the daemon only through a dedicated, restricted forwarder **running as its own UID `cybersentinel-forwarder`** (not the backend's, not the reaper's), on a reaper-owned `0600` socket, with a strict allow-list, reaper-signed per-request authorization, a reaper-signed intent snapshot and forwarder-side ownership validation; no raw socket, no group, no broadly readable socket, no shared-UID placement. **Closed in design; unproven until WP-5** | ADR-017 §2 |
| R-1 | Forwarder/backend same-UID risk **resolved by redesign** (dedicated forwarder UID) | ADR-017 §2 |
| **Q-12 / B-1** | **DECIDED (user, 2026-12-21): Option B.** The rootless daemon runs under dedicated `cybersentinel-runtime`; the backend has no daemon access and reaches Docker only through the **creation broker** (closed typed operations, no passthrough, intent registered with the reaper before any Docker operation, labels set by the broker, no removal). B-1 is resolved **in design**; **not closed until WP-0S and WP-5 pass**. Unsigned authorization fallback is **not** permitted | ADR-014 Amendment 2, ADR-017 §2A, design §15 |
| Q-2 | Reaper creates, owns and independently verifies ephemeral per-execution runtime directories; retained evidence and reports are never touched | ADR-017 §5 |
| Q-3 | Forensic recovery procedure; recovered records are never deletion authority; rollback-detection guarantee stated with its limit | ADR-017 §13 |
| – | Attestations are Ed25519-signed by the reaper; no shared HMAC key | ADR-017 §7 |
| – | Reaper intent ledger is authoritative for active executions; backend liveness is only a liveness signal | ADR-017 §8 |
| – | Per-resource-class witness; credentials are labelled backend-witnessed | ADR-017 §6 |
| – | Canary needs attachment, mode, control, denial evidence; attestation claims are limited; S1 to S4 surfaces qualified separately; BuildKit not assumed confined | ADR-018 §3, §3A, §7 |
| – | Secret store uses a version high-water mark, strict reference validation, both peer credentials and controlling-session authorization; no memory-erasure guarantee | ADR-019 §3, §3A, §4 |

**Still requiring explicit user decision** (nothing is added or assumed meanwhile):

| ID | Decision | Needed before |
|---|---|---|
| Q-S-1 / Q-10 | Approve the Python `cryptography` dependency (AES-256-GCM for ADR-019; Ed25519 for ADR-017), or choose the subprocess alternative. **Pending explicit user approval.** | WP-2 and signing in WP-3 |
| Q-S-2 | Whether any KEK export for disaster recovery is allowed (default: none) | WP-2 |
| Q-9 | Whether an external rollback anchor (TPM2 NV counter or off-host record) is required, or the stated limit is accepted | WP-8 |
| Q-10 / Q-S-1 | Approve the Python `cryptography` dependency. **Ed25519 and AES-256-GCM remain the preferred mechanisms; there is no unsigned or weaker fallback. Any alternative needs a separate security review.** Pending explicit user approval | WP-2, WP-3, WP-3B |
| Q-AA-6 | Whether an unconfined or partially confined rootless daemon (S1) is acceptable (default: not acceptable) | WP-7 |
| – | Final acceptance of ADR-017, 018, 019 (status stays **Proposed**) | all implementation |

**Open questions and where they are resolved**

| ID | Question | Package |
|---|---|---|
| Q-5 | Liveness (provisional 5 s), detection (15 s), recovery deadline (120 s) constants | WP-5 (measure, fault-test) |
| Q-6 | Forwarder `reaper.sock` mechanism (candidate: systemd socket unit with `SocketUser=cybersentinel-reaper`) works with the hardening in use | WP-5 gate |
| Q-7 | Runtime-directory delegation (ACL vs `SCM_RIGHTS`), bind-mounting sockets, UID mapping with `RootlessUdsChowner` under `NoNewPrivileges` | WP-3 design/tests, WP-5 qualification |
| Q-8 | *(closed by the dedicated-UID redesign; demonstrated in WP-5)* | WP-5 |
| Q-13 | Kernel-level corroboration of container/network cleanup independent of the daemon (subuid-range processes, cgroups, runtime sockets) | WP-5 |
| Q-14 | Daemon-socket ACL grants (creation broker and forwarder) set by the daemon owner work and survive restarts | WP-0S gate |
| Q-15 | Per-execution UDS transport across backend, reaper-owned directory, runtime account and the container's mapped UID | WP-0S gate |
| Q-16 | Output and evidence extraction from subordinate-UID files via the broker | WP-0S, WP-3B |
| Q-17 | Inputs and read-only source mounts via the broker (staging vs path mounts, TOCTOU) | WP-3B, WP-4 |
| Q-18 | Builds through the broker, approved-image manifest ownership, image lifecycle and GC | WP-3B, WP-7 |
| Q-19 | Broker placement vs user-namespace operations needing the daemon-owner UID (owner-side helper) | WP-0S |
| Q-20 | Daemon restart and live-restore semantics | WP-0S, WP-5 |
| Q-21 | Root-configured caps and approved-image manifest bootstrap | WP-3B |
| Q-11 | Checkpoint cadence and journal read access for operator tooling | WP-3, WP-8 |
| Q-AA-1 to Q-AA-5 | Rootless AppArmor application, daemon userns policy, attach points, `no-new-privileges` transitions, BuildKit confinement per build path | WP-7 |
| Q-S-3 | Database migration for `secret_versions`; checkpoint table in the backend | WP-2, WP-4 |

## Package details and acceptance criteria

### WP-0S Option B feasibility spike (disposable host; no product code)
Purpose: establish whether the target architecture (design §15) is achievable **before** investing in the
broker integration. Deliverable: a written qualification report with evidence for each item; any failed
item amends the ADRs and returns to the user. **No fallback (group, shared UID, world-readable socket,
temporary workaround) is allowed to make an item pass.**
**Acceptance (each recorded pass/fail with the commands, versions and kernel):**
1. **F-1:** a rootless daemon runs under a dedicated lingering `cybersentinel-runtime` account with its own
   disjoint subuid/subgid, a working `newuidmap`/`newgidmap`, user manager, cgroup delegation (limits
   enforceable or not, recorded), networking helper, and its AppArmor/userns state recorded (Q-AA-2).
2. **F-2/Q-14:** two other accounts (creator, forwarder) can open the daemon socket **without any group** via
   ACLs set by the owner's unit; the ACLs survive daemon restarts and reboots; the backend and reaper UIDs
   cannot connect, cannot write the socket directory, and cannot change the ACLs.
3. **F-3/Q-15/Q-19:** a container user (65532) can connect to a socket served by a backend-UID process through a
   directory owned by the reaper UID, bind-mounted by the daemon owner's daemon; the user-namespace operations
   formerly done by `RootlessUdsChowner` (`nsenter` into the daemon's namespace) are shown to be doable by the
   owner-side component, or an alternative is found.
4. **F-4/Q-16:** output files written by the container (subordinate UIDs) can be extracted by the broker safely
   (regular files only, no symlinks, bounded) and delivered to a backend-owned location.
5. **Q-20:** daemon restart and live-restore behaviour recorded.
6. Engine-ID persistence across daemon restart; behaviour on data-root loss recorded.
7. The rootful daemon remains untouched and unreachable from all accounts.

### WP-1 Transport and session qualification
Add `SO_PEERCRED` verification on `system_unix`; bind stop/reset/secret routes to the controlling
session; amend ADR-015.
**Acceptance:** wrong-UID peer refused (socketpair test, host-free); a request with valid peer
credentials but **no** controlling-session proof is refused for secret create/rotate/revoke and for
stop/reset (both factors required); under real systemd, socket activation with a `SocketUser=`
different from the service user works and a wrong-user connect fails (disposable host).

### WP-2 Secret store
Implement ADR-019 behind the existing `SecretStore` interface. **Dependency approval is pending and
must be given before any dependency change.** `pyproject.toml`, lockfiles and installed packages are
not touched until then.
**Acceptance:**
- Tamper, swap-between-refs, truncation, wrong-AAD, wrong-format, wrong-length, trailing-bytes and
  nonce-reuse-guard tests all fail closed with no oracle.
- **Secret-version rollback tests:** an older valid envelope restored (single file; whole directory)
  is rejected **before decryption** with `secret_rollback_detected`; a revoked reference's restored
  envelope is rejected; a version above the mark (crash or DB restore) authenticates and raises the
  mark; the four rotation crash points (after pending write, after envelope write, after commit,
  after old-file removal) each yield a consistent state; restore merges `secret_versions` by maximum;
  the test suite states the documented limit (all state rolled back together is accepted) and does not
  assert otherwise.
- Reference validation: `..`, `/`, NUL, uppercase, overlong, unregistered ref, symlinked entry,
  non-regular or foreign-owned file: all rejected.
- Provisioning requires **both** peer credentials and controlling-session proof; either missing is
  refused.
- No secret in logs, env, argv, DB, backup or labels (scanner test over fixtures); env overrides
  rejected in `system_unix`; broker tokens memory-only and revoked on stop/restart.
- No test asserts guaranteed memory erasure; memory-handling rules are checked by code review checklist
  and by a test that plaintext never reaches log records.
- KEK rotation crash-safety; credential delivery verified on the disposable host.

### WP-3 Reaper core and forwarder protocol
Per REAPER_ENGINEERING_DESIGN §1.1, §4 to §11, §14.
**Acceptance (all host-free):**
- **Forwarder protocol:** the allow-list is specified as a machine-readable schema and enforced by a
  request filter; fuzz corpus (≥ 2000 seeded cases) forwards 0 non-allow-listed requests; response
  and request size caps; peer-UID check; installation-label pre-check.
- **Forwarder authorization (host-free, fake daemon and socketpairs):** missing, forged, wrong-key,
  expired, replayed, wrong-object, wrong-action, wrong-execution and wrong-daemon authorizations and
  missing, expired, regressed or wrong-key snapshots are each rejected with their reason code and
  reach the fake daemon **never**; ownership validation (installation label, execution in the snapshot,
  kind, engine ID) is performed by the forwarder itself; the 30 s post-restart hold-off; rejection
  audit records contain reason code, path template and id and **0** canary-secret bytes.
  Signing is required; **there is no unsigned fallback**: if the dependency is not approved this work
  does not proceed until a separate security review accepts an alternative.
- **Asymmetric attestation:** Ed25519 signing in the reaper, verification-only in the backend; forged,
  wrong-key, replayed, regressed-sequence and wrong-epoch attestations are rejected; a test shows the
  backend-side code path contains no signing key and no shared secret; key rotation and loss behaviour
  tested. (Dependency approval pending.)
- **File ownership:** runtime-directory creation, delegated backend access limited to one directory,
  directory-relative operations, symlink/replacement/traversal tests, unexpected-content handling;
  zero retained-evidence files deleted (sentinel test).
- **Cleanup verification by class** (containers, networks, sockets, runtime dirs independent; credentials
  backend-witnessed and labelled).
- **Forensic recovery:** originals byte-identical (hash) before and after the procedure; analysis only on
  copies; recovered records `authority=none`; no destructive call issued from recovered data;
  replacement ledger only after an explicit operator step; new epoch pin.
- **Rollback detection:** hash-chain break detected; older consistent ledger detected when the backend
  holds a newer checkpoint; the both-rolled-back case is documented as not detected.
- Classification, never-by-name, verified-final, leases, latch, duplicate-intent, liveness-vs-ledger and
  malformed-record tests per design §14; randomized fault injection (≥ 500 seeded runs) with 0
  deletions of `ownership_unknown` objects and 0 `verified` reopenings; `ruff`, `mypy` clean; reaper
  package imports no backend runtime module.

### WP-3B Creation broker core (host-free)
Per design §15.2 and §15.3: closed typed operation schema; container, network and sidecar templates with
policy-fixed security options; approved-image manifest and root-configured caps; label enforcement; the
intent-before-create client with **verification of the reaper's Ed25519-signed ack**; the ADR-018
create-inspect gate and canary release; audit with closed reason codes. Fake daemon and fake reaper only.
**Acceptance (host-free, all through `scripts/run_tests.sh`):**
- **Contract/fuzz:** ≥ 2000 seeded cases over the schema and operation set; every operation outside the closed
  set refused; **0** requests reach the fake daemon unless every invariant holds and a valid signed ack was
  received.
- **Invariant tests:** privileged, extra capability, device, host PID/net/IPC, host-path mount, unapproved
  image digest, network other than none/approved internal, over-limit resources/concurrency, secret-like
  environment values, caller-supplied labels, expired or over-cap authorization, stop latch set, reaper not
  ready, missing/forged/regressed ack: each refused with its reason code.
- **Not a Docker proxy:** a test enumerates every Docker API call the broker can issue and asserts it is
  built only from templates; exec, attach, remove, prune, volume and raw-path calls are not constructible.
- **Order:** crash before/after the ack, lost ack, reaper refusal, daemon unavailable, engine-ID mismatch:
  never a Docker create without a durable intent; partial creations remain `registered`.
- **Audit:** no environment values, secrets, signatures or bodies in records (canary scan).
- Q-16, Q-17, Q-18, Q-21 designs written with tests for staging copies (no symlinks/special files, size
  caps), logical mount handles, approved-image manifest, caps bootstrap.
- Cryptography dependency approval is a precondition; no unsigned fallback.

### WP-4 Reaper service, IPC, broker and backend integration
Service units, IPC (`register_intent` accepted only from the broker UID), forwarder and creation-broker wiring,
**replacement of every direct Docker use in the backend by a broker client**, liveness,
signed-attestation verification and projection, checkpoint store, reaper-ready execution gate, new
labels, **transport sockets created in reaper-owned runtime directories**, **independent cleanup
verification**, and the **`docker_builder.py:209` correction** (report only observed facts; never
"seccomp/AppArmor" from the word `rootless`).
**Acceptance:** the backend contains no direct Docker socket or CLI use in system mode (static check) and cannot
register intents (reaper refuses its UID); with a fake broker and fake reaper nothing is created without a
signed ack; the backend creates no
sockets outside its delegated directory; projection updates only from verified signed attestations;
`verified` never lowered; the backend never deletes reaper-owned files and the reaper never deletes
backend-owned files (tests with sentinels); the builder message test asserts the corrected text; all
existing tests still pass; no behaviour change when the reaper feature is disabled in
`development_tcp` (explicit setting; required in system mode).

### WP-5 Reaper, forwarder and creation broker on the real runtime account (disposable host)
**Acceptance:** the forwarder and broker are qualified against the **real rootless daemon under
`cybersentinel-runtime`**: the reaper reaches only its forwarder socket; Q-6 answered in writing (if the socket-unit mechanism fails,
the ADR is amended, **no group or world-readable fallback is used**); every non-allow-listed request
is refused by the real forwarder; look-alike-name container survives; kill-backend-mid-execution
cleanup within a measured bound; forwarder kill/restart and reaper restart mid-stop keep the latch;
daemon restart preserves engine-ID continuity (or yields `daemon_mismatch` as specified); runtime
directory delegation and bind-mount of a socket work with the real UID mapping (Q-7); constants Q-5
measured and recorded.
**Trust-separation tests on the real host** (test processes as `cybersentinel` (backend), `cybersentinel-creator`,
`cybersentinel-forwarder`, `cybersentinel-reaper`, `cybersentinel-runtime`, and an unrelated UID):
1. The backend UID cannot `connect()` to the daemon socket, the forwarder's `reaper.sock`, or anything in
   the daemon socket directory; the unrelated UID is refused everywhere; the reaper cannot reach the daemon
   socket directly.
2. The backend cannot `kill`, `ptrace`, read `/proc/<pid>/{mem,environ}` of, or write the files, config,
   pinned keys, private key, snapshot cache or manifest of, the broker, forwarder, reaper or daemon.
3. The backend cannot create, unlink or rebind anything in the daemon socket directory or change ACLs on the
   daemon socket (**replaces the earlier B-1 characterization**); a fake daemon cannot be bound at the socket
   path by the backend; broker and forwarder reject a server whose UID is not `cybersentinel-runtime` or
   whose engine ID differs from the pin.
4. The reaper's `ctl.sock` **refuses `register_intent` from the backend UID** and accepts it from the broker UID.
5. The creation broker refuses, on the real host, every invariant violation of WP-3B and creates **nothing**
   without a signed reaper ack; labels on every created object are broker-set.
6. A forwarder request with the reaper UID but no valid signed authorization is refused; descriptor-passing or
   replay by the backend yields no valid authorization; every destructive call is validated by the forwarder
   against the signed snapshot, installation label and engine ID; a look-alike object without an active
   registered id is not deleted.
7. The rootful socket is unreachable from all five accounts.
8. The forwarder and reaper keep working, and cleanup keeps running, while the backend unit is stopped,
   crashed or hung; broker-down, forwarder-down, daemon-down and reaper-down matrices (design §15.7) behave
   as written, including that **emergency stop reaches the reaper without the broker**.
9. Every rejection (broker and forwarder) is auditable and a log scan finds no secrets.
10. Q-13 kernel corroboration is measured and its limits recorded; the report states the `daemon_reported`
    evidence class and residual R-5 and R-6.

### WP-6 AppArmor policy and gate
Templates, linting (`apparmor_parser -Q` only on the disposable host; otherwise a parser stub),
attestation parser with its **limited claims**, closed registry, create-inspect-start sequence, canary
protocol with control and denial evidence, per-surface result schema (S1 to S4), builder message
corrected.
**Acceptance:** mocked-inspect tests for each refusal row; a canary that only sees `EACCES` is
**rejected** as insufficient; a canary lacking the control, the attachment, the mode or the denial
record is rejected; attestation tests assert it makes no byte-identity claim about kernel policy; the
per-surface record cannot be satisfied by an S2 result alone; no execution path in system mode omits
the gate.

### WP-7 AppArmor on the real runtime (disposable host)
**Acceptance:** per-surface qualification (S1 daemon and helpers, S2 assessment, S3 build/probe, S4
sidecars) each with its own record; denial tests show the control **and** the AppArmor audit record
naming the expected profile and operation; **every supported build path is tested** (classic builder,
BuildKit embedded worker, any build-in-confined-container arrangement) with the profile of the
process running a `RUN` step; paths that cannot be shown confined are refused in system mode, and if
none qualify imported-tool builds are refused entirely; Q-AA-1 to Q-AA-6 answered in writing; profile
versioning drill (install, attest, select, retire, roll back).

### WP-8 Cutover preflight, installer, backup and recovery
Preflight per design §10.1; installer/uninstaller that **refuse** to proceed on preflight failure;
backup/restore for `cybersentinel.db`, `reaper.db`, the reaper signing key and the secret store;
`MANUAL_RECOVERY.md` updates.
**Acceptance:** each of the seven preflight failure fixtures refuses with a distinct exit code and no
flag or environment variable changes it; installer dry-run lists every host change; uninstaller leaves
data directories and databases in place. **Drills:** forensic ledger recovery on a corrupt fixture;
**signing-key lifecycle** (rotation, loss, operator re-pin, verification of old attestations);
**secret-store restoration** (restore older set onto live: older secrets unusable and reported;
restore onto a new host: re-provisioning flow; version state merge by maximum); **rollback drills**
(restored older `reaper.db` refused `ready` when the backend has a newer checkpoint; secret directory
rollback rejected before decryption); Q-9 outcome applied.

### WP-9 Rehearsal and release gate
Disposable host: clean install, upgrade, rollback, kill/crash drills for backend, reaper, forwarder,
daemon, reboot; recovery and key/secret drills repeated end to end; runbook walk-through by someone other
than the author. **Acceptance:** release checklist and security gates below.

## Security gates (all must be green; none waived)

| Gate | Requirement |
|---|---|
| G0 | **WP-0S feasibility report accepted by the user** (Option B proven achievable on the target host) |
| G1 | Reaper, forwarder and creation broker ready and attested; WP-5 drills **and trust-separation tests** passed on the real rootless daemon under `cybersentinel-runtime` |
| G2 | AppArmor enforcement verified per surface on the real runtime (S1 to S4, with build paths) (WP-7) |
| G3 | Secret store in use; env overrides rejected; version high-water mark enforced; no secret in env/argv/logs (WP-2) |
| G4 | Peer-credential checks plus controlling-session authorization in place (WP-1) |
| G5 | Preflight passes against the migration source; there is no override |
| G6 | Emergency-stop drills across backend restart, reaper restart, forwarder restart, both, reboot |
| G7 | No `ownership_unknown` object was ever deleted in fault injection; no retained evidence deleted |
| G8 | Rollback tested: uninstall leaves databases, ledger, keys and ciphertext intact |
| G9 | Protected databases unchanged by every test run (hash check) |
| G10 | Attestations are asymmetrically signed and verified; backend cannot sign |
| G11 | Recovery drills (forensic ledger recovery, signing-key loss, secret-store restoration, rollback detection) executed and recorded |

## Conditions prohibiting system-mode installation

System-mode installation (creating accounts, enabling linger, installing units/profiles, starting the
service) **must not** occur if any of the following holds:

1. Any of G1 to G11 is not green, or WP-0 decisions are open, or ADR-017/018/019 are not accepted.
2. The source database has any `pending`, `failed` or `ownership_unknown` cleanup row, a non-terminal
   execution, an unconfirmed stop latch, or rootful `cybersentinel`-labelled resources not covered by a
   `verified` row.
3. AppArmor is unavailable, profiles are not loaded in enforce mode, attestation is stale, or any
   required surface lacks a passing qualification record.
4. The rootless daemon's engine ID cannot be verified, or its socket is not owned by `cybersentinel-runtime`,
   or any account other than the creation broker, the forwarder and the owner can reach it.
5. The rootful Docker socket is reachable by any service account, or **the reaper can reach any
   Docker socket other than through the forwarder**, or the forwarder runs under the backend's UID or
   the reaper's UID, **or the backend can reach the daemon socket or register an intent**.
5a. **WP-0S has not passed or was not accepted by the user (G0)**, or any WP-0S item was passed by a group,
   shared-UID, world-readable or other fallback. Q-12 is decided (Option B), but the documentation must not
   claim protection from a malicious backend until WP-0S and WP-5 pass.
6. Provider secrets would have to come from environment variables or the desktop keyring.
7. A rollback for the change has not been rehearsed on the same version.
8. The host is the developer workstation holding real data, and no backup of the three databases has
   been taken by the user and verified.
9. The installer would transfer or re-label old rootful resources.
10. The cryptography dependency decision is unresolved, or signing keys or the secret store are not
    provisioned as designed; **or any signed path was replaced by an unsigned fallback** without a separate
    security review.

## Conditions prohibiting real third-party tool execution

No real third-party (imported) tool is built or run, in any mode, until G0 is accepted and: G1 to G4 and G6,
G7, G10, G11 are green; the tool passed repository inspection and environment policy (AGENTS.md); an authorised
engagement and local target fixture exist; build and run confinement are verified for that tool class
and each build path used; and the reaper is ready for that run. Until then only the mock scanner and
local mocked or deliberately vulnerable fixtures are permitted; Shannon, PentestGPT and ARTEX remain
blocked.

## Rollback and recovery requirements

- Every installer step is reversible by the uninstaller or documented as irreversible and gated by a
  confirmation naming the consequence.
- Uninstall never deletes `cybersentinel.db`, `reaper.db`, the signing key, secret ciphertext, reports
  or evidence.
- Reverting to `development_tcp` is possible at any time: the desktop-user backend and its original
  database copy remain untouched by the system install (online-backup copy per ADR-014).
- Restoring a database requires the `reaper.db` and secret state of the same era; mismatches are
  refused (rollback detection, version high-water mark), not merged. Restores never lower
  `secret_versions`.
- A failed upgrade leaves the previous units and profiles active; profile versions are side by side
  (ADR-018 §9).
- Recovery documentation (`MANUAL_RECOVERY.md`) is updated in WP-8 and walk-through-tested in WP-9,
  including the forensic procedure; no recovery path uses prune, name-glob removal, database edits, or
  an override of any safety check.

## Required follow-up edits to existing documents

- ADR-014, ADR-015, ADR-016, ADR-011 and `ARCHITECTURE.md` carry scoped amendment notes (made in
  the earlier documentation pass and corrected in this one).
- `docker_builder.py` AppArmor wording: application code; **not changed here**; scheduled in WP-4/WP-6.
