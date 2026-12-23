# Execution Reaper and Recovery Watchdog: Engineering Design

**Status:** Design only. Nothing here is implemented. Revised 2026-12-21 after review (WP-0), after the forwarder trust-separation review (R-1), and after the **Q-12 decision: Option B (separate daemon-owner account, creation broker)**, see §15; to be
read together with [ADR-017](adr/ADR-017-independent-execution-reaper-and-recovery-watchdog.md),
which is authoritative where the two could differ.
**Date:** 2026-12-21
**Related:** ADR-009, 014, 015, 016, 018, 019; [MANUAL_RECOVERY.md](MANUAL_RECOVERY.md);
[SYSTEM_MODE_ROADMAP.md](SYSTEM_MODE_ROADMAP.md)

"Existing" below means present in the repository at HEAD `7fff295`. "New" means designed here.

## 1. Component architecture and trust boundaries

```mermaid
flowchart LR
  subgraph Desktop["Desktop user (login session)"]
    UI[Tauri desktop]
  end
  subgraph SvcA["Account: cybersentinel (backend)"]
    BE[Backend app.serve]
    DB[(cybersentinel.db)]
    BE --- DB
  end
  subgraph SvcR["Account: cybersentinel-runtime (daemon owner)"]
    RD[Rootless dockerd + containerd/runc]
  end
  subgraph SvcK["Account: cybersentinel-creator"]
    CB[Creation broker: typed ops only]
  end
  subgraph SvcC["Account: cybersentinel-forwarder"]
    FW[Docker API forwarder]
  end
  subgraph SvcB["Account: cybersentinel-reaper"]
    RP[Reaper]
    RDB[(reaper.db)]
    RT[/runtime/&lt;execution_id&gt;/ ephemeral dirs/]
    KEY[[Ed25519 private key]]
    RP --- RDB
    RP --- RT
    RP --- KEY
  end
  UI -- "api.sock (0600, SocketUser=desktop)" --> BE
  BE -- "ctl.sock: intents, liveness, stop (SO_PEERCRED)" --> RP
  BE -- "creator api.sock 0600: typed requests, no Docker API" --> CB
  CB -- "register_intent (ack before create)" --> RP
  RP -- "reaper.sock 0600 reaper-owned: allow-list + signed authorization" --> FW
  CB -- "daemon socket ACL (candidate, WP-0S)" --> RD
  FW -- "daemon socket ACL (candidate, WP-0S)" --> RD
  BE -. "creates sockets inside its delegated execution dir" .-> RT
  RD --> C[Tool containers: untrusted]
  classDef untrusted fill:#fdd,stroke:#a00;
  class C untrusted;
```

Trust boundaries:

| Boundary | Trusted side | Untrusted side |
|---|---|---|
| B1 desktop to backend | backend | desktop input (validated, session-bound) |
| B2 backend to reaper | reaper authorizes control methods **per peer UID**; the backend may send liveness, stop, status, `credentials_revoked`, `execution_finished` | backend is assumed possibly compromised or crashed; it **cannot register or edit intents** (broker only), delete ledger rows, reopen `verified`, forge attestations, or widen the forwarder allow-list |
| B3 reaper to forwarder | forwarder trusts the reaper UID only (kernel UID separation, not a shared UID), only allow-listed requests, and only with a reaper-signed authorization checked against a reaper-signed intent snapshot | reaper is assumed possibly compromised; it has no raw Docker socket and cannot create, start, exec, build or prune |
| B4 forwarder/broker to daemon | the daemon, owned by `cybersentinel-runtime`, a **different UID from the backend, broker, forwarder and reaper**; clients verify the server UID and pinned engine ID | the daemon's answers are claims (`daemon_reported`); the owner account is the residual trust anchor (R-6) |
| B7 backend to daemon | none: the backend has **no** daemon socket access; it reaches Docker only via the creation broker's typed operations | backend requests are untrusted input to the broker (B8) |
| B8 backend to creation broker | broker accepts only the closed, typed operation set, fixed policy options, approved images, and requires a reaper ack before creation | the backend is assumed possibly compromised: it can ask only for what a legitimate confined execution looks like (§15.2), not for arbitrary Docker calls |
| B5 container to everything | none | tool code, output, labels it can influence (it cannot alter its own container's labels) |
| B6 reaper to host files | reaper-owned runtime directories only | no access to backend workspace, evidence, reports or databases |

The reaper is **not** trusted to authorize anything. It cannot start or create containers (creation is the broker's), cannot read
engagements, cannot read provider secrets. Its only power is to kill and remove containers and
networks it can prove were registered for this installation, and to remove the ephemeral runtime
files it created.

### 1.1 The Docker API forwarder (dedicated UID; see ADR-017 §2)

All reaper access to the daemon is mediated by a dedicated, restricted forwarder
(`cybersentinel-docker-forwarder.service`). **It runs as its own UID, `cybersentinel-forwarder`,
neither the backend's (`cybersentinel`) nor the reaper's (`cybersentinel-reaper`).** A forwarder in the
backend's UID would let a compromised backend pass `SO_PEERCRED`, `ptrace` it and rewrite its
allow-list; UID and socket permissions authenticate a UID, not a program, so that design is rejected.

**Trust boundary, traced:**

| Hop | Mechanism | Who passes |
|---|---|---|
| backend → forwarder | none: the forwarder's reaper socket is owned by the reaper UID, `0600`, no ACL for the backend | nobody from the backend |
| reaper → forwarder socket | node ownership + `SO_PEERCRED` UID check | reaper UID only |
| reaper → destructive action | reaper-signed (Ed25519) per-request authorization bound to object, action, execution, daemon, nonce, ≤ 30 s expiry | requests the reaper signed |
| forwarder → ownership validation | forwarder **itself** reads engine ID, inspects the target, checks installation + execution labels against the reaper-signed intent snapshot | objects carrying active registered ids only |
| forwarder → daemon | candidate ACL grant to the forwarder UID on the daemon socket, set by the **daemon owner**, who is not the backend (qualified in WP-0S/WP-5) | forwarder, creation broker |
| backend → daemon | **none** (no socket access); only the creation broker's typed operations | nobody from the backend |

**Sockets and files:**

| Object | Owner | Mode / ACL |
|---|---|---|
| daemon socket | `cybersentinel-runtime` | as created (mode recorded on the disposable host); candidate ACLs `u:cybersentinel-forwarder:rw` and `u:cybersentinel-creator:rw` (socket), `--x` (parent); **no ACL for the backend or reaper** |
| forwarder `reaper.sock` | `cybersentinel-reaper` | `0600`; dir owned by forwarder with ACL `u:cybersentinel-reaper:--x` only |
| reaper `ctl.sock` | `cybersentinel-reaper` | `0600` + ACL `u:cybersentinel:rw` (backend: liveness/stop/status) + `u:cybersentinel-creator:rw` (broker: intents); methods authorized per peer UID |
| forwarder binary/config/allow-list/pinned reaper public key | `root` | read-only to all service accounts |
| rootful Docker socket | root/docker | no service account |

The complete account and socket matrix is §15.1. No group membership and no broadly readable socket
anywhere. Every *candidate* mechanism is a mandatory WP-0S/WP-5 gate; **no group, world-readable or shared-UID fallback is permitted.**

**Allow-list** (everything else `403`, logged, no pass-through):

| Request | Constraints |
|---|---|
| `GET /info` | no query; response ≤ 256 KiB |
| `GET /containers/json`, `GET /networks` | `filters` mandatory, must include `label=cybersentinel.installation_id=<id>`; params limited to `filters`, `all`, `limit`; response ≤ 4 MiB |
| `GET /containers/{id}/json`, `GET /networks/{id}` | `{id}` exactly 64 lowercase hex; response ≤ 1 MiB |
| `POST /containers/{id}/kill` | 64-hex id; `signal=SIGKILL`; no body; **needs signed authorization** |
| `DELETE /containers/{id}`, `DELETE /networks/{id}` | 64-hex id; `force` only for containers; `v` and `link` rejected; no body; **needs signed authorization** |
| `publish_snapshot` (forwarder-local) | reaper UID only; signature, `seq`, epoch, expiry checked |

Rejected: exec, create, start, restart, update, attach, logs, archive, build, images, volumes, plugins,
swarm, prune, events, system endpoints, upgrade/hijack, request bodies, chunked requests, name-addressed
destructive calls.

**Authorization and snapshot (details in ADR-017 §2.3):**
- Authorization = Ed25519 signature by the reaper over `{installation_id, ledger_epoch, execution_id,
  daemon_id, action, kind, object_id, nonce, issued_boot_id, expires_boot_ns}`; the forwarder verifies
  signature, expiry (own `CLOCK_BOOTTIME` + boot id), nonce (replay cache), and that request and
  authorization match; it refuses destructive calls for 30 s after its own restart.
- Snapshot = reaper-signed `{ledger_epoch, seq, installation_id, daemon_id, active_execution_ids[],
  expires_boot_ns ≤ 60 s}` from the reaper's own ledger. Only the highest-`seq` verified snapshot is
  kept; an expired or regressed snapshot disables destructive calls (reads continue).
- Before any destructive call the forwarder: reads `GET /info` and requires the engine ID to equal the
  snapshot's and authorization's `daemon_id`; inspects the target by full ID; requires the installation
  label to match, the execution label to be in `active_execution_ids` **and** equal to the
  authorization's, and the kind to match.
- The forwarder holds only the reaper's **public** key. The backend holds neither the private key nor
  any way to write snapshots.
- Cryptography dependency (Q-10) is **pending explicit user approval**; Ed25519 stays the required
  mechanism. **There is no unsigned fallback:** if the dependency is unavailable the forwarder is not
  built until a separate security review approves an alternative.

**Rejection audit (no secrets):** each rejected request writes a structured record (wall and boot
time, request id, peer UID, method and path template, reason code, parsed 64-hex id) to the journal and
a forwarder-local append-only file the reaper can read; never bodies, headers, authorization bytes,
signatures, environment or non-ownership labels. Reason codes: `peer_uid_denied`, `not_allow_listed`,
`bad_object_id`, `size_exceeded`, `no_authorization`, `auth_signature_invalid`, `auth_expired`,
`auth_replayed`, `auth_object_mismatch`, `snapshot_missing_or_expired`, `snapshot_regressed`,
`engine_id_mismatch`, `installation_label_missing`, `execution_not_active`, `kind_mismatch`,
`daemon_unavailable`. The reaper counts them and raises `degraded` on a sustained rate. Per-peer
connection limits stop abusive connections from starving authorized cleanup.

**What a compromised backend can and cannot do:** it cannot connect to the forwarder or the daemon,
pass the forwarder's peer check, submit kill/delete, supply arbitrary ids, replay or forge reaper
requests, register intents, fake or rebind the daemon, or tamper with the forwarder, broker or reaper
(different UIDs; to be demonstrated in WP-5). It can only send typed requests to the creation broker
(§15.2). Under the Q-12 decision this replaces the earlier admission that the backend could delete or
fake the daemon directly.

### 1.2 B-1 and R-1: reconciled

- **R-1** (forwarder sharing the backend's UID) is **resolved by the dedicated forwarder UID**.
- **B-1** (the backend owned the rootless daemon, so it could kill, replace, `ptrace` or impersonate it,
  revoke the forwarder's ACL, or delete resources directly) is **resolved in design by the Q-12 decision
  (Option B)**: the daemon belongs to `cybersentinel-runtime`, the backend has no daemon access, and the
  backend reaches Docker only through the creation broker (§15). B-1 is **not closed** until the WP-0S
  feasibility spike and the WP-5 trust-separation tests pass; until then no document may claim
  protection from a malicious backend.
- **Residual risks introduced or kept:** R-5 (the creation broker holds the whole daemon socket and
  parses backend input), R-6 (compromise of the daemon-owner account, e.g. by container escape, falsifies
  `daemon_reported` evidence), R-7 (authorization truth is the backend's, bounded but not verified).

## 2. Responsibilities

| Concern | Backend | Creation broker | Reaper | Forwarder | Docker daemon (runtime account) | Desktop |
|---|---|---|---|---|---|---|
| Authorization, scope, policy | **owns** (truth of the engagement decision) | validates bounds and invariants only | none | none | none | displays |
| Create/start containers | **requests** (typed) | **creates and starts** (policy-fixed options, ADR-018 gate) | never | never | executes | none |
| Register intent before create | **cannot** | **sends** | **persists, acks (signed)** | n/a | n/a | n/a |
| Liveness signal | **sends** | n/a | monitors; **ledger decides what exists** | n/a | n/a | n/a |
| Normal stop | requests via broker and to the reaper | halts own labelled containers | executes | filters | executes | triggers UX |
| Cleanup (remove) | initiates only | **never removes** | **executes, verifies, signs** | filters | executes | none |
| Cleanup verdict | projection only, from signed attestations | n/a | **authoritative** | none | none | displays |
| Ephemeral runtime dirs | writes sockets in its delegated dir | requests the delegation | **creates, owns, verifies, removes** | none | mounts sockets | none |
| Retained evidence/reports/outputs | **owns** | writes collected outputs only to its delegated location | **never touches** | none | none | displays |
| LLM broker tokens (memory) | **owns, revokes, witnesses** | none | records the witness | none | none | none |
| Emergency stop latch | persists own | refuses creation when the reaper latch is set | persists own; union rule | none | none | shows |
| Orphan detection | none | none | **owns** | filters | none | none |
| Attestation signing | verifies only | verifies the reaper ack | **signs** (private key) | verifies authorizations | none | none |
| Daemon lifecycle | no authority | no authority | no authority | no authority | **owner account** | none |

## 3. Process lifecycle and service startup ordering

```
user@<RUNTIME UID>.service        (cybersentinel-runtime, linger; rootless dockerd user unit, Restart=always)
        ^
cybersentinel-apparmor-attest.service (root oneshot, ADR-018)
        ^
cybersentinel-docker-forwarder.service (User=cybersentinel-forwarder; After= user@RUID, attest)
cybersentinel-creation-broker.service  (User=cybersentinel-creator;   After= user@RUID, attest)
        ^
cybersentinel-reaper.service      (After= forwarder, broker, attest; no dependency on backend)
        ^  (After= only, so backend start never blocks on the reaper or broker)
cybersentinel.service             (backend; socket-activated by cybersentinel.socket;
                                   NO dependency on any user@ manager: it has no daemon of its own)
```

- The daemon, forwarder, creation broker and reaper start **before** the backend and do not wait for it.
  Nothing the backend can do starts, stops or reconfigures any of them.
- `Restart=always`, `RestartSec=2`, `StartLimitIntervalSec=0` for both; a restart loop surfaces as
  `degraded`, not as silence.
- Hardening: NoNewPrivileges, empty capability set, `ProtectSystem=strict`, `ReadWritePaths` limited
  to each service's own directory and socket directory, `RestrictAddressFamilies=AF_UNIX`,
  `SystemCallFilter`, `MemoryMax`, `LimitCORE=0`. The reaper's `ReadWritePaths` is
  `/var/lib/cybersentinel-reaper` (ledger, keys, runtime) and `/run/cybersentinel-reaper`.
- Exit codes follow ADR-016: 75 another instance, 76 reserved, 78 configuration or ledger error.
- Shutdown: on `SIGTERM` the reaper does **not** clean up running executions (a planned reaper
  stop must not kill assessments); it flushes the ledger and exits; the next start reconciles; the
  backend sees the lost channel and applies the table in §10.

Readiness: `ready` only after startup reconciliation settles every row or exceeds the recovery
deadline (provisional 120 s, then `degraded`), the forwarder answers, the signing key is present,
and its checkpoint is not behind the backend's. The backend's execution gate requires reaper `ready`,
ADR-018 attestation `ok`, and verified daemon identity.

## 4. Resource discovery and ownership verification

Discovery inputs (never trusted alone): the ledger (what we registered), the daemon's label-filtered
listings via the forwarder (what exists), the labels on each object, and the runtime directory.

```mermaid
flowchart TD
  A[List via forwarder by label installation_id=this] --> B{engine ID == intent.daemon_id?}
  B -- no --> P1[pending: daemon_mismatch. Touch nothing]
  B -- yes --> C{object has execution_id label registered in ledger?}
  C -- no --> U1[ownership_unknown: unregistered. Touch nothing]
  C -- yes --> D{installation_id, owner, runtime_kind match intent?}
  D -- no --> U2[ownership_unknown: label_conflict. Touch nothing]
  D -- yes --> E{object references only this execution? two-execution claim?}
  E -- conflict --> U3[ownership_unknown: duplicate_claim. Touch nothing]
  E -- ok --> F[re-inspect by full ID, re-check labels]
  F --> G[kill, remove by full ID via forwarder]
  G --> H[re-list: gone? inspect by ID: 404?]
  H -- yes --> V[candidate verified for this class]
  H -- no --> R[pending or failed per retry budget]
```

Rules:

- Deletion key is the **full 64-hex ID**. Names (`cs-exec-<id>`, `cs-temporal-<id>`,
  `cs-internal-<id>`, `cs-env-probe-<id>`) are used only to generate discovery hints.
- A name hit **without** matching label and intent is `ownership_unknown`.
- Existing labels (`cybersentinel.execution_id`, `scanner_id`, `role`, `tool_id`, `env_id`) are
  insufficient alone. New (set by the **creation broker** at creation, never taken from the caller, after
  cutover): `cybersentinel.installation_id`, `cybersentinel.owner=creation-broker`, `cybersentinel.runtime_kind`,
  `cybersentinel.daemon_id` (informational; the engine ID is what is checked),
  `cybersentinel.resource_kind`.
- Resources created before the new labels exist are never reapable by the reaper; they follow the
  existing `DockerCleanupVerifier` path or the manual procedure.

### 4.1 Reaper-owned ephemeral runtime directories

The reaper owns and independently verifies the per-execution **ephemeral runtime directories**. This
closes Q-2.

| Ephemeral (reaper-owned; removed) | Retained (**never** deleted by the reaper) |
|---|---|
| broker UDS, egress UDS, other transport sockets, small lock/pid files made by the transport layer | reports, evidence, raw tool output, `exec_outputs`, logs, repository workspace, user output directory, databases |

- **Layout:** `/var/lib/cybersentinel-reaper/runtime/<execution_id>/`, `<execution_id>` a validated
  UUID; mode `0700`, owner reaper; created from a descriptor opened `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC`
  beneath a fixed root descriptor. The reaper records `(st_dev, st_ino, owner)` of each directory at
  creation.
- **Delegated backend access:** limited to that one directory by an explicit grant (candidate A: a
  POSIX ACL entry for the `cybersentinel` UID on the execution directory plus execute-only traversal
  of `runtime/`; candidate B: passing the directory descriptor over the control socket with
  `SCM_RIGHTS` and binding via `/proc/self/fd/<n>/...`). The backend receives no write access to
  `runtime/`, to other executions' directories, or to any reaper state. **Open (Q-7, WP-5):** which
  candidate works; whether the rootless daemon can bind-mount a socket from there into the
  container with the UID mapping used by `RootlessUdsChowner`.
- **Operations:** only directory-relative: `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
  RESOLVE_NO_MAGICLINKS` (or `openat` with `O_NOFOLLOW` walk), `fstatat(AT_SYMLINK_NOFOLLOW)`,
  `unlinkat`, `rmdir`. Never path-string deletion, never recursive `chmod`/`chown`, never `rm -r`.
  Component names are validated against an allow-list pattern; `/`, `..`, NUL and empty are
  rejected.
- **Replacement and traversal protection:** before each pass the reaper re-verifies the directory's
  recorded `(st_dev, st_ino, owner)`; if it was replaced (symlink, bind mount, different inode) the
  pass stops, no entry is followed, and the execution becomes `ownership_unknown` with
  `runtime_dir_replaced`.
- **What is removed:** direct children that are sockets or small regular files of expected names.
  Directories, symlinks, mount points (different `st_dev`), or anything unexpected inside are not
  deleted: `ownership_unknown: runtime_dir_unexpected_content`. Then `rmdir` of the empty directory.
- **Independent verification:** directory absent by `fstatat` from the root descriptor; no socket
  bound at those paths by `/proc/net/unix`; and no objects remain per §5.

## 5. Cleanup reconciliation algorithm and per-class verification

Pseudocode for one execution (runs under the lease in §9):

```
reconcile(execution_id):
  row = ledger.get(execution_id)
  if row.state == verified: return                         # final
  take lease or return (another cleaner active)
  if not forwarder.reachable():  record(pending, "forwarder_unavailable"); return
  if daemon.engine_id() != row.daemon_id:
      record(pending, "daemon_mismatch"); return           # never retarget
  objs = forwarder.list(label execution_id==row.execution_id AND installation_id==ours)
  decision = classify(objs, row)                           # pure function, unit-testable
  for o in decision.owned: kill_by_full_id(o); remove_by_full_id(o)
  clean_runtime_dir(row)                                   # §4.1, directory-relative
  after = forwarder.list(same filters); gone = inspect_each_removed_id_returns_404()
  if daemon.engine_id() != row.daemon_id: record(pending, "daemon_changed_during_cleanup"); return
  classes = {containers: independent(after,gone), networks: independent(after,gone),
             runtime_files: independent(fstatat, /proc/net/unix),
             credentials: backend_witness_or_restart_observed(row)}
  if any independent class not clean:      attempts += 1; record(pending or failed)
  elif decision.has_unknown:               record(ownership_unknown)
  elif credentials witness missing:        record(pending, "awaiting_credential_witness")
  else:                                    record(verified, witnesses=classes)
```

Where some objects are provably owned and others unknown, the owned are removed (stopping the live
threat) while the execution stays `ownership_unknown`; unknown objects are never touched. This keeps
the existing verifier's ranking (`PENDING > FAILED > OWNERSHIP_UNKNOWN`).

Ordering: egress/transport channels first, then containers (sidecars before tool), then networks
(which cannot be removed with attached endpoints), then runtime files.

### 5.1 Verification witness by resource class

The reaper does not claim independent verification of anything whose only witness is the backend, **or
of anything it learns only from the daemon. Under the Q-12 decision the daemon is owned by a separate
account, so that evidence is independent of a compromised backend and of a compromised creation broker, but not
of a compromise of the daemon-owner account (R-6).**

| Class | Removed by | Verified by | Witness recorded | Independent? |
|---|---|---|---|---|
| Containers | reaper (forwarder) | by-ID inspect returns 404; label-filtered re-list empty | `daemon_reported` | **independent of backend and broker; not of the daemon-owner account (R-6)** |
| Networks | reaper (forwarder) | same | `daemon_reported` | **same limit (R-6)** |
| Ephemeral sockets | reaper | `fstatat` from root fd; `/proc/net/unix` shows no bound path | `reaper` | **yes** |
| Runtime directories | reaper | `fstatat`; identity matched before removal | `reaper` | **yes** |
| Broker tokens, other backend-held credentials | backend (memory-only, ADR-019) | **not possible** for the reaper | `backend` | **no** |
| Retained evidence/reports/outputs | not cleaned | n/a | n/a | n/a |

Backend-held credentials live in backend memory; the reaper cannot see them. The credential entry is
satisfied only by (a) a `credentials_revoked(execution_id)` statement from the peer-verified backend
on the control channel, or (b) the reaper **observing a change in the backend's process identity**
(PID plus start time, increased `boot_generation`) after the intent, relying on the ADR-019 rule that
tokens exist only in memory. The evidence kind is stored. Attestations and the UI mark such a row as
*backend-witnessed* for that class; it is not presented as independently verified. The structural
containment is that every tool-reachable channel (UDS sockets, container, network) was removed and
independently verified, so a leftover token has no channel to use (residual R-3).

## 6. Durable state transitions

```mermaid
stateDiagram-v2
  [*] --> registered: intent committed (fsync) and acked
  registered --> pending: cleanup trigger (stop, deadline, heartbeat loss, terminal exec, startup)
  pending --> pending: retry (backoff, attempts+1)
  pending --> failed: retry budget exhausted
  pending --> ownership_unknown: evidence incomplete / conflicting
  pending --> verified: independent classes clean, witnesses recorded, daemon identity re-confirmed
  failed --> pending: operator retry (explicit, audited)
  ownership_unknown --> pending: new evidence recorded by ledger-only means (no override)
  verified --> [*]: FINAL. No outgoing transition. No delete.
```

Constraints (DB triggers in `reaper.db`, mirroring `execution_cleanup_tasks`): `verified` is
immutable and irreversible; deletes forbidden; state changes append to `ledger_events`
(hash-chained); `registered` rows require non-NULL `daemon_id`, `installation_id`, `runtime_kind`.
`ownership_unknown -> pending` only when new **evidence** (not a flag) is recorded. No `force`
column or CLI.

### 6.1 Attestation authenticity (asymmetric)

- The reaper holds an **Ed25519 private signing key** (stored `0600` under its own directory and, where
  available, as an encrypted systemd credential). The backend, forwarder and desktop never have
  it. The backend holds only the **public key** and its `key_id`/fingerprint, pinned by an explicit
  operator step with an audit record (no unconfirmed trust-on-first-use). **No shared HMAC key
  exists** in this design.
- Each attestation is signed over: `installation_id`, `ledger_epoch`, `execution_id`, `state`,
  witness record per class, `attestation_seq`, ledger head hash, `key_id`, `issued_boot_id`.
- The backend updates `execution_cleanup_tasks` **only after** verifying the signature, the pinned
  key, a strictly increasing `attestation_seq` for the execution, and the epoch. A failure is
  audited and changes nothing. `verified` in the projection is final; a stale or replayed
  attestation never lowers it.
- **Rotation:** new key pair generated by the reaper; the reaper signs a rotation statement with the
  old key; the operator pins the new key; old public keys stay valid for verifying earlier
  attestations.
- **Loss/compromise:** reaper `degraded`, no new executions; existing `verified` rows unaffected;
  recovery is a new key and operator re-pin with a new `key_id`; after suspected compromise,
  attestations since the suspected date are reviewed forensically. The backend can never sign.
- **Dependency:** Ed25519 signing/verification requires the cryptography library decision
  (ADR-019 Q-S-1, Q-10): **pending explicit user approval; nothing added.**

## 7. Restart and crash-recovery scenarios

| # | Scenario | Outcome |
|---|---|---|
| 7.1 | Backend crash mid-execution | Liveness lapses (provisional 15 s); reaper stops/removes everything its ledger lists; on backend restart it reads signed attestations and reconciles; no new executions until reaper `ready` |
| 7.2 | Broker or backend crash between the intent ack and the Docker create | Ledger has `registered`, no objects; deadline or liveness lapse triggers reconcile; zero objects + runtime dir cleaned + credential witness (restart observed) => `verified` |
| 7.3 | Broker crash after the Docker create, before `intent_created` is recorded | Reaper finds object by label + intent; owned; removed |
| 7.4 | Reaper crash during removal | Restart: row non-verified; re-list; removal idempotent; `verified` only after re-check |
| 7.5 | Reaper crash during a state write | fsync'd transaction: old or new state, never partial |
| 7.6 | Both down, reboot | `CLOCK_BOOTTIME` resets: deadlines are stored with `boot_id`; a different boot id means elapsed; cleanup immediately at reaper start |
| 7.7 | Forwarder or daemon down during reaper start | Rows `pending: forwarder_unavailable / daemon_unreachable`; `degraded`; retry; backend refuses executions |
| 7.8 | Daemon replaced (new engine ID) | `daemon_mismatch`: rows stay `pending` until the original daemon returns or an operator resolves per manual procedure; no adoption (§10 cutover) |
| 7.9 | `reaper.db` replaced by an **older consistent** copy | The hash chain is valid, so the chain alone does **not** detect it. Detected by the external checkpoint rule (§8.1): backend's recorded checkpoint is higher => reaper refuses `ready`. Not detected if all stores are rolled back together (stated limit) |
| 7.10 | `reaper.db` corrupt or chain broken | Refuses to start (78); forensic recovery §10.2 |
| 7.11 | Clock jump | Only `CLOCK_BOOTTIME` for deadlines and leases |
| 7.12 | Backend and reaper disagree on latch | Union rule, §8 |
| 7.13 | Runtime directory replaced by symlink/bind mount | Detected by identity check; `ownership_unknown`; nothing followed or deleted |

## 8. Emergency-stop behaviour

```mermaid
sequenceDiagram
  participant UI as Desktop
  participant BE as Backend
  participant CB as Creation broker
  participant RP as Reaper
  participant FW as Forwarder
  participant DK as Rootless daemon
  UI->>BE: emergency stop
  BE->>BE: persist latch (stopping), reject claims
  BE->>RP: stop(generation, reason)
  RP->>RP: persist latch (stopping) BEFORE acting, reject new intents
  RP->>BE: ack (latch durable)
  par backend
    BE->>CB: stop_execution (best effort fast path; the reaper does not depend on it)
    CB->>DK: halt own labelled containers
  and reaper
    RP->>FW: GET /info (engine ID)
    FW->>DK: forward
    RP->>FW: kill + remove owned (full ID)
    RP->>RP: remove runtime dir entries (openat/unlinkat)
  end
  RP->>FW: re-list, inspect by ID (404?)
  RP-->>BE: signed attestation(stopped | stop_unconfirmed | stop_failed)
  BE->>BE: verify signature, adopt; show stopped only after attestation
  Note over BE,RP: "stopped" is never shown before confirmed termination (AGENTS.md)
```

- With the backend down, liveness loss triggers the same path; an operator stop is
  `cybersentinelctl reaper stop` (local; reaper account or root only).
- Union rule: either latch set => both ends behave latched. Reset needs both `stopped`; no override
  (ADR-016); a backend reset while the reaper latch is not `stopped` is refused.
- Invariant: the latch is durable **before** the first kill.

### 8.1 Ledger integrity versus rollback detection

- The hash chain detects in-place tampering, truncation and corruption of a database whose later
  rows are present. It does **not** detect restoration of an older, internally consistent database.
- **External checkpoints:** after each `verified`/`failed`/`ownership_unknown` change and at least
  every 5 minutes the reaper emits a signed checkpoint `(ledger_epoch, attestation_seq, head_hash)` to
  the backend (which keeps the highest accepted one in its own database and returns it at `hello`) and
  to the system journal. The reaper refuses `ready` if its own sequence is lower than the backend's.
- **Stated guarantee:** rollback of `reaper.db` alone is detected while the backend keeps newer
  checkpoints; journal records let an operator detect rollback of both. Rollback of `reaper.db`, the
  backend database **and** the journal together, or rewriting by someone controlling both accounts,
  is **not detectable**. No protection against rollback of every local store is claimed without an
  independent anchor (TPM2 NV counter or off-host record; Q-9, not required by this design).

## 9. Concurrency and locking

- **Single instance:** flock `/var/lib/cybersentinel-reaper/reaper.db.lock`; second instance exit 75.
- **Per-execution lease** (`cleanup_owner`, `lease_until_boot_ns`, `boot_id`) acquired in one
  `BEGIN IMMEDIATE` transaction; default 30 s, renewed while working; other triggers skip.
- **Idempotent destructive steps:** tolerate 404/409 and re-check by listing, not by trusting
  the response.
- **Duplicate intents:** same id + same content idempotent; same id + different content =
  `conflicting_intent`, audited, original kept, backend must not start.
- **Intent vs stop:** intent insertion and latch check share a transaction.
- **Liveness vs ledger:** the **registered-intent ledger is authoritative for which executions are
  active.** The backend liveness signal (`boot_generation`, counter; provisional 5 s interval, 15 s
  detection, subject to measurement and fault testing, Q-5) only tells the reaper the backend is
  alive. It carries no execution list that could add, remove or shrink the cleanup set;
  `execution_finished` is a request the reaper still verifies.
- **File classes:** one owner per class (§5.1): the reaper never deletes retained evidence; the
  backend never deletes reaper-owned runtime files.
- SQLite: WAL, `synchronous=FULL`, bounded `busy_timeout`, own directory only.

## 10. Failure handling, operator intervention, and cutover

| Condition | State | Operator action |
|---|---|---|
| Forwarder or daemon unreachable | pending | Restore it; reaper retries automatically |
| `daemon_mismatch` | pending | Confirm the intended daemon; MANUAL_RECOVERY triple rule on the original daemon; **no re-pointing** |
| Retry budget exhausted | failed | Read the reason in `cybersentinelctl reaper status`; fix; explicit `retry` (audited) |
| ownership_unknown | ownership_unknown | Inspect by hand: engine ID, label, ID in independent evidence; remove by full ID one at a time or record evidence; never prune |
| Runtime directory unexpected/replaced | ownership_unknown | Inspect by hand; preserve; never recursive delete |
| Signing key lost | degraded | New key, operator re-pin (ADR-017 §7) |
| Ledger corrupt, chain broken or checkpoint regressed | refuses to start (78) | Forensic recovery §10.2 |

CLI (new, local, read-mostly): `status`, `list`, `explain <execution_id>`, `retry <execution_id>`
(`failed -> pending` only), `stop`. No command marks `verified`, deletes rows, accepts unknown
ownership as owned, or imports a ledger as authority.

### 10.1 Cutover from the old rootful daemon (no override)

The new rootless daemon has a different engine ID. Old rows carry the rootful ID and must never be
silently re-owned. The preflight, run **by the operator with the old backend stopped**, against a
**read-only copy or online backup** of the source database (it never opens the live DB for write),
exits non-zero if **any** of these hold:

1. `execution_cleanup_tasks` has any row in `pending`, `failed`, or `ownership_unknown`.
2. Any execution is non-terminal.
3. The emergency-stop latch is set and not `stopped`.
4. Unresolved `unverified_work` exists.
5. Any row has NULL `daemon_id` and is not `verified`.
6. A read-only list on the **rootful** daemon (by the operator, not by any service) returns any object
   labelled `cybersentinel.execution_id` or `cybersentinel.env_id` not covered by a `verified` row.
7. Reaper, forwarder, creation broker, the runtime-account daemon (engine ID matching its pin) or the
   attestation unit is not `ready`.

No `--skip`, `--force`, config flag or environment variable continues past a failure. Remediation is
`MANUAL_RECOVERY.md` and a re-run. The documented alternative is a **fresh database** for a new
installation with the old one archived untouched; it does not carry history and is not a way around
a failed preflight on the same data. The cutover never copies the rootful `daemon_id` into the new
ledger, rewrites `daemon_id` or `runtime_kind`, re-labels rootful objects, grants any service the
rootful socket, or marks rows `verified` because "the daemon is gone".

### 10.2 Forensic recovery of a corrupt or suspect `reaper.db`

Manual and operator-led. Nothing here deletes a resource automatically.

1. **Stop and preserve originals.** Stop the reaper (backend then refuses executions). Record
   `sha256` and `stat` of `reaper.db`, `reaper.db-wal`, `reaper.db-shm` **without opening them in
   SQLite**. Copy the three files byte-for-byte to a write-protected evidence directory. Originals are
   never opened for write, repaired, vacuumed or checkpointed.
2. **Analyse a separate copy** (second copy of the evidence set): integrity check, hash-chain walk and
   sequence continuity, **read-only on the copy**.
3. **Export recoverable records** from the copy to flat files; every record tagged `recovered`,
   `unverified`, with origin.
4. **Compare with independent evidence:** a read-only daemon listing of all `cybersentinel.*`
   objects (engine ID, labels, full IDs); the backend's projection and highest accepted checkpoint;
   journal audit and checkpoint events; the runtime directory listing.
5. **Manual reconciliation** of every uncertain object or record using the MANUAL_RECOVERY triple rule
   against the *independent* evidence; removals are done by hand, one full ID at a time.
6. **Replacement ledger** only after reconciliation is signed off: `reaper init --replace` creates a
   new ledger with a new `ledger_epoch`, linked to the hash of the archived original; reconciled
   outcomes are imported as `evidence=manual_reconciliation`; unresolved items as
   `ownership_unknown`; the operator pins the new epoch in the backend (audited) so it is not
   mistaken for rollback.

**Recovered records never become deletion authority.** Imported records carry `authority=none`; the
reaper deletes only on a fresh, live evidence chain (ADR-017 §3) from an intent registered after
recovery. There is no switch that trusts a recovered ledger.

## 11. Audit and observability

- `ledger_events`: append-only, hash-chained: `seq, ts_wall, ts_boot, boot_id, execution_id, event,
  from_state, to_state, reason_code, evidence_ref, witness, engine_id, actor`. Projected to the
  backend audit service best-effort; signed checkpoints to the journal.
- Reason codes (closed set): `daemon_unreachable`, `forwarder_unavailable`, `daemon_mismatch`,
  `daemon_changed_during_cleanup`, `unregistered_object`, `label_conflict`, `duplicate_claim`,
  `conflicting_intent`, `heartbeat_lost`, `deadline_elapsed`, `retry_exhausted`, `ledger_integrity`,
  `checkpoint_regressed`, `runtime_dir_replaced`, `runtime_dir_unexpected_content`,
  `awaiting_credential_witness`, `attestation_verification_failed`, `latch_set`, `operator_retry`.
- Metrics (local, on the control socket, no network port): ledger counts per state, oldest
  non-verified age, liveness age, last reconcile duration, daemon identity status, forwarder
  status, latch state, key id.
- Logs: journald, structured; IDs and labels only, never environment, command lines, or secrets.
- UI (read-only, via the backend): reaper readiness, oldest non-verified age, latch state, whether a
  `verified` row is fully independent or backend-witnessed for credentials.

## 12. Required APIs and IPC

**Reaper control socket** `/run/cybersentinel-reaper/ctl.sock`: peer verified with `SO_PEERCRED`
(backend UID, rechecked per connection; `/proc/<pid>/exe` logged, not trusted). Framing:
length-prefixed JSON, max 64 KiB, strict schema, version field, request id, per-call deadline.

| Method | Direction | Purpose | Notes |
|---|---|---|---|
| `hello(boot_generation, schema_version, last_accepted_checkpoint)` | B→R | handshake; reaper reports `ready/degraded/latched` | version mismatch refuses; a checkpoint higher than the reaper's blocks `ready` |
| `register_intent(...)` | **Broker→R only** (backend refused) | durable intent; **signed ack** required before any create | rejected when latched, not ready, or conflicting; reply includes the reaper-created runtime directory grant |
| `intent_created(ids)` | Broker→R | records created object ids as evidence (not authority) | |
| `liveness(boot_generation, counter)` | B→R | liveness only | carries **no** execution list |
| `execution_finished(id)` | B→R | request normal cleanup | idempotent; reaper still verifies |
| `credentials_revoked(id)` | B→R | backend witness for credentials | stored as witness `backend` |
| `stop(generation, reason)` | B→R | set latch and run stop | idempotent |
| `status()` / `get_attestation(id)` | B→R | verdicts | Ed25519-signed |
| `attestation_stream` / `checkpoint` | R→B | pushed signed attestations and checkpoints | backend also polls on reconnect |

**Forwarder socket** (`reaper.sock`, reaper-owned `0600`): the allow-list of §1.1, `publish_snapshot`, and signed authorizations on destructive calls; no other methods. The backend has no path to it.

No method exists to delete, to override, to transfer, to pass a container ID or a path for deletion,
or to import a ledger as authority; the reaper selects objects itself from evidence.

**Creation broker socket** (`/run/cybersentinel-creator/api.sock`): the closed typed operation set of §15.2; no
Docker API passthrough.

Backend changes needed later: replace direct Docker use by a creation-broker client (§15.8), reaper-readiness
in the execution gate, liveness task, attestation verification and projection writer, checkpoint store,
transport sockets created in the reaper-delegated directory. The reaper's `ctl.sock` authorizes methods per
peer UID (backend vs broker). None are made now.

## 13. Threat model and abuse cases

| ID | Abuse | Mitigation |
|---|---|---|
| T1 | Tool container labels a victim resource to trick the reaper | Labels are claims; deletion needs registered intent + engine ID + installation id; forwarder pre-checks the installation label |
| T2 | Compromised backend registers intents or creates resources to influence the reaper | **The backend cannot register intents** (broker only) and has no daemon access; the broker sets labels itself; the reaper acts only on resources carrying our labels set by the broker within our label filter; unrelated objects are `ownership_unknown`/ignored |
| T3 | Compromised backend floods intents | Rate and count caps; size caps; ledger growth alerts |
| T4 | Backend tries to reopen `verified`, delete rows, or **forge an attestation** | No IPC method; reaper DB inaccessible; triggers; private key never reachable; asymmetric signature verified before projection update |
| T5 | Name collision (`cs-exec-<id>` made by attacker container) | Names never decide |
| T6 | Daemon swap/spoof | Engine ID check before and after every action |
| T7 | TOCTOU between inspect and remove | Remove by full ID; recheck labels immediately before; re-list after |
| T8 | Reaper as confused deputy | No raw socket; forwarder allow-list (no exec/create/start/volume/image/prune); installation-label pre-check |
| T9 | Ledger tampering | Separate account, `0600`; hash chain; signed attestations |
| T10 | Restore of older consistent `reaper.db` to hide pending work | External checkpoint at the backend and journal; limit stated in §8.1 |
| T11 | Clock manipulation | `CLOCK_BOOTTIME` + boot id |
| T12 | DoS: kill reaper or forwarder | systemd restart; visible `pending`/`degraded`; backend stops executions when the channel is lost (R-1 residual) |
| T13 | Operator uses prune/glob | Prohibited; no tooling provides it |
| T14 | Cutover imports rootful pending work | §10.1 preflight refusal, no adoption, no override |
| T15 | Information leak through logs/labels | No secrets in labels or logs; redaction tests |
| T16 | **Symlink/replacement/traversal in runtime directory** | Directory-relative `openat2` with `RESOLVE_*` flags; identity check; unexpected entries not deleted |
| T17 | Backend lies about credential revocation | Class marked backend-witnessed; channels independently removed (R-3) |
| T18 | Recovered ledger used as authority | `authority=none`; fresh evidence required (§10.2) |
| T19 | Reaper compromise abuses the forwarder socket | Only allow-listed read/kill/remove of labelled objects; peer UID check; no create/start |
| T20 | Compromised backend connects to the forwarder or passes its peer check | Forwarder has its **own UID**; reaper-owned `0600` socket, no ACL for the backend; a shared-UID forwarder is rejected because it would pass `SO_PEERCRED` |
| T21 | Compromised backend submits kill/delete through the forwarder or supplies arbitrary ids | Cannot connect; every destructive call needs a reaper-signed authorization bound to one object, action and execution, plus forwarder-side label/snapshot/engine-ID validation |
| T22 | Replay or forge a reaper request or snapshot | Private key reachable only by the reaper UID; nonce cache, ≤ 30 s expiry, 30 s post-restart hold-off, snapshot `seq`/epoch regression check |
| T23 | Backend ptraces, signals, replaces or reconfigures the forwarder or reaper | Different UIDs, no capabilities, root-owned files, hardening; demonstrated in WP-5 |
| T24 | Forwarder used as a general deletion proxy | Allow-list plus authorization plus ownership validation; labelled, active-execution objects only |
| T25 | Rejected requests leak secrets in logs | Closed reason codes; path templates; no bodies, headers, signatures or tokens; canary-secret scan |
| T26 | Compromised backend falsifies daemon state (fake daemon, ptrace of dockerd, ACL revocation) | **Mitigated in design by Option B:** the backend is not the daemon owner, has no write access to the socket directory, no ptrace of the daemon (different UID), and cannot change ACLs; clients check the server UID and pinned engine ID. **Unproven until WP-0S/WP-5** |
| T27 | Compromised backend asks the creation broker for a privileged, host-mounted, networked or unapproved container | Typed operations only; policy-fixed security options, approved-image manifest, network none, mounts from logical handles, caps; refused and audited |
| T28 | Compromised backend uses the broker as a general Docker proxy | No passthrough; closed operation set; no exec/attach/remove/prune/volume/raw path; the broker constructs every Docker call |
| T29 | Backend creates a resource the reaper does not know | The broker registers intent first and refuses without a signed ack; no other account can reach the daemon |
| T30 | Compromised creation broker | Holds the whole daemon socket (R-5): small typed parser, own account, fuzzing in WP-3B, cannot sign attestations or authorizations, cannot touch the reaper ledger or the backend DB; the reaper's destructive authorization protects only against the backend, not the broker |
| T31 | Container escape into the daemon-owner account | Not prevented here (R-6); ADR-018 confinement; `daemon_reported` evidence may be falsified; kernel corroboration (Q-13) is partial |
| T32 | Daemon impersonation or socket replacement | Socket directory owned by the runtime account; server-UID and engine-ID pin checks by broker and forwarder |

Residual risks (R-1 to R-7) are in ADR-017.

## 14. Test strategy and measurable acceptance criteria

Tests run through `scripts/run_tests.sh`. Unit/integration tests use a **fake Docker API server on a
temporary Unix socket**, a fake forwarder client, and temporary directories and `reaper.db`; they must
never reach a real Docker socket or the three protected databases.
`CYBERSENTINEL_TEST_NO_DOCKER=1` is set; real-daemon tests live in a separate, explicitly opted-in
suite that runs only on the disposable host.

| Area | Test | Pass criterion |
|---|---|---|
| Classification | table-driven `classify()` (§4) | every combination of {engine match, label registered, install id, runtime kind, duplicate claim, name-only} yields the specified action; name-only never yields a delete call |
| Never-by-name | objects named `cs-exec-<id>` with wrong/missing labels | zero kill/remove calls recorded |
| Forwarder allow-list | every non-listed method/path/query/body, over-size request and response, name-addressed destructive call, `v=1`, upgrade header, request smuggling variants | each rejected `403`, none reach the fake daemon; a fuzz corpus (≥ 2000 seeded cases) produces 0 forwarded non-allow-listed requests |
| Forwarder peer check | wrong UID on the reaper socket | refused, audited `peer_uid_denied` |
| Forwarder authorization | missing, forged, wrong-key, expired, replayed, wrong-object, wrong-action, wrong-execution, wrong-daemon authorization; snapshot missing, expired, regressed `seq`, wrong epoch, wrong key | every case rejected with its reason code; zero destructive calls reach the fake daemon |
| Forwarder ownership validation | target lacks/forges installation label; execution id not in snapshot; label differs from authorization; kind mismatch; engine ID differs | refused (`installation_label_missing`, `execution_not_active`, `auth_object_mismatch`, `kind_mismatch`, `engine_id_mismatch`) |
| Forwarder restart hold-off | captured authorization replayed after forwarder restart | refused during the 30 s hold-off and after expiry |
| Rejection audit | inject canary secrets into headers/bodies/paths of rejected requests | records contain reason code, path template, id; scanner finds **0** canary bytes in logs or the reject file |
| Verified final | every transition from `verified`, incl. SQL | all rejected (trigger), 0 rows changed |
| Intent-before-create | broker stub without a valid signed ack | no create attempted; the backend itself cannot register an intent |
| Liveness vs ledger | backend omits/sends false liveness data; reports an execution as finished | cleanup set unchanged; cleanup still runs for every ledger intent |
| Liveness watchdog | stop liveness | cleanup begins within the provisional bound; measured and recorded for Q-5 |
| Deadline | boot-time deadline elapsed; wall clock changed | cleanup triggered; wall clock irrelevant |
| Emergency stop | kill reaper mid-stop, restart | latch still set; stop completes; `stopped` only after independent re-check |
| Divergent latches | each of 4 combinations | set wins; reset refused until both `stopped` |
| Duplicate/concurrent | 50 concurrent triggers for one execution | exactly one active lease; ≤ 1 remove call per object |
| Daemon/forwarder unavailable or changed | 503 / different engine id | `pending` with correct reason; no destructive call |
| Malformed/stale/conflicting | corrupt rows, NULL daemon_id, future timestamps, duplicate claims | `ownership_unknown`, no destructive call, audit event |
| **Runtime directory ownership** | create/cleanup lifecycle; backend delegated access limited to its directory | backend cannot write to `runtime/`, siblings, or reaper state |
| **Symlink/traversal/replacement** | symlink in place of entry or directory, bind-mount-like `st_dev` change, `..`/NUL names, directory swapped between checks | nothing outside the directory is touched; `ownership_unknown`; **0 retained-evidence files deleted** (sentinel files in a retained directory remain) |
| **Independent file verification** | runtime socket still bound / file reappears | not `verified`; `pending` |
| **Credential witness** | backend never answers; backend restarted | `awaiting_credential_witness` then `verified` with witness `backend`/`restart_observed`; marked not independent |
| **Asymmetric attestation** | forged, wrong key, wrong `key_id`, replayed, sequence regressed, wrong epoch | backend rejects, projection unchanged, audit event; a test asserts the backend process has no access to the private key and no HMAC secret exists |
| **Key lifecycle** | rotation with old-key statement; key loss; re-pin | old attestations verify; new executions refused while degraded; no backend signing path |
| **Ledger integrity** | broken chain, truncated, restored older copy with the backend holding a newer checkpoint | start refused (78) / `ready` refused respectively; **test also documents the case where both are rolled back and asserts it is *not* claimed to be detected** |
| **Forensic recovery** | procedure on a corrupt fixture | originals byte-identical (hash) before and after; analysis only on the copy; recovered records have `authority=none`; no kill/remove issued from recovered data; replacement ledger new epoch accepted only after operator pin |
| Cutover preflight | fixture DBs with each of the 7 failure conditions | exit non-zero for each; exit zero only for a fully verified fixture; no flag changes the result |
| IPC | wrong UID, oversize, bad schema, version skew | refused, audited |
| Redaction | secrets in labels/logs fixtures | none appear |
| Backend independence | static check: reaper package imports nothing from backend runtime | CI check passes |
| **Trust separation on the real host (WP-5, disposable host only)** | with test processes running as `cybersentinel` (backend), `cybersentinel-creator`, `cybersentinel-forwarder`, `cybersentinel-reaper`, `cybersentinel-runtime` and an unrelated UID | (1) the backend UID cannot `connect()` to the daemon socket, `reaper.sock` or any forwarder socket; the unrelated UID is refused everywhere; (2) the backend cannot `kill`, `ptrace`, read `/proc/<pid>/{mem,environ}`, or write the files, config, pinned keys, private key or snapshot cache of the broker, forwarder, reaper or daemon; (3) the backend cannot create, unlink or rebind anything in the daemon socket directory and cannot change ACLs on the daemon socket; (4) the reaper `ctl.sock` refuses `register_intent` from the backend UID and accepts it from the broker UID; (5) a forwarder request with the reaper UID but no signature is refused; descriptor-passing or replay by the backend yields no valid authorization; (6) the rootful socket is unreachable from all five accounts; (7) the forwarder keeps serving authorized cleanup and the reaper keeps running while the backend is stopped, crashed or hung; (8) revoking an ACL as a **non-owner** is impossible, and removing it as the owner is visible as `pending`; (9) every rejection is audited and a log scan finds no canary secrets |
| **Creation broker contract (host-free, WP-3B)** | typed-schema fuzz (≥ 2000 seeded cases); every operation outside the closed set; each invariant violation: privileged, extra capability, device, host PID/net/IPC, host path mount, unapproved image digest, network other than none/approved internal, over-limit resources or concurrency, secret-like env values, caller-supplied labels, expired or over-cap authorization, stop latch set, reaper not ready, missing/forged/regressed ack | each rejected with its reason code; **0** requests reach the fake daemon unless every invariant holds and a valid signed ack was received; labels on every created object are broker-set; audit contains no env values or secrets |
| **Creation order (WP-3B)** | broker crash before/after the ack, ack lost, reaper refuses, daemon unavailable, engine ID mismatch | no Docker create without a durable intent; partial creations are `registered` and cleaned by the reaper |
| **Backend independence of the daemon (WP-5)** | attempt as the backend UID: direct Docker CLI, delete a labelled container, fake daemon at the old socket path | all fail; this **replaces** the earlier B-1 characterization test (the backend can no longer do these) |
| **Option B feasibility (WP-0S, disposable host)** | rootless daemon under `cybersentinel-runtime` with linger, subuid/subgid, AppArmor state; ACL grants to creator and forwarder surviving daemon restart; per-execution UDS connection from a container (UID 65532) to a backend-hosted socket across four UIDs; output extraction from subordinate-UID files; daemon restart and live-restore behaviour | each recorded pass/fail with evidence; any failure amends the ADRs and goes back to the user; no group, shared-UID or world-readable workaround is used |
| Real daemon (disposable host only) | forwarder qualified against the real service-account rootless daemon; backend killed mid-execution; look-alike container | owned objects removed within a measured bound; look-alike survives; every non-allow-listed request refused by the real forwarder |

Quantified acceptance: all rows pass; no protected database changed (stat + hash before/after);
`mypy`/`ruff` clean; branch-complete coverage of `classify()` and the forwarder request filter;
zero `ownership_unknown` objects deleted and zero `verified` reopenings in the fault-injection suite
(≥ 500 randomized runs, fixed seed); zero retained-evidence files deleted by any cleanup test.

## 15. Separate daemon ownership and the creation broker (Q-12 decision: Option B)

**Decision (user, recorded 2026-12-21):** the rootless Docker daemon runs under a dedicated
daemon-owner account separate from the backend, the reaper and the forwarder. The backend has no direct
access to the daemon socket and no authority over daemon resources except through an approved
**creation broker**. This section is the required pre-implementation architecture analysis. It is a
**target architecture, not a proven one**: feasibility with rootless Docker, systemd and UID/GID
mapping is **unverified** (15.10) and is gated by a disposable-host feasibility spike (roadmap WP-0S).
It resolves blocker B-1 *in design*; B-1 is not closed until WP-0S and WP-5 pass.

Naming: the **creation broker** (this section) is unrelated to the **LLM broker** of ADR-009
(backend-owned, issues execution-scoped model tokens). They are separate components.

### 15.1 Account and socket ownership matrix

**Accounts** (all `nologin`, no `docker`/`sudo`/`adm`/`lxd` membership, no shared groups):

| Account | Purpose | Processes it owns | Has subuid/subgid range | Linger |
|---|---|---|---|---|
| `cybersentinel` | backend | backend (`app.serve`), LLM broker, egress/transport servers, desktop-facing API; owns `cybersentinel.db`, workspace, retained evidence, reports, outputs | **no** (moves to the runtime account) | no |
| `cybersentinel-runtime` | **daemon owner** | rootless `dockerd`, containerd, runc, rootlesskit, network helper; owns the daemon socket and data-root | **yes** (disjoint range) | **yes** |
| `cybersentinel-creator` | creation broker | creation broker service | no | no |
| `cybersentinel-forwarder` | cleanup forwarder | forwarder service | no | no |
| `cybersentinel-reaper` | reaper | reaper service, `reaper.db`, signing key, runtime directories | no | no |

Five service accounts plus the desktop user. The broker is placed in its **own** account because it
parses backend-supplied input; if it ran as the daemon owner, a parser flaw would hand a compromised
backend the daemon (the original B-1). If WP-0S shows that a required user-namespace operation can only
be done as the daemon owner, the fallback is a *separate tiny helper* in the owner account; running the
whole broker as the owner is a **last resort** needing an ADR amendment (Q-19).

**Unix sockets** (who can connect; ownership is the node's owner):

| Socket | Node owner | Mode/ACL | Can connect | Cannot connect |
|---|---|---|---|---|
| `/run/cybersentinel/api.sock` (desktop API, systemd socket-activated) | `<desktop user>` | `0600` | desktop user (to the backend) | all service accounts |
| `/run/cybersentinel-creator/api.sock` (creation broker) | `cybersentinel-creator` | `0600` + `u:cybersentinel:rw` | **backend only** | runtime, forwarder, reaper, desktop, others |
| `/run/cybersentinel-reaper/ctl.sock` (reaper control) | `cybersentinel-reaper` | `0600` + `u:cybersentinel:rw` + `u:cybersentinel-creator:rw` | backend (liveness, stop, status), **creation broker (intents)**; the reaper authorizes methods **per peer UID** | runtime, forwarder, others |
| `/run/cybersentinel-forwarder/reaper.sock` (forwarder) | `cybersentinel-reaper` | `0600` | **reaper only** | backend, broker, runtime, others |
| daemon socket (`docker.sock`, in a directory owned by `cybersentinel-runtime`) | `cybersentinel-runtime` | `0600` + `u:cybersentinel-creator:rw` + `u:cybersentinel-forwarder:rw`, parent directory `--x` for the same two | **creation broker, forwarder** (and the owner) | **backend, reaper**, desktop, others |
| per-execution transport sockets (broker/egress UDS) | see 15.4 | delegated per execution (Q-15) | backend (server side), the container's mapped UID | other executions |
| rootful Docker socket | root/docker | unchanged | none of the five service accounts | all five |

Every ACL grant is a **candidate** to be qualified; none is assumed. No group membership and no
broadly readable socket is used anywhere.

**Process ownership and what each may reach:**

| Process | Account | Daemon socket | Backend DB | Reaper ledger/key | Retained evidence |
|---|---|---|---|---|---|
| Backend | `cybersentinel` | **no** | yes (own) | no | yes (own) |
| Creation broker | `cybersentinel-creator` | yes (full socket; typed API only by construction) | no | no | writes outputs only into its delegated location |
| Forwarder | `cybersentinel-forwarder` | yes (allow-listed use) | no | public key only | no |
| Reaper | `cybersentinel-reaper` | **no** (via forwarder) | no | yes (own) | **no** |
| Rootless daemon + children | `cybersentinel-runtime` | owner | no | no | no |

### 15.2 How the creation broker authenticates and authorizes requests

**It is not a Docker API proxy.** The backend never sends Docker API requests, JSON bodies, flags or
container configuration. It sends **typed, versioned requests** and the broker itself builds every
Docker call from fixed policy templates. There is no pass-through and no generic "call Docker" method.

**Authentication of the caller:** `SO_PEERCRED` UID must equal `cybersentinel`; the socket node is
`0600` with a single ACL for that UID. The backend client checks the **server** UID equals
`cybersentinel-creator` (and the directory is not backend-writable), so a squatting process cannot
answer. A UID proves *a backend-account process*, not *which backend code path*; so authorization below
never rests on identity alone.

**Allowed operations** (closed set; all else rejected and audited):

| Operation | Effect | Notes |
|---|---|---|
| `hello` | version, readiness, reaper/daemon/AppArmor state | |
| `build_image(spec)` | build in a disposable, confined build step from a backend-prepared, size-bounded context | fixed options: no network by default, no cache sharing, no secrets/ssh, memory/time caps, mandatory labels; result recorded in the broker's **approved-image manifest** by digest; subject to ADR-018 build gate |
| `prepare_execution(auth, spec)` | register intent with the reaper, then create the network (if approved), container(s), sidecars **without starting them**, run the ADR-018 create-inspect gate | returns opaque handles |
| `start_execution(execution_id)` | start after the confinement canary passes | refused if the reaper latch is set or the intent is not live |
| `stop_execution(execution_id, reason)` | halt the execution's own labelled containers | stop only; no removal |
| `execution_status(execution_id)` | bounded state, exit code, resource summary | own labelled objects only |
| `collect_output(execution_id, limits)` | bounded stdout/stderr and declared artifacts to the backend's delegated location | fd-relative, regular files only, no symlinks, size/count caps |

**Not provided, by design:** exec, attach, arbitrary create/start, volume operations, prune, **remove
of containers and networks (reaper-only, via the forwarder)**, image deletion, events, any raw Docker
path, any host mount chosen by the caller.

**Authorization of each request.** The broker fails closed unless all of the following hold:

1. **Schema:** strict typed validation, size and count limits, unknown fields rejected.
2. **Execution authorization record** supplied by the backend: `{execution_id, assessment_id,
   engagement_id, policy_snapshot_id and hash, authorization_expiry (boot-bound deadline), tool_id,
   image digest, resource limits, network mode, mounts as logical handles, argv and allow-listed
   environment, backend boot generation}`. It is validated for **consistency and bounds**: ids
   well-formed and unique, expiry in the future and not beyond a **root-configured maximum**,
   deadline ≤ the configured cap, the stop latch (from the reaper) not set.
3. **Independent invariants the broker owns** (root-owned configuration, not backend-writable):
   - the image digest is in the **approved-image manifest** (built by the broker, or imported under
     the same rules); unknown images are refused;
   - fixed security options: user `65532:65532`, `--cap-drop=ALL`, `no-new-privileges`, read-only
     rootfs, private IPC, no host PID/network/IPC, **no `--privileged`**, no device, no extra
     capability, the ADR-018 AppArmor profile from the closed registry, seccomp not unconfined;
   - **network is `none`** (or an approved internal network the broker creates itself); the container
     reaches the outside only through the per-execution UDS endpoints served by the backend's egress
     proxy;
   - resource limits within root-configured per-execution and global caps; a cap on **concurrent
     executions and total resources**;
   - mounts only from logical handles the broker resolves under root-configured roots (reaper-owned
     runtime directory, broker-staged inputs, the output location); never a caller-supplied host path;
   - environment names and values pass an allow-list and a **secret-pattern denial**;
   - **labels are set by the broker**, never taken from the caller: `cybersentinel.installation_id`,
     `cybersentinel.execution_id`, `cybersentinel.owner=creation-broker`,
     `cybersentinel.runtime_kind`, `cybersentinel.resource_kind`, `cybersentinel.broker_request_id`.
4. **Reaper registration:** the intent is registered **by the broker** (see 15.3). No ack, no creation.

**What the broker can and cannot verify.** It verifies *bounds, consistency and invariants*. It
**cannot** verify that the engagement authorization is *true*: the engagement, scope and ROE decision
remains the backend's deterministic policy (ADR-016, AGENTS.md) and the backend can be compromised. What
a compromised backend can still obtain is therefore bounded to: an approved image, in a fully
confined container, with no network except the proxy endpoint, within resource and concurrency caps,
**registered with the reaper**. It cannot obtain a privileged or host-mounted container, an unapproved
image, a direct network, an arbitrary Docker call, or an unregistered resource. Scope enforcement against
real targets remains in the egress proxy and policy engine (backend domain): a compromised backend can
widen that scope, which is the existing boundary of ADR-016, not something the broker can replace
(residual R-7).

**Audit:** each request and outcome is a structured record: time (wall, boot), request id, operation,
peer UID, `execution_id`, decision and reason code from a closed set (`peer_uid_denied`, `schema_invalid`,
`op_not_allowed`, `auth_expired`, `latch_set`, `reaper_not_ready`, `intent_rejected`,
`image_not_approved`, `policy_violation`, `limit_exceeded`, `mount_not_allowed`, `env_denied`,
`daemon_unavailable`, `daemon_mismatch`, `confinement_unverified`, `internal_error`, `ok`). Never
logged: environment values, argv beyond a bounded length-and-hash, secrets, request bodies verbatim.

**Cryptography:** the broker verifies the **reaper's Ed25519-signed ack** for each registration and
reaper readiness/latch statements; it holds only the reaper's **public** key. There is **no unsigned
fallback**: if the cryptography dependency (Q-10, pending approval) is unavailable, the creation path
is not built until a **separate security review** approves an alternative. The preferred mechanisms
stay Ed25519 for authorization and attestation and AES-256-GCM for secret storage.

### 15.3 Registering the resource intent before any Docker operation

```mermaid
sequenceDiagram
  participant BE as Backend (cybersentinel)
  participant CB as Creation broker (creator)
  participant RP as Reaper
  participant DK as Rootless daemon (runtime)
  BE->>CB: prepare_execution(auth, spec)
  CB->>CB: validate schema, invariants, caps
  CB->>DK: GET /info (via its own socket access): engine ID, security options
  CB->>RP: register_intent(execution_id, installation_id, daemon_id, runtime_kind, deadline, expected objects)
  RP->>RP: commit (fsync); latch clear? ready?
  RP-->>CB: signed ack (or refusal)
  Note over CB: no signed ack => no Docker create (fail closed)
  CB->>DK: create network/container(s) with broker-set labels (not started)
  CB->>DK: inspect: AppArmor, security options match policy
  CB-->>BE: handles (prepared)
  BE->>CB: start_execution
  CB->>DK: start; canary gate (ADR-018)
  CB->>RP: intent_created(ids) (evidence, not authority)
  CB-->>BE: running / refused
```

- `register_intent` is callable **only by the creation broker's UID** (reaper's per-UID method
  authorization); the **backend cannot register or edit intents**. The reaper's ledger therefore
  records what the broker actually created, not what the backend claimed.
- The runtime-directory delegation (ADR-017 §5) is requested in the same step.
- A creation failure after the ack leaves a `registered` intent with no or partial objects, which the
  reaper cleans up by its normal rules.
- Labels are applied at creation by the broker; the reaper's ownership proof (ADR-017 §3) is unchanged.

### 15.4 Independent verification by the reaper of resource ownership

The reaper's ownership proof is unchanged (engine ID, registered execution label, installation id,
owner label, full-ID deletion), and its **independence from the backend is now real**: the backend has
no daemon access and cannot register intents, replace the daemon, or sign attestations. The evidence class
`daemon_reported` remains for containers and networks, because the daemon is the only complete witness,
and its trust domain is now the **runtime account**, separate from the backend and the broker. It is
independent of a compromised backend and of a compromised creation broker (which can only act through
the daemon API, cannot unlink or rebind the socket or `ptrace` the daemon). It is **not** independent
of a compromise of the daemon-owner account (for example a container escape that lands in the runtime
account's subordinate-UID range or as the account itself): residual **R-6**. Kernel corroboration
(Q-13) now has meaning because the subordinate-UID range belongs only to the runtime account:
processes with a real UID in that range, or in the execution's cgroup, are observable by the reaper from
`/proc` without asking the daemon; this is **partial** and must be measured before it is relied on.
Reaper-owned runtime directories and sockets remain verified from facts the reaper observes itself.

### 15.5 Daemon startup, restart and recovery without backend control

- The daemon is the runtime account's rootless user service under that account's lingering user manager
  (`user@<RUID>.service`), `Restart=always`. The backend, broker, forwarder and reaper have **no
  authority** to start, stop, restart or reconfigure it (no `systemctl --user` for another UID, no sudo,
  no group); only root and the runtime account can.
- Ordering: `user@RUID` → daemon ready → AppArmor attestation → forwarder and creation broker →
  reaper → backend (`After=` only; no `Requires=` from the backend; the backend unit **no longer depends
  on `user@UID`**).
- The daemon's engine ID persists in its data-root and is **pinned** at provisioning in a root-owned
  record. The broker and forwarder compare it on every start and request; a different ID (data-root
  loss, replacement) is `daemon_mismatch`: **no executions, no adoption, operator action**; the pin is
  never silently updated.
- Daemon restart: containers stop with it unless live-restore is configured (Q-20, to be decided by the
  spike). Either way the reaper reconciles at its next pass; the broker refuses creation until the daemon
  is attested and identity-matched; the backend sees `execution_status` fail and marks the execution
  failed using the reaper's verdict, never by assuming cleanup.
- Broker and forwarder are independently restartable with no state that must survive a restart, other
  than the reaper's ledger and the approved-image manifest.

### 15.6 Preventing socket replacement, daemon impersonation and unauthorized creation

| Threat | Control |
|---|---|
| Replace/rebind the daemon socket | The socket lives in a directory **owned by the runtime account**; no other account has write access to that directory. The backend cannot unlink or bind there. |
| Impersonate the daemon | Broker and forwarder check, on every connection, `SO_PEERCRED` of the **server** end: its UID equals `cybersentinel-runtime` (a meaningful check now, because the backend no longer shares that UID), and the engine ID equals the pinned one. |
| Replace the broker or forwarder socket | Their directories are owned by their own accounts; clients verify the server UID. |
| Unauthorized creation by the backend | No path to the daemon; the broker accepts only the typed operations with policy-fixed options; every creation requires a reaper ack. |
| Unauthorized creation by a bypass of the broker | No account other than broker, forwarder and the owner can open the daemon socket; the forwarder cannot create or start (allow-list). |
| Unreaped resources | Labels set by the broker, intent registered first, reaper orphan sweep. |
| Tool escape into the runtime account | Not prevented by this design; mitigated by ADR-018 and rootless confinement; recorded as R-6. |

### 15.7 Failure of each service

| Failure | Existing executions | Cleanup | New executions |
|---|---|---|---|
| Backend down | keep running until the reaper's liveness rule (provisional 15 s) stops them | reaper (via forwarder) continues | refused (no caller) |
| Creation broker down | running containers unaffected; no new start/stop/status/output via the broker; the backend's **stop request cannot reach the daemon** | reaper still removes by deadline, liveness loss or its own stop; **emergency stop is also issued to the reaper directly**, so stop does not depend on the broker | refused |
| Forwarder down | unaffected | reaper `pending: forwarder_unavailable`, `degraded` | refused until ready |
| Reaper down | unaffected | none until restart; backend and broker stop creating and the backend halts executions via the broker | refused (no intent ack) |
| Daemon down | executions die with it unless live-restore (Q-20) | reaper reconciles after the daemon returns; `pending` meanwhile | refused |
| Runtime account / user manager down | as daemon down | as above | refused |
| Broker compromised | it holds the whole daemon socket: it can act on the daemon beyond its typed API | the reaper's authorization boundary protects only against the **backend**, not against the broker or the daemon owner (R-5) | |
| Two or more fail | the reaper has no dependency on the backend or the broker and reconciles first on boot | | |

### 15.8 Retained and changed design elements

**Retained unchanged:** independent reaper account and ledger; dedicated forwarder account and its
reaper-only, reaper-signed-authorization destructive boundary; Ed25519 attestations and checkpoints;
reaper-owned runtime directories; separate backend database and reaper ledger; verified-final;
no-override and no-unsafe-fallback rules; cutover refusal; per-class witnesses with the independence
statements adjusted in 15.4.

**Changed:** the backend loses direct daemon access and the ability to register intents; the creation
broker performs create/start/stop/inspect/collect/build and the ADR-018 create-inspect-canary gate; the
backend's `DockerCleanupVerifier`-style direct daemon cleanup becomes a **projection of reaper
attestations**; the subordinate-ID ranges and the user-namespace operations (ID-map reading, UDS
ownership) move to the runtime account and the broker; the backend unit's dependency on
`user@<its UID>.service` is dropped.

**Backend code affected (no change made now):** the direct Docker CLI/socket users in the runtime and
environment paths (endpoint verification, execution runtime, image builder, network and sidecar
runtime, rootless UDS chown helper, the in-backend cleanup verifier). They are replaced by a creation
broker client; this is a substantial change planned in WP-4 and qualified in WP-5.

### 15.9 Host-level prerequisites (not present, not configured)

- Accounts (five) with disjoint ID ranges; **`subuid`/`subgid` ranges for `cybersentinel-runtime`
  only**, `newuidmap`/`newgidmap` installed and permitted; user namespaces enabled.
- Linger for the runtime account; a working user manager and `XDG_RUNTIME_DIR` for it; cgroup v2 with
  controller delegation to the user service if resource limits are to be enforced.
- Rootless `dockerd` prerequisites on that account (rootlesskit, network helper such as slirp4netns or
  pasta, `fuse-overlayfs` or native overlay, `iptables`/`nft` as needed), AppArmor and
  `apparmor_restrict_unprivileged_userns` behaviour for that account's daemon (ADR-018 Q-AA-2).
- Socket directories with the ownership and ACLs of 15.1; POSIX ACL support on the filesystems used;
  tmpfiles entries; systemd units for the five services with the hardening in 15.1.
- Approved-image manifest location and AppArmor profiles installed by root (ADR-018).
- None of this is installed, created or configured by this document.

### 15.10 Feasibility concerns (not assumed away)

| ID | Concern | Why it is hard | Resolved by |
|---|---|---|---|
| F-1 | A rootless daemon under a dedicated lingering account with correct subuid/subgid, cgroups, networking and AppArmor | Many host prerequisites; AppArmor's unprivileged-userns restriction may block rootlesskit; distro-specific | WP-0S |
| F-2 | **Granting two other accounts access to the daemon socket without groups** (ACL set by the owner's unit) | Socket node is created by the daemon; ACL persistence across restarts; `/run/user/<UID>` is created by logind with mode `0700` | WP-0S, Q-14 |
| F-3 | **Per-execution UDS transport across four UIDs** (backend listens; reaper-owned directory; daemon bind-mounts; container UID 65532 maps to a subordinate UID that must be able to connect) | Kernel permission checks use the host UID of the container user; traverse and connect permissions must exist for it; `RootlessUdsChowner` relied on `nsenter` into the daemon's user namespace as the same UID, which a different UID cannot do | WP-0S, Q-15, Q-19 |
| F-4 | **Output and evidence extraction** from containers whose files belong to subordinate UIDs the backend cannot read | The broker must copy out untrusted content safely (no symlinks/special files, bounded) | WP-0S, Q-16 |
| F-5 | **Inputs and source-code mounts** (AGENTS: read-only) from backend-owned workspaces | The daemon owner cannot read backend files; path-based bind mounts are TOCTOU-prone; broker-side staged copies cost size and time | Q-17 |
| F-6 | **Builds through the broker** from untrusted contexts, with confinement per ADR-018 and a trustworthy approved-image manifest | Large surface; BuildKit confinement unproven; image lifecycle/GC | Q-18, WP-7 |
| F-7 | Whether live-restore and daemon restart semantics are acceptable | Affects stop/cleanup behaviour | Q-20 |
| F-8 | Broker as a high-privilege parser | Holds the whole daemon socket (R-5) | design review, fuzzing in WP-3B |
| F-9 | Operational complexity: five accounts, five units, four sockets with ACLs | More to install, test, back up, recover | WP-8, WP-9 |

**Feasibility verdict: not established.** Option B is the target; it must not be built beyond host-free
protocol work until the WP-0S spike shows F-1 to F-4 are achievable with the real rootless Docker, systemd
and ID mapping on the target kernel. If a concern proves infeasible, the relevant ADR is amended and the
decision revisited with the user; **no group, shared-UID, world-readable or "temporary" fallback is
adopted.**

### 15.11 Reconciliation of R-1 and B-1

- **R-1** (same-UID forwarder) remains resolved by the dedicated forwarder UID.
- **B-1** (backend owns the daemon) is **resolved in design** by this decision; it is **not closed**
  until the WP-0S spike and WP-5 trust-separation tests pass. Until then no document may claim
  protection from a malicious backend.
- **New residual risks:** **R-5** the creation broker holds the whole daemon socket and parses backend
  input; **R-6** compromise of the daemon-owner account (container escape) falsifies `daemon_reported`
  evidence; **R-7** authorization truth is the backend's, bounded but not verified by the broker.

## Open design questions

| ID | Question | Status | Work package |
|---|---|---|---|
| Q-1 | Reaper access to the daemon | **Closed in design, not proven:** restricted forwarder in its **own UID** (ADR-017 §2); the shared-UID placement is rejected; qualification is mandatory | WP-3 build, WP-5 qualify |
| Q-2 | File ownership | **Closed:** reaper-owned ephemeral runtime dirs (§4.1) | WP-3, WP-4 |
| Q-3 | Ledger-corruption recovery | **Closed:** forensic procedure (§10.2) | WP-3 tooling, WP-8 drill |
| Q-4 | Proxy vs in-process allow-list | **Closed:** forwarder | n/a |
| Q-5 | Liveness, deadline, recovery constants | Open (provisional 5 s/15 s/120 s) | WP-5 |
| Q-6 | `reaper.sock` mechanism (system socket unit with `SocketUser=cybersentinel-reaper`, forwarder in its own UID) works with the hardening in use | Open, **gate** | WP-5 |
| Q-7 | Runtime-directory delegation (ACL vs `SCM_RIGHTS`), bind-mount, UID mapping with `RootlessUdsChowner` under `NoNewPrivileges` | Open | WP-3 design, WP-5 qualify |
| Q-8 | Same-UID forwarder tamper/kill | **Closed by redesign:** dedicated forwarder UID; demonstrated in WP-5 | WP-5 |
| **Q-12** | **B-1: daemon owner.** | **DECIDED 2026-12-21: Option B** (separate daemon-owner account `cybersentinel-runtime` plus creation broker). Closes B-1 *in design*; feasibility unproven | WP-0S, WP-5 |
| Q-15 | Per-execution UDS transport across backend, reaper-owned directory, runtime account and the container's mapped UID (permissions, ACLs, bind mount) | Open, **gate** | WP-0S |
| Q-16 | Output and evidence extraction from subordinate-UID files via the broker | Open | WP-0S, WP-3B |
| Q-17 | Inputs and read-only source mounts (staging vs path mount; TOCTOU) | Open | WP-3B, WP-4 |
| Q-18 | Builds through the broker; approved-image manifest ownership; image lifecycle and GC | Open | WP-3B, WP-7 |
| Q-19 | Broker account placement and user-namespace operations (`nsenter`, ID-map reads) that need the daemon-owner UID; owner-side helper vs broker as owner (last resort) | Open | WP-0S |
| Q-20 | Daemon restart semantics and live-restore | Open | WP-0S, WP-5 |
| Q-21 | Root-configured caps and the approved-image manifest bootstrap | Open | WP-3B |
| Q-13 | Kernel-level corroboration of container/network cleanup independent of the daemon | Open | WP-5 |
| Q-14 | Daemon-socket ACL grants (to creator and forwarder) set by the daemon owner work and survive restarts | Open, **gate** | WP-0S |
| Q-9 | External trust anchor for rollback detection | Open (not required) | WP-0 decision, WP-8 |
| Q-10 | Cryptography dependency approval (Ed25519 and AES-GCM remain the preferred mechanisms; **no unsigned fallback**; any alternative needs a separate security review) | **Pending explicit user approval** | WP-0 |
| Q-11 | Checkpoint cadence and journal read access for the operator tooling | Open | WP-3, WP-8 |
