# ADR-017: Independent Execution Reaper and Recovery Watchdog

**Status:** Proposed (design only; nothing in this ADR is implemented; revised 2026-12-21: WP-0 review; forwarder trust separation (R-1); **Q-12 decided: Option B**, see §2A)
**Date:** 2026-12-21
**Related:** ADR-009, ADR-014, ADR-015, ADR-016, ADR-018, ADR-019
**Detail:** [REAPER_ENGINEERING_DESIGN.md](../REAPER_ENGINEERING_DESIGN.md)
**Plan:** [SYSTEM_MODE_ROADMAP.md](../SYSTEM_MODE_ROADMAP.md)

## Context

ADR-016 requires "an independent reaper for containers ... before any real third-party tool is
run". Today all cleanup lives inside the backend process: `DockerCleanupVerifier`
(`backend/app/services/orchestrator/docker_runtime.py`) revokes tokens, removes per-execution
sockets and directories, verifies the daemon identity, and removes containers and networks whose
`cybersentinel.execution_id` label matches. Outcomes are `verified`, `pending`, `failed` and
`ownership_unknown`, stored in `execution_cleanup_tasks` (DB triggers make `verified` final and
forbid deletes). Weaknesses a reaper must close:

1. **Cleanup shares the fate of the backend.** If the backend is killed, wedged, or its database is
   unreachable, containers keep running with live egress until the backend returns.
2. **The backend is the only witness** of its own cleanup.
3. **Ownership evidence is partial.** Name patterns (`cs-exec-<id>`) are used as lookup keys, and
   NULL-`daemon_id` legacy rows can never be verified.

Under ADR-014 the backend runs as the `cybersentinel` account and its rootless daemon is that
account's systemd user service. A reaper must not be given more power than the thing it supervises,
and must not be able to be fooled by it.

## Decision

### 1. Separate process, identity and state

- `cybersentinel-reaper.service` runs as its own system account `cybersentinel-reaper` (nologin,
  home `/var/lib/cybersentinel-reaper`, no docker/sudo/adm group). No unit dependency on the
  backend; the backend does not `Require=` it. The backend refuses to **start executions** (not to
  start) while the reaper is not ready.
- The reaper owns `reaper.db` in its own state directory. It never opens the main database, so
  ADR-016's single-holder rule (flock plus `/proc` holder check) is unchanged.
- The reaper imports no backend runtime code and reads no backend memory. It shares only a small,
  versioned wire-contract package with no side effects.

### 2. Docker access boundary: a dedicated-UID forwarder (resolves R-1)

The reaper **never** holds the raw Docker socket, in any form, and is not added to any group that
can reach it. Between the reaper and the service-account rootless daemon sits a dedicated **Docker
API forwarder**. The rootless daemon is owned by a **separate** account (§2A, decision Q-12), so
the forwarder runs under yet another account; it is not the backend's UID and not the daemon owner's.

#### 2.1 Why the forwarder must not share the backend's UID

`SO_PEERCRED` and Unix-socket permissions authenticate a **UID**, not a program. If the forwarder
and the backend both run as `cybersentinel`:

- a compromised backend connects to the reaper-facing socket and **passes** the peer-credential check
  (same UID), so it can submit kill/remove requests as if it were the reaper;
- it can read the forwarder's memory and environment, `ptrace` it, signal it, replace its files and
  configuration, and rewrite its allow-list or its trusted intent state;
- process naming, `/proc/<pid>/exe` checks and the backend "voluntarily" restricting its own
  requests add nothing: they are controlled by the party being constrained.

A shared-UID forwarder therefore provides **no** isolation from a compromised backend, and the
design must not rely on one.

#### 2.2 Principals, UIDs and sockets

| Principal | UID / account | Role |
|---|---|---|
| Backend | `cybersentinel` | orchestration, policy, desktop API; **no daemon access** |
| Rootless daemon | **`cybersentinel-runtime`** (daemon owner, linger, subuid/subgid) | runs containers; owns the daemon socket |
| Creation broker | **`cybersentinel-creator`** (dedicated) | the backend's only path to Docker; typed operations; registers intents (§2A) |
| **Forwarder** | **`cybersentinel-forwarder`** (dedicated) | validates and relays the reaper's allow-listed cleanup requests |
| Reaper | `cybersentinel-reaper` | authorizes cleanup; signs authorizations and attestations |

Five distinct UIDs, all `nologin`, no `docker`/`sudo`/`adm` membership, no shared groups. The full
account and socket matrix (who can connect to which socket) is in
[REAPER_ENGINEERING_DESIGN.md](../REAPER_ENGINEERING_DESIGN.md) §15.1. Summary of the sockets that matter here:

| Object | Node owner | Mode / ACL | Who can connect |
|---|---|---|---|
| Daemon socket (directory owned by the runtime account) | `cybersentinel-runtime` | as created (recorded on the disposable host); candidate ACLs `u:cybersentinel-creator:rw`, `u:cybersentinel-forwarder:rw`, parent `--x` | creation broker, forwarder (and the owner). **Not** the backend, **not** the reaper |
| Forwarder `reaper.sock` | `cybersentinel-reaper` | `0600`; directory owned by the forwarder, ACL `u:cybersentinel-reaper:--x` only | the reaper only |
| Reaper `ctl.sock` | `cybersentinel-reaper` | `0600` + ACLs for `cybersentinel` and `cybersentinel-creator`; **methods authorized per peer UID** | backend (liveness, stop, status), **broker (intents)** |
| Creation broker `api.sock` | `cybersentinel-creator` | `0600` + `u:cybersentinel:rw` | the backend only |
| Forwarder and broker files, pinned keys, allow-lists, approved-image manifest | `root` | read-only to every service account | read |
| Rootful Docker socket | root/docker | unchanged | **none of the five service accounts** |

Every ACL grant is a **candidate** to be qualified (WP-0S, WP-5); no group membership and no broadly
readable socket is used; no shared-UID, world-readable or "temporary" fallback is permitted.

#### 2.3 Authorization performed for every forwarder request

Kernel UID separation is necessary but is **not** the only control. Each request passes all layers:

1. **Channel:** only the reaper UID can open the socket (node ownership and `0600`); the forwarder
   also checks `SO_PEERCRED` UID, logging any mismatch.
2. **Allow-list:** method, path, query, size, as in 2.4.
3. **Signed cleanup authorization (destructive requests only).** Each kill/remove carries an
   Ed25519 authorization **signed by the reaper's private key** (never accessible to the backend or
   the forwarder) over `{installation_id, ledger_epoch, execution_id, daemon_id, action,
   kind, object_id (64-hex), nonce (128-bit), issued_boot_id, expires_boot_ns (≤ 30 s)}`. The
   forwarder verifies the signature against the **pinned reaper public key**, the expiry on its own
   `CLOCK_BOOTTIME` and boot id, the nonce against an in-memory replay cache, and that the request's
   `object_id` and action equal the authorization's. Replay, reuse for another object or action, and
   expiry are rejected. After a forwarder restart it refuses destructive requests for 30 s so that
   an authorization captured before the restart has expired.
4. **Independent ownership check against trusted intent information.** The reaper publishes to
   the forwarder a **signed intent snapshot** `{ledger_epoch, seq, installation_id, daemon_id,
   active_execution_ids[], expires_boot_ns (≤ 60 s)}` derived from the **reaper's** ledger. The
   forwarder keeps only the highest-`seq` verified snapshot for the current epoch (older or
   differently-keyed snapshots are rejected), and permits a destructive call only if it **itself**
   (a) reads the daemon's engine ID via `GET /info` and it equals the snapshot's and the
   authorization's `daemon_id`, (b) inspects the target by full ID and finds
   `cybersentinel.installation_id` equal to the snapshot's, (c) finds `cybersentinel.execution_id`
   in `active_execution_ids` and equal to the authorization's `execution_id`, and (d) finds the object
   kind to match. An expired snapshot disables destructive calls (reads continue). The backend never
   writes to the snapshot, never holds the private key, and cannot reach the forwarder.
5. **Audit of every rejection** (2.6).

**Dependency note:** layers 3 and 4 need Ed25519, i.e. the cryptography dependency decision (Q-10,
**pending explicit user approval**, nothing added). Ed25519 authorization and AES-256-GCM (ADR-019) remain
the preferred mechanisms. **There is no unsigned fallback:** if the dependency is unavailable the forwarder
and the signed paths are not built, and system mode stays blocked, until a **separate security review** approves
an alternative.

#### 2.4 Allow-list

Everything else is answered `403`, logged, with no pass-through.

| Purpose | Request | Constraints |
|---|---|---|
| Identity | `GET /info` | no query; response ≤ 256 KiB; the reaper reads the engine ID and security options |
| Discovery | `GET /containers/json`, `GET /networks` | `filters` mandatory and must contain `label=cybersentinel.installation_id=<this id>`; `all`, `limit` only; response ≤ 4 MiB |
| Inspect | `GET /containers/{id}/json`, `GET /networks/{id}` | `{id}` exactly 64 lowercase hex; response ≤ 1 MiB |
| Kill | `POST /containers/{id}/kill` | 64-hex id; `signal=SIGKILL`; no body; **requires authorization (2.3)** |
| Remove | `DELETE /containers/{id}`, `DELETE /networks/{id}` | 64-hex id; `force` only for containers; **`v` rejected**; no body; **requires authorization (2.3)** |
| Snapshot publication | forwarder-local method `publish_snapshot` | reaper UID only; signature, seq, epoch, expiry checked |

Rejected outright: exec, create, start, restart, update, attach, logs, archive, build, any `/images`,
`/volumes`, `/plugins`, `/swarm`, `/system/prune`, `/containers/prune`, events and all other paths and
methods; `Upgrade`/hijacking, chunked request bodies, any request body, name-addressed destructive
calls. Listing is read-only and does not require an authorization, only the label filter.

#### 2.5 What a compromised backend can and cannot do through this design

| Question | Answer under this design |
|---|---|
| Connect to the reaper-facing forwarder socket? | **No.** The node is owned by the reaper UID, `0600`, no ACL for the backend UID. Different UID, no `CAP_DAC_OVERRIDE`, not root. |
| Pass the forwarder's peer-credential check? | **No.** Its UID is `cybersentinel`, not `cybersentinel-reaper`. (This is exactly what a shared-UID forwarder would have failed.) |
| Submit kill or delete requests through the forwarder? | **No**, it cannot connect; and even a leaked descriptor would carry no valid signed authorization. |
| Supply arbitrary container/network IDs? | Not through the forwarder. The forwarder acts only on IDs named in a reaper-signed authorization **and** whose labels match the signed snapshot. |
| Replay or forge a reaper request? | Forging needs the reaper's private key (`0600`, other UID, not in backend reach). Replay is bounded by object binding, 30 s expiry, nonce cache and the post-restart hold-off. |
| Ptrace, signal, read memory of, or replace the forwarder or reaper? | **No**: different UIDs, no capabilities, unit hardening, root-owned files. Must be **demonstrated** in WP-5. |
| Make the reaper delete something it should not, by registering intents? | It can register intents for execution ids; the reaper then removes only objects carrying that id **and** the installation label. Objects exist only if the backend created them, so this reaches **only objects the backend could already delete itself**. |
| **Delete arbitrary resources on the rootless daemon directly?** | **No (Option B).** The backend has no daemon socket access and no authority over the daemon; it can send only typed requests to the creation broker, which never removes anything (§2A). |
| Reach the rootful daemon through anything here? | No. |

#### 2.6 Auditable rejection, without secrets

Every rejected request produces a structured, rate-limited record (journal, and a forwarder-local
append-only file the reaper can read) with: time (wall and boot), request id, peer UID (and PID/exe as
**informational only**), method and **path template** (not the raw URL with query values beyond the
allowed filter keys), reason code from a closed set (`peer_uid_denied`, `not_allow_listed`,
`bad_object_id`, `size_exceeded`, `no_authorization`, `auth_signature_invalid`, `auth_expired`,
`auth_replayed`, `auth_object_mismatch`, `snapshot_missing_or_expired`, `snapshot_regressed`,
`engine_id_mismatch`, `installation_label_missing`, `execution_not_active`, `kind_mismatch`,
`daemon_unavailable`), and the 64-hex object ID where one was parsed. Never logged: request or response
bodies, headers, authorization token bytes, signatures, environment, labels beyond the ownership keys.
Counters per reason are exposed to the reaper, which includes rejection counts in its status and raises
`degraded` on a sustained rate.

#### 2.7 Independence and availability

The forwarder is a separate unit, UID and cgroup, `Restart=always`, with no dependency on the backend:
backend crash, hang or restart does not stop it, and it holds no backend state. It depends on the
rootless daemon being reachable and on the daemon-socket grant (below). Hardening: no network except its
two Unix sockets, `NoNewPrivileges`, empty capability set, `ProtectSystem=strict`,
`RestrictAddressFamilies=AF_UNIX`, `SystemCallFilter`, `MemoryMax`, `LimitCORE=0`. Per-peer connection
limits ensure that unauthorized or abusive connection attempts cannot starve authorized cleanup.

#### 2.8 B-1 reconciled (resolved in design by Option B; not yet closed)

Earlier revisions recorded **B-1**: the daemon owner was the backend's UID, so a compromised backend could
alter, replace or impersonate the daemon and falsify the evidence the reaper depends on. **The user decided
Q-12 as Option B (2026-12-21):** the daemon is owned by a separate account and the backend has no
daemon access (§2A). This resolves B-1 **in design**. It is **not closed** until the WP-0S feasibility spike and
the WP-5 trust-separation tests pass; until then no document may claim protection from a malicious backend.
The evidence for containers and networks remains `daemon_reported`: independent of a compromised backend and
of a compromised creation broker, **not** of a compromise of the daemon-owner account (R-6).

#### 2.9 Qualification gates (mandatory, WP-5, on a disposable host)

Implementation and real-daemon qualification are mandatory gates: the dedicated forwarder, its socket
mechanism, the daemon-socket grant, and every property in 2.5 are demonstrated against the real
rootless daemon, using test processes running as each of the five service UIDs and as an unrelated UID. If a candidate mechanism fails, the ADR is amended; **no group, world-readable or
shared-UID fallback is permitted.** The tests are listed in the design document §14 and roadmap WP-5.

### 2A. Daemon ownership and the creation broker (Q-12: Option B)

**Decision.** The rootless Docker daemon runs under the dedicated **daemon-owner** account
`cybersentinel-runtime`, separate from the backend (`cybersentinel`), the reaper (`cybersentinel-reaper`) and
the forwarder (`cybersentinel-forwarder`). The backend has **no direct access to the daemon socket** and no
authority to manipulate daemon resources except through the **creation broker**. This is the **target
architecture**; feasibility with rootless Docker, systemd and UID/GID mapping is **unverified** and is
gated by a disposable-host feasibility spike (roadmap WP-0S). Full analysis: design document §15.

The **creation broker** (account `cybersentinel-creator`, unrelated to the ADR-009 LLM broker) is not a Docker
API proxy. It:

- authenticates the backend caller (`SO_PEERCRED` UID, node `0600` with one ACL; the client also verifies the
  server UID) and **never relies on identity alone**;
- accepts only a **closed set of typed operations** (`build_image`, `prepare_execution`, `start_execution`,
  `stop_execution`, `execution_status`, `collect_output`, `hello`) and constructs every Docker call itself from
  fixed policy; there is no raw Docker request, exec, attach, volume, prune or **removal** (removal is the
  reaper's, via the forwarder);
- validates the execution authorization record for **consistency and bounds**, and enforces its own
  invariants independent of the caller: approved image digests only, fixed security options (non-root,
  `--cap-drop=ALL`, `no-new-privileges`, read-only rootfs, no privileged/device/host namespaces), the ADR-018
  profile, **network `none`** (or an approved internal network the broker creates), resource and concurrency
  caps, mounts only from logical handles under root-configured roots, secret-free environment;
- **enforces labels itself** (`cybersentinel.installation_id`, `execution_id`, `owner=creation-broker`,
  `runtime_kind`, `resource_kind`), never accepting them from the caller;
- **registers the intent with the reaper before any Docker operation** and creates nothing without the
  reaper's **Ed25519-signed ack**; the backend **cannot register or edit intents** (the reaper authorizes
  methods per peer UID);
- performs the ADR-018 create-inspect-canary gate, refuses when the reaper latch is set or the reaper is not
  ready, and **fails closed** when authorization or ownership cannot be established;
- audits requests and outcomes with closed reason codes and never records secrets.

**What the broker cannot do:** verify that the engagement authorization is *true*. That decision stays the
backend's deterministic policy (ADR-016); the broker only bounds what a (possibly compromised) backend can
obtain to *an approved image in a fully confined container with no network except the proxy endpoint, within
caps, registered with the reaper* (residual R-7).

**Retained unchanged:** the independent reaper account and ledger; the dedicated forwarder and the
reaper-only, reaper-signed cleanup authorization boundary; asymmetric attestations; reaper-owned runtime
directories; separate backend database and reaper ledger; independent cleanup verification where technically
possible; all fail-closed, no-fallback and no-override rules.

**Daemon lifecycle** is outside the backend's control: the daemon is the runtime account's lingering user
service with `Restart=always`; no other account can start, stop, reconfigure or replace it; its engine ID is
pinned in a root-owned record and a mismatch is `daemon_mismatch`, never adopted. Clients of the daemon
(broker, forwarder) verify the **server UID** (meaningful now that the backend no longer shares it) and the
pinned engine ID on every connection.

### 3. Ownership: a resource is the reaper's to delete only with complete evidence

All of the following must hold, otherwise the resource is **never touched**:

1. The engine ID returned by `GET /info` equals the `daemon_id` in the registered intent, and is
   re-checked immediately before every destructive call and again after the cleanup.
2. The resource carries the immutable label `cybersentinel.execution_id=<id>` where `<id>` is
   registered in `reaper.db`.
3. It carries `cybersentinel.installation_id=<uuid>` equal to this installation's id,
   `cybersentinel.owner=creation-broker` and a `cybersentinel.runtime_kind` matching the intent (new
   labels, **set by the creation broker** at creation, never by the caller, so only resources created
   after cutover are reapable).
4. The action is taken on the full 64-hex ID. Names, short IDs and prefixes are never deletion
   keys; names may serve as discovery hints only, and a hit must still pass 1–3.
5. Labels are re-read after the decision and immediately before the kill/remove; a change aborts.

Labels are *claims*: that is why 1 and 2 also require an intent the reaper itself recorded before
the resource existed (§4). A resource with a plausible label but no matching intent is classified
`ownership_unknown`, reported, and left alone. Absence of evidence is never deletion authority.

### 4. Intent registration (create-before-use)

Before any container, network or per-execution directory is created, the **creation broker** (not the
backend) registers an **intent** over `/run/cybersentinel-reaper/ctl.sock`. The reaper checks `SO_PEERCRED`
and accepts `register_intent` **only from the creation broker's UID**; the backend UID is refused for this
method (its permitted methods are liveness, stop, status, `execution_finished`, `credentials_revoked`).
The ledger therefore records what the broker actually created, not what the backend claimed:

`(execution_id, installation_id, runtime_kind, daemon_id, engagement_id, started_boot_ns,
deadline_boot_ns, expected_names[])`

The reaper durably commits it (fsync) and returns an **Ed25519-signed ack**; **no ack, no create** (the broker
refuses creation otherwise). The intent ledger in
`reaper.db` is **the authoritative record of which executions are active** (see §8).

### 5. Ephemeral execution runtime directories: reaper-owned (closes Q-2)

The reaper is the **owner and independent verifier** of per-execution *ephemeral runtime
directories*. The class is defined narrowly:

| Ephemeral runtime files (reaper-owned, removed on cleanup) | Retained files (**never** touched by the reaper) |
|---|---|
| per-execution broker UDS, egress UDS, other transport sockets, small lock/pid files created by the transport layer | reports, evidence, raw tool output, `exec_outputs`, logs, the repository workspace, any artifact in the user's output directory, the databases |

- **Creation:** on intent registration the reaper creates
  `/var/lib/cybersentinel-reaper/runtime/<execution_id>/` (mode `0700`, owner reaper) using a
  directory file descriptor opened `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC` beneath a fixed root. The
  `<execution_id>` path component is a validated UUID.
- **Narrowly delegated backend access:** the backend needs to create sockets there. Access is
  granted **to that one directory only**, by an explicit per-directory grant (candidate: a POSIX
  ACL entry for the `cybersentinel` UID on the execution directory, plus execute-only traversal on
  the `runtime/` parent; alternative: passing the directory descriptor to the backend over the
  control socket with `SCM_RIGHTS`). The backend gets no write access to `runtime/` itself, to
  sibling executions' directories, or to the reaper's state. The choice, and whether the
  rootless daemon (same UID as the backend) can bind-mount a socket from there into a container
  with the required UID mapping, is an **open qualification item (Q-7, WP-5)**.
- **Symlink-resistant, directory-relative operations:** all reaper file operations use `openat2`
  semantics from a held directory descriptor with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
  RESOLVE_NO_MAGICLINKS` (or an equivalent `openat` + `O_NOFOLLOW` walk), `fstatat` with
  `AT_SYMLINK_NOFOLLOW`, `unlinkat`; never path-string `rm -r`, never `chmod`/`chown` recursion.
  Names containing `/`, `..`, NUL, or non-allow-listed forms are rejected. The directory is
  re-verified (`st_dev`, `st_ino`, owner) against the recorded identity before each cleanup pass, so
  **replacement** of the directory by a symlink, bind mount or other directory is detected, not
  followed.
- **What cleanup removes:** only entries of expected types (sockets, regular files of bounded size)
  directly inside the execution directory; entries that are directories, symlinks, mount points
  (different `st_dev`), or of unexpected type are **not** deleted: the execution becomes
  `ownership_unknown` with reason `runtime_dir_unexpected_content`. Afterwards the reaper removes
  the (empty) directory with `rmdir`.
- **Independent verification:** the reaper itself confirms (a) the directory no longer exists, by
  `fstatat` from the root descriptor; (b) no socket bound at those paths, by reading
  `/proc/net/unix`; (c) no containers or networks remain, **as reported by the daemon through the
  forwarder** (independent of a compromised backend or broker; not of a compromise of the daemon-owner account, R-6). It does not take the backend's word
  for any of this.
- The reaper has **no access** to the backend's workspace, evidence, reports or outputs, and no
  "delete by path" API exists.

### 6. Ledger, states and independent cleanup verification (closes the verification gap)

`reaper.db` holds the authoritative cleanup ledger. The backend's `execution_cleanup_tasks`
becomes a **projection** written only from **verified, signed reaper attestations** (§7). States
are unchanged in meaning:

| State | Meaning | Terminal? |
|---|---|---|
| `pending` | not yet confirmed (daemon/forwarder unreachable, resources still present, identity mismatch, retries remain) | No |
| `failed` | a destructive step failed and the retry budget is spent | No (operator retry only) |
| `ownership_unknown` | evidence incomplete, conflicting or malformed | No (evidence or manual procedure only) |
| `verified` | every resource class confirmed clean by the witness stated below | **Yes. Final and irreversible.** |

`verified` is immutable in the reaper ledger by DB trigger. There is no transition out and no
delete. A late-appearing resource carrying a verified execution's id is a **new anomaly record**
(`ownership_unknown`, linked), not a reopening.

**Per-resource-class witness.** The reaper does not claim independent verification of anything whose
only witness is the backend:

| Resource class | Cleaned by | Verified by | Witness |
|---|---|---|---|
| Containers | reaper via forwarder | reaper: inspect by ID returns 404 and label-filtered re-list is empty | **daemon-reported via the reaper** (independent of a compromised backend and of the creation broker; **not** of a compromise of the daemon-owner account, R-6) |
| Networks | reaper via forwarder | same | **daemon-reported via the reaper** (same limit, R-6) |
| Ephemeral sockets and runtime directories | reaper (§5) | reaper: `fstatat`, `/proc/net/unix` | **reaper (independent)** |
| Broker tokens and other backend-held credentials | backend (memory-only, ADR-019) | **cannot be independently verified by the reaper** | **backend-witnessed**, see below |
| Retained reports/evidence/outputs | not cleaned | not applicable | none |

Backend-held credentials are in backend process memory. The reaper's `verified` record therefore
carries, per class, the witness used: `daemon_reported` for containers and networks, `reaper` for
sockets and runtime directories, `backend` for credentials. **Only the runtime files are verified from
facts the reaper itself observes in its own domain**; the daemon-reported classes depend on the daemon
owner's trust domain (`cybersentinel-runtime`), which is separate from the backend (R-6).
The credential entry is satisfied only by **one of**: (a) a `credentials_revoked(execution_id)`
statement received on the authenticated control channel from the peer-verified backend; or
(b) the reaper **observing the backend process identity change** (new PID/start time and boot
generation) after the execution's intent, given the ADR-019 rule that broker tokens exist only in
memory, so a restarted backend holds none. The evidence kind is stored. A `verified` row with a
backend-witnessed class is labelled as such in attestations and in the UI; it is not described as
independently verified. Because a compromised backend cannot be forced to be honest about its own
memory, the structural protection is that the container-reachable channels (UDS, network) are
reaper-removed, with the sockets verified from facts the reaper observes itself (containers and
networks are daemon-reported, R-6), so a token without a channel is not usable by the tool
(see residual risk R-3).

### 7. Attestation authenticity: asymmetric signing

- The **reaper owns an Ed25519 private signing key**; the backend receives **only the public key**.
  The private key is never accessible to the backend or the forwarder. No shared symmetric (HMAC)
  key exists anywhere in this design.
- Every attestation is signed by the reaper over a canonical encoding of: `installation_id`,
  `ledger_epoch`, `execution_id`, `state`, per-class witness record, `attestation_seq`, reaper
  ledger head hash, `key_id`, `issued_boot_id`. The backend verifies the signature, the pinned
  `key_id`, monotonic `attestation_seq`, and the epoch **before** updating its projection; a failed
  verification is audited and the projection is unchanged. The backend cannot manufacture a valid
  attestation, so a compromised backend cannot mark cleanup `verified`.
- **Provisioning:** the key pair is generated by the reaper at installation (`reaper init`, run by
  the operator or installer as the reaper account), the private key stored `0600` in a `0700`
  directory and, where available, also protected as a systemd encrypted credential
  (`LoadCredentialEncrypted=`) as in ADR-019. The public key and its fingerprint are shown to the
  operator and **pinned** in the backend (`key_id`, fingerprint) by an explicit operator step with an
  audit record; trust-on-first-use without operator confirmation is not allowed.
  > **Amended 2026-12-26 (owner decisions D-2, D-3; see ADR-019 Part B).** The key is **not** generated by the reaper
  > and `reaper init` no longer creates it. A **root-run key tool** generates it and installs it as a systemd encrypted
  > credential (default, no plaintext key file) or, as a documented weaker fallback where `systemd-creds` is
  > unavailable, as a reaper-owned `0600` file. The pinning step above is unchanged. If neither mode is available,
  > `real` is unavailable. Private keys are never backed up; recovery is a new key and an operator re-pin.
- **One key, two contexts (ADR-019 Part B, D-4).** The reaper's single key signs cleanup attestations (domain
  `cybersentinel.reaper.v1`) and forwarder authorizations (§2) under **distinct signing domains**, so one can never be
  replayed as the other. A compromise of the key affects both contexts.
- **Rotation:** a new key is generated; the reaper signs a rotation statement with the old key; the
  operator pins the new public key; old public keys stay in the backend's verification set with a
  validity window, so already-accepted `verified` attestations remain verifiable.
- **Loss or compromise:** if the private key is lost, the reaper cannot sign. It reports `degraded`;
  no new executions start; existing `verified` rows are unaffected. Recovery is a new key and
  operator re-pin with a new `key_id` (and, if compromise is suspected, a forensic review of
  attestations issued since the suspected date). A lost key never lets the backend sign.
- **Dependency note:** Ed25519 is not in the Python standard library. Signing and verification need
  the same cryptographic library as ADR-019 (proposed: `cryptography`, **pending explicit user
  approval**). Nothing is added by this ADR.
  > **Reconciled 2026-12-26.** `cryptography` was approved and is declared in `backend/pyproject.toml`
  > (`>=46.0.0,<47.0.0`, commit `7dafed1`). Q-10 is resolved for the dependency. The reaper itself is still not
  > implemented.

### 8. Liveness, deadlines and recovery

- **The intent ledger is authoritative for which executions exist.** The backend heartbeat is **only
  a liveness signal** (`boot_generation`, monotonic counter). It carries no execution list that
  could add, remove or shrink the set the reaper cleans up. A backend cannot omit an execution from
  cleanup by leaving it out of a message, and `execution_finished` is a *request* that the reaper
  still verifies (§6).
- **Provisional constants:** heartbeat 5 s; missed-heartbeat detection at 15 s (three missed
  beats). These are **starting values subject to measurement and fault testing** on the disposable
  host (WP-5), not requirements.
- On heartbeat loss the reaper stops and removes every execution with an active intent and refuses
  new intents until a backend with a higher `boot_generation` re-registers. This is not a user stop
  and does not set the latch.
- **Deadlines:** each intent carries `deadline_boot_ns` on `CLOCK_BOOTTIME` with the boot id; a
  different boot id means "elapsed". Reaching it is an unconditional cleanup trigger.
- **Startup reconciliation** (before accepting intents): every non-`verified` ledger row is
  reconciled per the design document; rows reach a settled state or the reaper reports `degraded`
  after the recovery deadline (provisional 120 s).
- **Periodic sweep** (provisional 15 s, jittered) retries `pending` rows with backoff and cap.
- **Orphan sweep:** resources carrying any `cybersentinel.*` label without a registered intent are
  recorded `ownership_unknown` and **never deleted**.

### 9. Emergency stop

- The reaper keeps a **persistent, monotonic stop latch** in `reaper.db`, set **before** any kill,
  surviving restarts of either side; while set it rejects new intents. Stop (kill, remove, verify)
  is idempotent and completes without the backend.
- States mirror ADR-016: `stopping`, `stopped`, `stop_unconfirmed`, `stop_failed`; `stopped` is
  reported only after the re-check shows zero owned containers and networks (daemon-reported, R-6) and
  zero runtime directory entries (observed by the reaper). Union rule: if either latch is set both behave latched; reset requires both
  `stopped`; no override; a reaper restart never clears it.

### 10. Duplicate execution and concurrent cleanup

- `execution_id` is the primary key; same id with different content is `conflicting_intent` (audited,
  original kept, backend must not start). Same content is idempotent.
- Per-execution cleanup lease (`cleanup_owner`, `lease_until` on `CLOCK_BOOTTIME`) taken in one
  transaction; a second cleaner skips; expired leases are taken over. Process-wide flock on
  `reaper.db.lock` ensures one reaper (exit 75).
- Destructive calls are idempotent and always followed by a re-list, not by trusting a response.

### 11. Unavailable or untrustworthy daemon; stale or conflicting records

- Daemon or forwarder unreachable: rows stay `pending`; reaper `degraded`; backend refuses
  executions. No other socket or daemon is tried.
- Engine ID differs from the intent's `daemon_id`: `pending: daemon_mismatch`; no action; the
  reaper is never re-pointed and **never adopts** resources of another daemon. The rootful socket
  is not reachable and there is no configuration to add it.
- Malformed rows, NULL `daemon_id`, future timestamps, two rows claiming one resource, foreign
  installation id: `ownership_unknown`, audit event, resources untouched.

### 12. Backend / reaper boundary and independent failure

| Failure | Required behaviour |
|---|---|
| Backend crash, reaper up | Heartbeat lapses; reaper stops and removes everything in its ledger; on restart the backend reads attestations and reconciles; no new execution until reaper `ready` |
| Reaper crash, backend up | Backend detects the lost channel within the (provisional) heartbeat interval, starts nothing, **stops its running executions itself**, reports `reaper_unavailable`; systemd restarts the reaper; startup reconciliation runs |
| Forwarder down | Reaper `pending: forwarder_unavailable`, `degraded`; backend refuses executions; no fallback path |
| Creation broker down | Running containers unaffected; no new creation, `stop_execution`, status or output via the broker; **the backend sends emergency stop to the reaper directly**, which does not depend on the broker; backend refuses executions |
| Daemon (runtime account) down | Containers die with it unless live-restore (Q-20); reaper `pending` until the daemon returns and its engine ID matches the pin; broker and forwarder refuse; no executions |
| Both down | Reaper reconciles first on boot (no backend dependency); elapsed deadlines trigger immediate cleanup |
| Reaper ledger corrupt | Reaper refuses to start (exit 78); forensic recovery (§13); backend refuses executions |

### 13. Ledger integrity, rollback detection and forensic recovery (closes Q-3)

**What the ledger can and cannot detect.** `ledger_events` is hash-chained and rows are checked at
start. The chain detects **in-place tampering, truncation and corruption of a database whose later
rows are present**. It does **not**, on its own, detect **restoration of an older, internally
consistent database**: such a file has a valid chain ending at an earlier head. Therefore:

- **External checkpoints.** After each state change to `verified`/`failed`/`ownership_unknown` and at
  least every 5 minutes, the reaper emits a signed *checkpoint* `(ledger_epoch, attestation_seq,
  head_hash)` to two places other than `reaper.db`: (1) the backend, which stores the highest
  accepted checkpoint in its own database and at every `hello` returns it; the reaper refuses
  `ready` if its own sequence is **lower** than the backend's recorded one; (2) the system journal
  (a root-managed store the service accounts cannot rewrite), for operator comparison.
- **Guarantee, stated precisely:** rollback of `reaper.db` alone is detected while the backend
  database retains newer checkpoints, and journal records allow an operator to detect rollback of
  both. If `reaper.db`, the backend database **and** the journal are rolled back together, or a
  party with root or full control of both service accounts rewrites them, rollback is **not
  detectable** by this design. No claim of protection against rollback of every local store is made
  without an independent trust anchor. An independent anchor (for example a TPM2 NV monotonic
  counter or an off-host record) is an **open option (Q-9)** and not required by this ADR.

**Forensic recovery procedure (corrupt, regressed or suspect ledger).** Nothing in this procedure is
automatic and nothing deletes a resource.

1. **Stop and preserve.** Stop the reaper (`SIGTERM`; the backend then refuses executions). Record
   `sha256` and `stat` of `reaper.db`, `reaper.db-wal`, `reaper.db-shm` **without opening them in
   SQLite**. Copy the three files byte-for-byte to a write-protected evidence directory. The
   originals are never opened for write, repaired, vacuumed or checkpointed.
2. **Analyse a separate copy.** Make a second copy of the evidence set. Run integrity checks
   (`PRAGMA integrity_check`, hash-chain walk, sequence continuity) **only on that copy**, read-only.
3. **Export recoverable records** from the copy (SQLite `.recover` or row export) into a flat
   file in which every record is tagged `recovered`, `unverified`, with its origin offset.
4. **Compare independently:** (a) the daemon, via a read-only listing through the forwarder or by the
   operator, of all objects labelled `cybersentinel.*`; (b) the backend's `execution_cleanup_tasks`
   projection and accepted checkpoints; (c) journal audit events; (d) the runtime directory
   listing. Record each object's engine ID, labels, full ID.
5. **Manual reconciliation** of every object and record where ownership is uncertain, by an operator,
   using the triple rule in [MANUAL_RECOVERY.md](../MANUAL_RECOVERY.md) (engine ID matches, label
   matches, execution known to the *independent* evidence above). Removals are performed **by hand**
   per that procedure, one full ID at a time; never prune, never by name.
6. **Replacement ledger.** Only after reconciliation is complete and signed off, the operator creates
   a new ledger (`reaper init --replace`, new `ledger_epoch`, link to the hash of the archived
   original). Reconciled outcomes are imported as `evidence=manual_reconciliation` records.
   Unresolved items are imported as `ownership_unknown`. The backend is told the new epoch through
   an operator pin with an audit record (so it is not mistaken for rollback).

**Recovered records never become deletion authority.** An imported record carries `authority=none`
and is never, by itself, a reason for the reaper to kill or remove anything. Deleting still
requires a *new*, live evidence chain (§3) from a post-recovery intent. There is no
"trust recovered ledger" switch and no override.

### 14. Logging, audit, operator procedures

- Structured JSON logs to journald with `execution_id`, `daemon_id`, decision, evidence fields and
  refusal reason. Audit events are appended in `reaper.db` (hash-chained) and projected to the
  backend audit service; the signed checkpoints go to the journal. Environment, command lines and
  secrets are never logged; labels carry no secrets.
- Operator procedures extend `docs/MANUAL_RECOVERY.md`; none uses prune, name-glob removal or edits
  of any database. No `--force` or override bypasses ownership proof or reopens `verified`.

### 15. Cutover refusal (no override)

System-mode cutover is refused unless every old rootful resource is accounted for. The one-shot
preflight (design document §10, roadmap WP-8) **fails** if, in the source database, any
`execution_cleanup_tasks` row is `pending`, `failed` or `ownership_unknown`; any execution is
non-terminal; the stop latch is set and not `stopped`; unresolved NULL-`daemon_id` rows exist; or
the rootful daemon still lists `cybersentinel`-labelled resources not covered by a `verified` row.
It does not transfer, re-label or re-register rootful resources under the rootless daemon. The only
alternative to a clean source is a fresh database for a new installation, leaving the old one
archived. That is a new installation, not an override.

## Consequences

- Cleanup survives backend failure and is independent of its memory and database. Under Option B it is also
  designed to survive a malicious backend that tries to impersonate the reaper or falsify daemon state (the
  backend no longer owns or reaches the daemon); this is **unproven until WP-0S and WP-5**.
- Four new services (reaper, forwarder, creation broker, and the runtime account's daemon moved out of the
  backend's account) with **four more accounts** (five service accounts in all), more units, a database, key pairs, and
  IPC and sockets to build, test, back up and operate.
- The backend's direct Docker use is replaced by a creation-broker client (substantial change; none made now).
- The reaper becomes the owner of ephemeral runtime directories; the transport layer must create
  sockets there. Retained evidence stays backend-owned and untouched by the reaper.
- The backend no longer needs subordinate-ID ranges or a user manager; those move to the runtime account.
- Credential cleanup is honestly labelled backend-witnessed; it does not inflate the independence
  of `verified`.
- New labels apply only to resources created after cutover; older resources use the existing
  in-backend verifier or the manual procedure.
- Reaper readiness joins ADR-018 confinement as an execution-time precondition.

## Residual risks (recorded, not resolved)

- **R-1** *(resolved by redesign)* The forwarder has its own UID, so a compromised backend cannot connect
  to it, impersonate the reaper through it, or tamper with it (to be demonstrated in WP-5).
- **B-1** *(resolved in design by Q-12 = Option B; not closed until WP-0S and WP-5 pass)*: the backend was
  the daemon owner. It no longer is; it has no daemon access (§2A).
- **R-2** Rollback of all local stores (and journal) together is undetectable without an external anchor.
- **R-3** Backend-held credentials rely on a backend witness; a compromised backend can lie about its
  memory. Containment relies on removing the channels the tool uses, which the reaper verifies.
- **R-4** The reaper's runtime-directory model depends on UID-mapping behaviour of the rootless
  daemon that is not yet measured.
- **R-5** The creation broker holds the whole daemon socket and parses backend input; a flaw in it is a
  daemon-level compromise (and the reaper's destructive-authorization boundary protects only against the
  backend, not against the broker). Mitigations: its own account, typed closed operations, no passthrough, small
  code, fuzzing, hardening.
- **R-6** A compromise of the daemon-owner account (for example a container escape into the runtime
  account's range) can falsify `daemon_reported` cleanup evidence. Partly mitigated by ADR-018 and by
  kernel corroboration (Q-13) once measured.
- **R-7** The broker verifies bounds and consistency of the execution authorization, not its truth; the
  engagement decision stays the backend's (ADR-016). A compromised backend can request any legitimate-looking
  confined execution within the caps and widen the egress proxy's scope.
- **R-8** Option B is **not proven feasible** on rootless Docker, systemd and UID mapping (design §15.10,
  F-1 to F-9); any infeasible element requires an ADR amendment and a return to the user, never a fallback.

## Alternatives rejected

- Reaper as a thread/subprocess of the backend (shares fate and memory).
- Reaper reading the main database (violates ADR-016 single-holder).
- Reaper in the `cybersentinel` account (collapses the boundary).
- **Backend owning the rootless daemon and holding its socket** (B-1; rejected by the Q-12 decision).
- **A creation broker that is a general Docker API proxy,** or that accepts caller-supplied container
  configuration, labels, mounts or security options.
- **Running the whole creation broker as the daemon owner** (a parser flaw would hand the owner account to a
  compromised backend): last resort only, needs an amendment (Q-19).
- **An unsigned authorization fallback** if the cryptography dependency is unavailable (any alternative
  needs a separate security review).
- **Forwarder running as the daemon owner `cybersentinel` (the backend's UID):** a compromised backend
  passes `SO_PEERCRED`, can `ptrace` or replace it, and thereby owns the allow-list; no isolation.
- **Relying on socket permissions, process naming, or the backend restricting its own requests** as the
  only controls.
- **Reaper holding the Docker socket directly, or reaching it via group membership or a broadly
  readable socket** (grants far more than cleanup needs).
- **Shared HMAC key between backend and reaper** (backend could forge attestations).
- `docker system prune`, name-pattern or label-only removal.
- Reaper with rootful Docker access to clean up the old daemon; any recovery override for stuck
  cleanup rows; any "trust the recovered ledger" mode.
- Reaper deleting by path inside the backend workspace.

## Open questions assigned (full list in the design document)

| ID | Question | Work package |
|---|---|---|
| Q-5 | Heartbeat, deadline and recovery constants | WP-5 |
| Q-6 | Reaper-facing forwarder socket mechanism works under systemd with the hardening in use | WP-5 (gate) |
| Q-7 | Runtime-directory delegation (ACL vs `SCM_RIGHTS`), bind-mount and UID mapping | WP-3 (design/tests), WP-5 (qualification) |
| Q-8 | *(closed by this revision, replaced)* same-UID forwarder tamper | n/a |
| Q-12 | **DECIDED 2026-12-21: Option B** (separate daemon-owner account plus creation broker); closes B-1 in design | WP-0S, WP-5 (qualify) |
| Q-15 | Per-execution UDS transport across four UIDs and the container's mapped UID | WP-0S (gate) |
| Q-16 | Output/evidence extraction through the broker from subordinate-UID files | WP-0S, WP-3B |
| Q-17 | Inputs and read-only source mounts via the broker | WP-3B, WP-4 |
| Q-18 | Builds through the broker; approved-image manifest; image lifecycle | WP-3B, WP-7 |
| Q-19 | Broker account placement vs user-namespace operations needing the owner UID (owner-side helper) | WP-0S |
| Q-20 | Daemon restart and live-restore semantics | WP-0S, WP-5 |
| Q-21 | Root-configured caps and approved-image manifest bootstrap | WP-3B |
| Q-13 | Kernel-level corroboration of container/network cleanup independent of the daemon (subuid-range processes, cgroups, runtime sockets) | WP-5 |
| Q-14 | Daemon-socket ACL grants to the creator and forwarder UIDs (set by the owner's unit) work and survive restarts | WP-0S gate |
| Q-9 | External trust anchor for rollback detection | WP-0 decision, WP-8 |
| Q-11 | Checkpoint cadence and journal read access for operator tooling | WP-3, WP-8 |
| Q-10 | Ed25519/`cryptography` dependency approval (shared with ADR-019 Q-S-1) | WP-0 |

## Amendment (2026-12-25, WP-0S results; documentation only)

Evidence: `docs/HOST_SPIKE_REPORT.md` (one disposable VM: Ubuntu 26.04.1, kernel 7.0.0-48-generic, Docker 29.10.2,
rootlesskit 3.4.0+dev, slirp4netns 1.3.3). Nothing below is implemented. The feasibility gate F-1 to F-4 of
design §15.10 is **met on this host**, with the corrections and the one blocker recorded here and in ADR-018.

| Question | Result | Recorded fact |
|---|---|---|
| Q-14 daemon-socket ACLs | **Resolved: works** | ACLs set by the daemon owner on `/run/user/<UID>` (traverse only) and `docker.sock` (rw) admit the creator and forwarder and refuse the backend. The socket node is recreated on daemon start and loses its ACL, so an owner-owned unit drop-in re-applies both with `ExecStartPost`. Verified after `restart`, after `SIGKILL` and after a **full VM reboot**, with no human step |
| Q-15 per-execution UDS across four UIDs | **Resolved: works** | See the ACL set below. A read-only bind mount still permits `connect()`. A container with a different mapped UID is refused. The container cannot list the directory without `r` |
| Q-16 output extraction | **Resolved: works, with rules** | See "Extraction rules" |
| Q-19 id-map reads | **Resolved** | See below |
| Q-20 daemon restart | **Resolved: containers do not survive** | See below |

**Q-15 minimum ACL set** (each entry set by the owner of the object; no group, no `other` access, no root
container, no `nsenter`):

| Object | Entry | Set by |
|---|---|---|
| `runtime/` | backend traverse; **daemon owner traverse** | root at provisioning |
| `runtime/<exec>/` | backend `rwx` (the delegated grant); **daemon owner traverse**; container mapped id traverse | root (first two), reaper (third) |
| socket inside it | container mapped id `rw` | backend (owner) |

The daemon owner's traverse entries are required because the daemon `stat`s the bind-mount source; without them
the mount fails with `invalid mount config ... permission denied`.

**Q-19.** Any account, including the backend, can read `/proc/<dockerd pid>/uid_map` (`/proc` has no `hidepid`).
The measured map is `0->runtime uid (1)` and `1->200000 (65536)`, so container uid 65532 maps to host
`200000 + 65532 - 1 = 265531`. Rules: the mapped id is **read from the live map, never computed from `/etc/subuid`**
(ADR-014 item 4); the daemon pid is identified from the **socket's peer credentials**, never by process name;
if `/proc` is ever mounted with `hidepid`, the broker must obtain the map another way, so the host preflight
checks it.

**Q-20.** A user-service restart kills containers (`Exited (137)`), with or without `live-restore` (whole-service
restart: `Exited (255)`). Full 64-hex ids and labels stayed stable. **Therefore:**
- `live-restore` is not relied on and not enabled by the installer.
- After any daemon restart, every registered intent is reconciled against `docker ps -a` by full id; none is
  assumed running.
- **`Exited` from the daemon is a claim, not proof.** During one failed-daemon window a container process was
  alive while Docker reported its container exited. The cause is **unexplained and uncharacterized**. Cleanup
  verification must therefore also confirm no process remains in the execution's cgroup before `verified`.

**Extraction rules (`collect_output`).** Source is exactly the declared output root, never a caller-supplied
path. Never `docker cp -L`. Accept only regular files and directories; refuse symlinks, hard links, devices, FIFOs
and sockets by tar entry type. Enforce per-file, total-byte and file-count caps **on the stream** and abort at the
first breach (a sparse 300 MiB file expands to a full stream). Refuse absolute names and names containing `..`
before writing. Files are written by the broker into a location it owns. A hard-linked pair loses its second
name; the adapter manifest declares "no hard links" and a violation is a recorded parser error.

**Output staging preparation.** A fresh volume root is owned by container-root, so the tool user cannot write.
Provisioning runs a bounded init container with exactly `CAP_CHOWN`, no network, no other mounts, removed
immediately, with its own intent. This is a **named, closed exception** to "all capabilities dropped"; tool
containers keep none.

**Resource limits.** CPU, memory and PID limits are enforced and visible. **`--storage-opt size` is silently
ignored on this daemon** (a container wrote 200 MB past a 64 MB option) and must not appear in policy or be
reported as a limit. A size-bounded `tmpfs` is enforced. Writable-volume size has no Docker-level bound here.
The daemon's data-root is ext4 without project quotas (`prjquota` not enabled); enabling that changes the host
filesystem and was **not** measured. Writable paths for tools are therefore tmpfs or the extraction-capped
output root. The attestation records each limit as "measured enforced" or "not enforced".

## Amendment (2026-12-26, forwarder contract: epoch pin and snapshot rules; documentation only)

Source: `docs/adr/DRAFT-forwarder-spec.md` (§4, §6, §8, §8A), reviewed and accepted by the owner on 2026-12-26 as the prerequisite for backlog item C-1 (the host-free signing layer)
only. **Nothing here is implemented**: no forwarder exists, no code, migration, flag or host change is made by this amendment, `real` stays denied, and `MockExecutionAdapter` stays.
Existing text of §2 and §13 is **not rewritten**; where this amendment differs, it governs.

**1. §13 step 6 extended: the operator pin covers the forwarder as well as the backend.** After `reaper init --replace` creates a new `ledger_epoch`, the operator step that tells the
backend the new epoch through a pin with an audit record **also** sets the **forwarder's `accepted_ledger_epoch`** in its root-owned configuration and restarts the forwarder. The
restart clears the forwarder's in-memory snapshot, replay cache and sequence and starts its 30 s hold-off. A new epoch is never accepted from a snapshot, never learned, and never
inferred. The same step applies at first installation, when the first epoch is created.

**2. Epochs are identifiers of a ledger lineage, not counters.** An epoch is 32 lowercase hex characters (the ledger generates it with `secrets.token_hex(16)`). **No ordering exists
between epochs**, and no component may compare two epochs as "newer" or "older". Format validation is strict: anything else is refused at parse.

**3. Forwarder acceptance rules (§2.3 items 3 and 4, §2.6).**
- The forwarder has exactly one accepted epoch. A snapshot or an authorization carrying a different `ledger_epoch` is refused with the new reason code `epoch_mismatch`, regardless of
  its signature. No accepted epoch configured, or an unparseable one, refuses destructive requests (reads continue).
- Within the accepted epoch a snapshot is accepted only if its `seq` is **strictly greater** than the stored one; otherwise `snapshot_regressed`. Authorizations carry the epoch but no `seq`.
- The snapshot tuple of §2.3 item 4 gains **`issued_boot_id`** (the boot id to which `expires_boot_ns` is relative), as the authorization already has.
- `epoch_mismatch` is added to the closed reason-code set of §2.6, together with the codes proposed in the forwarder specification (`bad_request_framing`, `holdoff_after_restart`,
  `snapshot_signature_invalid`, `snapshot_expired`, `object_absent`, `replay_cache_full`, `domain_not_accepted`).

**4. Required of the reaper: a persisted per-epoch snapshot counter.** The reaper keeps a counter per epoch in its ledger and resumes above its last persisted value after any restart. It
**never publishes a smaller or equal `seq` within an epoch.** Without this, a reaper restart while the forwarder keeps running would leave every later snapshot refused until the forwarder
restarted. This is part of the reaper contract and a test requirement for the reaper's implementation.

**5. The forwarder is not the rollback detector.** After its own restart the forwarder's stored `seq` is empty, so a rolled-back reaper database could publish a lower `seq` that the
forwarder accepts. Rollback detection remains as §13 states: the reaper refuses `ready` against the backend's newer checkpoint, journal checkpoints support the operator, and the
snapshots' short expiry bounds exposure. The rollback of the reaper database, the backend database **and** the journal together stays undetectable by this design, as §13 already says. A
regressed `seq` seen while the forwarder stays up is audited as `snapshot_regressed` and is treated as an alarm.

**6. Other forwarder decisions accepted with the specification (§2.3, §2.4, §2.6).**
- **Inspect and list reduction (requirement):** the forwarder returns a **projection**, never the daemon's body: identity, state, `cybersentinel.*` labels only, network mode, runtime,
  the profile annotation and the image digest. It **never** returns `Config.Env`, `Config.Cmd`, `Config.Entrypoint`, mount sources, binds or log paths, so tool secrets never reach the
  reaper through the forwarder.
- **Wire shapes:** the authorization travels in the `X-CS-Authorization` request header (base64 of the signed record, capped at 4 KiB), keeping the "no request body" rule for destructive
  requests; the snapshot is published with `POST /_cs/snapshot`, the single request allowed a body (at most 64 KiB, `Content-Length`, no chunking).
- **Limits** in the specification (§10) are accepted as **provisional**, to be tuned on a disposable host.
- **Signing domains** are those decided in ADR-020 §20.5: `cybersentinel.reaper-forwarder-authz.v1\x00` and `cybersentinel.reaper-intent-snapshot.v1\x00`. The forwarder accepts no other domain.

**Not changed.** The forwarder remains a separate account and unit; the daemon-socket ACL model of the 2026-12-25 amendment; the allow-list's rejected set; the 30 s authorization expiry and
restart hold-off; and the requirement that qualification (§2.9, WP-5) happens on a disposable host with real UIDs. **Not tested:** everything in this amendment; it is a contract, and no
forwarder, reaper counter or operator step exists to test.

## Implementation status

Not implemented. No reaper, forwarder, creation broker, runtime account, unit, ledger, key, labels or IPC exist.
