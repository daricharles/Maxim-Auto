# DRAFT: Docker API forwarder specification (prerequisite for backlog item C)

**Status:** Draft specification. **Owner decisions of 2026-12-26 on §14 and §8A are recorded below;** §8A is accepted and has been applied to ADR-017 as a dated amendment, which governs where it differs from this draft. **Documentation only.** Nothing here is implemented, installed or tested on any host. No code, migration,
control flag or `MockExecutionAdapter` change. **`real` stays denied** and every required-control flag stays `False`. ADR-020 §18 still says not to start broker,
reaper or egress implementation; this contract is the prerequisite for backlog item **C** (the K3 forwarder signing domains), it is not permission to build.

**Owner decisions (2026-12-26):** approved as the prerequisite for **C-1 (host-free signing layer) only**, not for service work; the §6 reduction is a requirement; `issued_boot_id`
is added to the snapshot; the `X-CS-Authorization` header and `POST /_cs/snapshot` wire shapes are accepted; the §10 limits are provisional, to be tuned on a disposable host; and the
epoch ordering rule is to be extracted from ADR-017 §13 and proposed here (§8A) before C-1/C-2 start.

**Sources.** ADR-017 §2 (forwarder, §2.3 authorization, §2.4 allow-list, §2.6 rejection codes, §2.7 independence, §2.9 gates) and its 2026-12-25 amendment (ACL
set, Q-20), `docs/REAPER_ENGINEERING_DESIGN.md` §1.1, ADR-019 Part B (K3, domains), ADR-020 §20.5 (domains), `DRAFT-S1c-backlog-specs.md` §C. **Code read for alignment:**
`app.creation_broker.signing` (domain-separated Ed25519: message = `domain + kind + 0x00 + canonical payload`, `key_id` = SHA-256 of the raw public key,
`RecordSigner` and its verifier take the domain as a parameter), `app.creation_broker.canonical` (canonical bytes; floats and non-string keys refused),
`app.reaper.models` (`SIGNING_DOMAIN`, `Resource{id, kind, name, labels}`, label names) and `app.reaper.ports` (`DaemonPort`: `engine_id`, `list_by_execution`,
`list_all_labeled`, `inspect`, `remove`). **No forwarder code exists** in `backend/app`.

**Evidence tags.** **[Recorded]** = stated in an ADR or the design document. **[Measured]** = observed on `wp0s-lab`. **[Proposed]** = a choice made in this draft.
**[Unverified]** = depends on behaviour I have not checked. **[Owner decision needed]** items are collected in §14.

---

## 1. Purpose, scope and non-goals

The forwarder is the **only** component through which the reaper reaches the rootless Docker daemon. It exposes a deliberately tiny, signed-authorization-gated slice of
the Docker API. It exists so that a compromised **backend** cannot delete or kill arbitrary resources, and so that the reaper never holds the raw daemon socket
[Recorded, ADR-017 §2].

**It does:** discovery (label-filtered lists), read-only inspect (reduced), and destructive `kill`/`remove` of **one named object**, only with a valid reaper-signed
authorization **and** its own independent ownership check.

**It does not:** create, start, exec, copy, pull, build, attach, read logs, touch images, volumes or networks other than by the §6 rules, hold any private key, make
policy decisions, read the ledger, or accept any request from the backend or the creation broker. It never loosens a refusal to make a cleanup succeed.

## 2. Identity, placement and trust

| Item | Value | Basis |
|---|---|---|
| Account | `cybersentinel-forwarder`: `nologin`, no `docker`/`sudo`/`adm`, no shared groups, not the backend, broker, reaper or daemon owner | [Recorded] |
| Unit | `cybersentinel-docker-forwarder.service`, `Restart=always`, no dependency on the backend, starts after the daemon and attestation | [Recorded] |
| Hardening | no network except its two Unix sockets, `NoNewPrivileges`, empty capability set, `ProtectSystem=strict`, `RestrictAddressFamilies=AF_UNIX`, `SystemCallFilter`, `MemoryMax`, `LimitCORE=0` | [Recorded] ADR-017 §2.7 |
| Files | binary, config, allow-list and pin files are `root:root`, read-only to every service account | [Recorded] |
| Holds | **only public keys** (the pinned K3 public key and `key_id`s); never a private key | [Recorded] |

**Trust.** It trusts, in this order: the kernel's peer credentials for **who** connects; the **pinned K3 public key** for **what** is authorized; its own
reads of the daemon for **what exists**. It trusts nothing in a request that the reaper did not sign, and nothing the daemon says about **itself** beyond the engine ID
(a daemon-owner compromise is outside this component's protection, R-6).

**Failure state is refusal.** Any internal error, missing pin, unreadable config or unknown state refuses destructive requests. Reads may continue unless the failure is
in the read path itself.

## 3. Interfaces

### 3.1 Reaper-facing socket

- Path: `reaper.sock` in a directory **owned by the forwarder**, ACL `u:cybersentinel-reaper:--x` only; the node owned by the reaper account, mode `0600`
  [Recorded, ADR-017 §2.2]. No other UID can connect. The backend cannot (different UID, no capability, no ACL).
- On accept: `SO_PEERCRED` UID must equal the reaper account's UID, else close and audit `peer_uid_denied`. PID and exe are logged as **informational only**.
- Connection limits per peer and a global cap (§10); one request per connection, `Connection: close` **[Proposed]**.

### 3.2 Daemon-facing client

- Connects to the rootless daemon socket under the runtime account's `/run/user/<uid>/` using the **ACL grant** `u:cybersentinel-forwarder:rw` on the socket and
  `--x` on the directory [Measured, WP-0S: the ACL admits the forwarder and refuses the backend; the socket node is recreated on daemon start and the drop-in re-applies it].
- The client is behind a small **interface** (`connect()`, `send(request)`), so the transport can later be a guest channel instead of a Unix socket (S1-c, ADR-018
  amendment) without changing §5 to §8. **[Proposed]**
- The Docker API **version** is pinned in root-owned config and the forwarder adds the prefix itself; the reaper's requests carry **no** version. (API 1.57 was
  measured; the pin is configuration, not a constant.) **[Proposed]**
- Timeouts **[Proposed]**: connect 2 s, request total 10 s for reads, 20 s for destructive calls; no retry inside the forwarder (the reaper owns retries and budget).
  No redirects. Strict response parsing; `Content-Length` required; response size caps in §5.

## 4. Message contracts (signing layer reuse)

All signed objects use the existing format: `Ed25519` over `domain + kind + 0x00 + canonical_payload`, carried as `{record_json, signature}`
(`SignedRecord`), `key_id = SHA-256(raw public key)`, canonical bytes from `app.creation_broker.canonical`, closed pydantic models (extra fields forbidden, strict).
**No new cryptographic dependency and no change to the signing layer.**

### 4.1 Domains (decided, ADR-020 §20.5)

| Context | Domain | Kind | Verified by |
|---|---|---|---|
| Destructive authorization | `cybersentinel.reaper-forwarder-authz.v1\x00` | `authorization` | **Forwarder** |
| Intent snapshot | `cybersentinel.reaper-intent-snapshot.v1\x00` | `intent_snapshot` | **Forwarder** |

The forwarder **loads only these two domains** and **rejects** a message made under any other, including the cleanup-attestation domain `cybersentinel.reaper.v1\x00` and
the no-assessment domain `cybersentinel.reaper-no-assessment.v1\x00`. Same K3 key, same pin; the pin file lists the **set of domains** the key may sign in, and the
forwarder checks that its domains are in that set. **[Proposed pin format; consistent with backlog spec C.5]**

### 4.2 `Authorization` payload

Closed model; fields as in ADR-017 §2.3 **[Recorded]**, types **[Proposed]**:

| Field | Type and limit |
|---|---|
| `version` | literal `1` |
| `installation_id` | UUID string |
| `ledger_epoch` | **32 lowercase hex** (the reaper's ledger generates it with `secrets.token_hex(16)`, **[Recorded in code]**, `app.reaper.ledger`); anything else is refused |
| `execution_id` | UUID string |
| `daemon_id` | string, 1 to 128 (the engine ID) |
| `action` | `"kill"` or `"remove"` |
| `object_kind` | `"container"` or `"network"` (**named `object_kind`, not `kind`**: `kind` is the record discriminator the signing layer binds into every signature, so the record's own `kind` is `"authorization"`; corrected during C-1) |
| `object_id` | 64 lowercase hex |
| `nonce` | 32 lowercase hex (128-bit) |
| `issued_boot_id` | string, ≤ 64 |
| `expires_boot_ns` | non-negative integer, **≤ issuance + 30 s** by the signer's own clock |

Valid `(action, object_kind)` pairs: `kill+container`, `remove+container`, `remove+network`. `kill+network` is **invalid** and refused.

### 4.3 `IntentSnapshot` payload

| Field | Type and limit |
|---|---|
| `version` | literal `1` |
| `ledger_epoch` | 32 lowercase hex, as above |
| `seq` | non-negative integer; **per-epoch, strictly increasing across publications and across reaper restarts** (§8A) |
| `installation_id` | UUID string |
| `daemon_id` | string, 1 to 128 |
| `active_execution_ids` | list of UUID strings, **at most 256** **[Proposed]** |
| `issued_boot_id` | string, ≤ 64 **[Proposed addition: ADR-017 §2.3's tuple names `expires_boot_ns` but not the boot id it is relative to]** |
| `expires_boot_ns` | non-negative integer, **≤ issuance + 60 s** |

### 4.4 Carrying them on the wire

- The reaper-facing protocol is **HTTP/1.1 over the Unix socket**, shaped like the Docker API (so the reaper-side client is small) but **not** a pass-through.
- `Authorization` travels in one request header, **`X-CS-Authorization`**, as the base64 of the `SignedRecord` JSON, **capped at 4 KiB** **[Proposed]**. This keeps the rule
  "destructive requests carry no body" intact.
- `IntentSnapshot` is published with **`POST /_cs/snapshot`**, the **single** request allowed a body: `Content-Length` required, ≤ 64 KiB, `Content-Type: application/json`,
  no chunking, no `Expect`. **[Proposed: ADR-017 calls this a "forwarder-local method"; this fixes its shape.]**
- Headers allowed: `Host`, `Content-Length`, `Content-Type` (snapshot only), `X-CS-Authorization` (destructive only), `Connection`. Any other header, any duplicate of
  these, any `Transfer-Encoding`, `Upgrade`, `Connection: Upgrade`, `Expect` or `TE` is refused.

## 5. Request grammar and allow-list

Requests that do not match **exactly one row** are answered `403`, audited, and never forwarded. Methods are matched case-sensitively; paths are matched after strict
decoding, with **no** path normalization, percent-encoded slashes, dot segments, double slashes, or query-parameter repetition accepted.

| # | Request (reaper-facing) | Constraints | Authorization? | Forwarded as |
|---|---|---|---|---|
| R1 | `GET /info` | no query; response ≤ 256 KiB | no | `GET /info` |
| R2 | `GET /containers/json` | query keys `filters`, `all`, `limit` only; `filters` **mandatory**, its JSON must contain `label` including `cybersentinel.installation_id=<this installation>`; response ≤ 4 MiB | no | same, version-prefixed |
| R3 | `GET /networks` | query key `filters` mandatory, same label rule; response ≤ 4 MiB | no | same |
| R4 | `GET /containers/{id}/json` | `{id}` exactly 64 lowercase hex; response ≤ 1 MiB; **reduced on return** (§6) | no | same |
| R5 | `GET /networks/{id}` | same | no | same |
| K1 | `POST /containers/{id}/kill?signal=SIGKILL` | 64-hex id; exactly this query; no body | **yes** (`kill`, `container`) | same |
| D1 | `DELETE /containers/{id}?force=1` | 64-hex id; only `force`; **`v` and `link` rejected**; no body | **yes** (`remove`, `container`) | same |
| D2 | `DELETE /networks/{id}` | 64-hex id; no query; no body | **yes** (`remove`, `network`) | same |
| S1 | `POST /_cs/snapshot` | the one body-carrying request (§4.4) | signature only | handled locally, not forwarded |

Rejected outright (no row): exec, create, start, restart, update, attach, logs, archive, build, `/images`, `/volumes`, `/plugins`, `/swarm`, `/system/prune`, `/containers/prune`,
events, any other path or method, `Upgrade`/hijacking, chunked bodies, bodies on any row except S1, and **name-addressed destructive calls** [Recorded, ADR-017 §2.4].

## 6. Inspect reduction (new; protects secrets)

`GET /containers/{id}/json` returns, in full, the container's environment and command, which may carry values the reaper has no need for (ADR-020's secret classes). The
forwarder therefore returns a **projection**, never the daemon's body **[Proposed]**:

- `Id`, `Name`, `Created`, `State` (`Status`, `Running`, `Pid`), `Config.Labels` **restricted to the `cybersentinel.*` keys**, `HostConfig.NetworkMode`,
  `HostConfig.Runtime`, `HostConfig.Annotations` (the ADR-018 profile annotation), `Image` (digest), `AppArmorProfile`;
- **never** `Config.Env`, `Config.Cmd`, `Config.Entrypoint`, `Mounts` source paths, `HostConfig.Binds`, `LogPath`, or any other field.

List responses (R2, R3) are likewise reduced to `{Id, Names, Labels(cybersentinel.* only), State, Created}` per entry. The reduction maps onto `app.reaper.models.Resource`
(`id`, `kind`, `name`, `labels`); fields beyond it exist so the reaper's cleanup verification can also check the process-liveness evidence ADR-017 Q-20 requires. If the
reaper needs a field not listed, it is added here by amendment, not passed through.

## 7. The destructive-request pipeline (K1, D1, D2)

Executed **in this order**; the first failure refuses the request with the listed reason code, audits it, and never touches the daemon. The nonce is consumed only at
step 9, so a refused request cannot burn a nonce.

1. **Channel.** Peer UID equals the reaper's, else `peer_uid_denied`.
2. **Framing and allow-list.** Exactly one row of §5, no body, no forbidden headers, id is 64-hex: `not_allow_listed`, `bad_request_framing`, `bad_object_id`, `size_exceeded`.
3. **Authorization present** and decodes within the 4 KiB cap: `no_authorization`.
4. **Signature.** Verified under the **authz domain**, the **pinned K3 key**, `key_id` matches a pin whose domain set includes authz; closed-model parse: `auth_signature_invalid`.
5. **Hold-off.** Within 30 s of the forwarder's own start, destructive requests are refused: `holdoff_after_restart` **[Proposed code]** (ADR-017 §2.3).
6. **Freshness.** `issued_boot_id` equals the forwarder's boot id and `expires_boot_ns` is in the future on its **own** `CLOCK_BOOTTIME`, and not more than 30 s from now: `auth_expired`.
7. **Binding.** The request's action and `object_id` and kind equal the authorization's: `auth_object_mismatch`, `kind_mismatch`.
8. **Snapshot.** A verified snapshot exists for the current epoch, is unexpired on the forwarder's clock, and its `installation_id` equals the authorization's and the
   forwarder's configured installation: `snapshot_missing_or_expired`, `installation_label_missing`.
9. **Replay.** The nonce is not in the in-memory replay cache; it is **inserted now**: `auth_replayed`. (The cache holds nonces until their expiry plus a margin.)
10. **Daemon identity.** The forwarder itself calls `GET /info`; the engine ID equals the snapshot's and the authorization's `daemon_id`: `engine_id_mismatch`, `daemon_unavailable`.
11. **Independent ownership.** The forwarder itself inspects the target by full ID and requires: the installation label equals the snapshot's; the execution label is in
    `active_execution_ids` **and** equals the authorization's `execution_id`; the object kind matches: `installation_label_missing`, `execution_not_active`, `kind_mismatch`.
    A `404` is not an error for the reaper's purposes (it reports "gone"); the forwarder returns it, audits `object_absent`, and consumes the nonce.
12. **Act.** Send exactly the forwarded request of §5 and return the daemon's status with a bounded, reduced body. Audit the outcome.

Why this order: the cheap, local checks precede anything that costs a daemon round trip, and signature verification precedes any state change. A flood of unauthenticated
requests costs one parse each. **Residual:** between step 11 (inspect) and step 12 (act) the object could change state, but its **full ID and labels are immutable**, so the
identity checked is the identity acted on **[Unverified: labels are immutable after creation on this daemon; to be demonstrated in WP-5]**.

## 8. Snapshot publication (S1)

1. Peer UID is the reaper's. Body within 64 KiB, `Content-Length` correct: else the §7-step-2 codes.
2. Signature under the **snapshot domain**, pinned K3 key; closed-model parse: `snapshot_signature_invalid` **[Proposed code]**.
3. `issued_boot_id` equals the forwarder's boot id; `expires_boot_ns` in the future and ≤ 60 s ahead: `snapshot_expired`.
4. Epoch and sequence per **§8A**: `epoch_mismatch` **[Proposed code]** if the epoch is not the forwarder's accepted epoch; `snapshot_regressed` if `seq` is not strictly greater.
5. `installation_id` equals the configured installation, `daemon_id` is non-empty: else `installation_label_missing`.
6. Store **only the highest-`seq` verified snapshot** in memory. An **expired** snapshot disables destructive calls (§7 step 8) while reads continue.

State is **memory only**. After a forwarder restart there is no snapshot, destructive calls are refused (`snapshot_missing_or_expired`), and the 30 s hold-off also applies;
the reaper republishes on reconnect. Nothing about authority is ever read from disk.

## 8A. Ledger epoch and sequence rules (extracted from ADR-017 §13 and the ledger code; **[Proposed]**)

**What the sources say.**
- **[Recorded in code]** An epoch is created once, when the ledger is first created, as `secrets.token_hex(16)`: 32 hex characters of randomness, stored in the ledger's `meta` row
  and in an epoch marker file beside the database. A missing marker, a missing database or a mismatch refuses to start (`LedgerUnavailable`). **There is no ordering between two
  epochs**; they are identifiers of a ledger **lineage**, not counters.
- **[Recorded] ADR-017 §13, step 6:** a **new** epoch exists only after forensic recovery: `reaper init --replace`, a new `ledger_epoch` linked to the archived ledger's hash, and the
  backend is told the new epoch **through an operator pin with an audit record**, "so it is not mistaken for rollback".
- **[Recorded in code]** The reaper refuses `ready` when the backend's recorded checkpoint has a **different epoch**, or the same epoch with a **higher** sequence than the reaper's own
  (`app.reaper.engine`). A rolled-back database is therefore detected by the reaper against the backend's checkpoints, not by the forwarder.

**Consequence: "newer epoch" is not a thing.** My earlier §8 wording ("accepted only if it compares as newer") cannot be implemented. The rules are instead:

1. **The forwarder has one accepted epoch, set by the operator.** It is a field of the forwarder's **root-owned configuration** (`accepted_ledger_epoch`, with `installation_id`), loaded
   **at startup only**. There is no trust on first use and no learning of an epoch from a snapshot.
2. **A snapshot or an authorization whose `ledger_epoch` differs is refused** with `epoch_mismatch`, regardless of its signature. This is the same pin discipline as the backend's.
3. **An epoch change is an operator procedure,** performed as part of ADR-017 §13 step 6: after `reaper init --replace`, the operator updates the forwarder's accepted epoch and restarts it.
   The restart clears the in-memory snapshot, replay cache and sequence, and starts the 30 s hold-off. **ADR-017 §13 step 6 currently lists only the backend pin; adding the forwarder to
   that step is a consequential amendment, proposed here and not applied.**
4. **No accepted epoch configured, or an unparseable one, means destructive requests are refused** (`epoch_mismatch`); reads continue.
5. **Within the accepted epoch,** a snapshot is accepted only if its `seq` is **strictly greater** than the stored one, so a replayed or reordered snapshot is refused (`snapshot_regressed`).
   An authorization carries the same epoch and must match the **stored snapshot's** epoch as well as the configured one.
6. **`seq` must survive reaper restarts.** If it reset to zero when the reaper restarts while the forwarder keeps running, every later snapshot would be refused until the forwarder
   restarted: a self-inflicted deadlock. So the reaper **persists a per-epoch snapshot counter in its ledger** and resumes above it **[Proposed requirement on the reaper side]**; it must
   never publish a smaller or equal value within an epoch.
7. **Honest limits.** After a forwarder restart its stored `seq` is empty, so a **rolled-back** reaper database could publish a lower `seq` that the forwarder accepts. The forwarder is
   **not** the rollback detector. That protection is the reaper's refusal to go `ready` against the backend's newer checkpoint, the journal checkpoints, and the snapshots' short expiry
   (ADR-017 §13); the three-way rollback case ADR-017 already states as undetectable stays undetectable here. A regressed `seq` seen **while the forwarder stays up** is a useful alarm and
   is audited as `snapshot_regressed`.
8. **Authorizations do not carry a `seq`.** Replay is bounded by the nonce cache, the 30 s expiry and the boot id (§7 steps 6 and 9); the epoch only binds them to the right ledger.

**Status of §8A: accepted by the owner on 2026-12-26** (rules 1 to 5, the persisted counter of rule 6 as a requirement of the reaper contract, and the ADR-017 §13 step 6 amendment, now applied).

**What this adds to the tests (C-2):** an authorization or snapshot with a different epoch is refused even with a valid signature; no accepted epoch configured refuses destructive calls;
`seq` equal or lower is refused; a new epoch needs a restart with new configuration; a snapshot from the old epoch after the change is refused; epoch format other than 32 lowercase hex is
refused at parse; two snapshots racing with the same `seq` accept at most one.

## 9. Reaper-side counterpart (not the forwarder, specified so the contract is closed)

A `ForwarderDaemonPort` in the reaper package would implement `DaemonPort` over this protocol: `engine_id` = R1; `list_*` = R2/R3 with the mandatory filter; `inspect` = R4/R5
(returns `None` on 404); `remove(resource)` = **two** authorized requests for a running container (`kill`, then `remove`) and one for a network (`remove`), each with a fresh
nonce and ≤ 30 s expiry, signed under the authz domain with K3, with the snapshot republished whenever the ledger's active set changes and at least every 30 s while any
execution is active. It maps `PortUnavailable` to forwarder or daemon unreachable. The reaper never retries inside one authorization's lifetime in a way that reuses a nonce.

## 10. Limits and availability

| Limit | Value **[Proposed]** |
|---|---|
| Concurrent connections | per peer 4, global 8; excess closed immediately with no work done |
| Request head | request line ≤ 2 KiB, all headers ≤ 8 KiB |
| Body | only S1, ≤ 64 KiB |
| Daemon in-flight calls | ≤ 2 |
| Idle and slow-client timeouts | head within 2 s, body within 5 s; then close |
| Replay cache | bounded entries (for example 4096) with eviction by expiry; **when full, destructive requests are refused**, never allowed |
| Audit rate limit | rejections are rate-limited per reason; counters are exact and are what the reaper reads |

Unauthorized or abusive connections cannot starve authorized cleanup because they cost a parse and are closed first (ADR-017 §2.7).

## 11. Audit and counters

Structured record per rejection and per destructive action: wall time and boot time, request id, peer UID (PID/exe informational), method, **path template** (not raw
URL), reason code, the 64-hex object ID where parsed, and for actions the outcome and the daemon status. **Never logged:** request or response bodies, headers,
authorization bytes, signatures, environment, labels beyond the ownership keys.

Reason codes **[Recorded]**: `peer_uid_denied`, `not_allow_listed`, `bad_object_id`, `size_exceeded`, `no_authorization`, `auth_signature_invalid`, `auth_expired`,
`auth_replayed`, `auth_object_mismatch`, `snapshot_missing_or_expired`, `snapshot_regressed`, `engine_id_mismatch`, `installation_label_missing`, `execution_not_active`,
`kind_mismatch`, `daemon_unavailable`. **Additions proposed here:** `bad_request_framing`, `holdoff_after_restart`, `snapshot_signature_invalid`, `snapshot_expired`,
`object_absent`, `replay_cache_full`, `domain_not_accepted`, `epoch_mismatch`. Per-reason counters are exposed to the reaper, which raises `degraded` on a sustained rate.

## 12. Compromise analysis (what changes if a part is compromised)

| Compromised | Can | Cannot, because |
|---|---|---|
| Backend | Nothing through the forwarder | Cannot connect (UID, no ACL); a leaked descriptor carries no valid authorization; cannot write snapshots |
| Creation broker | Nothing through the forwarder | Not the reaper UID; no K3 |
| Reaper (K3) | Sign authorizations for objects whose labels match the signed snapshot | The forwarder's independent label check bounds it to objects of this installation that the **reaper's own snapshot** marks active; it cannot create, exec or read secrets (§6) |
| Forwarder | Issue destructive calls the daemon permits to its ACL grant, and see reduced inspect data | It holds no key, and the daemon ACL grants only the socket; it is a separate UID with no other reach |
| Daemon owner | Falsify everything the forwarder reads | Out of scope: R-6, recorded |
| Host root | Everything | Out of scope: single-host deployment |

K3 compromise reaches **every K3 context** (attestations, authorizations, snapshots, no-assessment attestations); this spec does not claim otherwise (ADR-019 B.5, B.6).

## 13. Implementation plan and tests

### 13.1 Order (backlog item C), each step host-free unless stated

1. **C-1, signing domains and models:** the two domain constants beside `SIGNING_DOMAIN`, `Authorization` and `IntentSnapshot` closed models, signer helpers for the reaper side
   and verifier helpers for the forwarder side, using the existing `RecordSigner` and verifier with the domain parameter. **Negative tests for every domain pair** (attestation,
   authorization, snapshot, no-assessment), and the "forwarder rejects the attestation domain" case.
2. **C-2, forwarder core as pure code:** the request parser and allow-list (§5), the pipeline (§7), the snapshot store (§8), the replay cache, the clock abstraction, and the inspect
   reduction (§6), driven by a **fake daemon client** and a **fake clock**. This is where nearly all tests live.
3. **C-3, `ForwarderDaemonPort`** in the reaper against an in-process forwarder (§9), plus its tests.
4. **C-4, service and sockets (needs a disposable host):** the unit, the two sockets, ACL grants, hardening, and the **WP-5 qualification** with test processes as each of the five
   service UIDs and an unrelated UID (ADR-017 §2.9). Not claimed until run.

### 13.2 Test list (host-free, through `scripts/run_tests.sh`)

Allow-list: every rejected request class, path-normalization and encoding tricks, query-parameter repetition and unknown keys, forbidden headers, duplicate headers, bodies on
non-S1 rows, `Transfer-Encoding`, oversized heads. Pipeline: each refusal at its step with its code; nonce **not** consumed on an early refusal and consumed once on success;
replay refused; expiry in the past, future beyond 30 s, wrong boot id; restart hold-off; snapshot missing, expired, regressed, wrong installation; engine ID mismatch; label
missing; execution not active; kind mismatch; a `kill+network` authorization; two requests racing on one nonce. Signing: cross-domain and cross-kind negatives, wrong key, wrong
`key_id`, tampered payload, non-canonical encoding, extra fields. Reduction: env, cmd and mounts never present in the output, even when the fake daemon returns them. Limits: replay
cache full refuses; connection caps. Anything needing a real socket, real ACLs or a real daemon is a **disposable-host test** and is not claimed passed until run.

## 14. Open and unverified, and decisions needed

**Open and unverified**
- Label immutability after creation on the real daemon, and `404` semantics for already-removed objects (WP-5).
- Epoch handling is now **proposed in §8A**; it needs the reaper-side persisted snapshot counter and an amendment to ADR-017 §13 step 6, neither done.
- Whether the Docker daemon at the pinned API version accepts exactly the forwarded requests and responses as assumed, including `DELETE ...?force=1` on a running container.
- Behaviour under daemon restart: the socket node is recreated and ACLs re-applied by the drop-in [Measured]; the forwarder's reconnect behaviour is untested.
- The S1-c guest-channel transport (§3.2) is a hypothesis only.
- Response-size and timeout values are provisional.

**Decisions (owner, 2026-12-26)**
1. Approved as the prerequisite for **C-1 (host-free signing layer) only**; not for any service implementation.
2. §6 inspect and list reduction: **accepted as a requirement.**
3. `issued_boot_id` in the snapshot (§4.3): **accepted.**
4. Wire shapes (§4.4): **accepted** (`X-CS-Authorization`, `POST /_cs/snapshot`).
5. Epoch ordering: **extract and propose now** (done: §8A); the proposal itself awaits review.
6. §10 limits: **accepted as provisional,** to be tuned on a disposable host.

**Decisions on §8A (owner, 2026-12-26): all accepted.**
1. Rules 1 to 5: one operator-pinned `accepted_ledger_epoch` per forwarder (32 lowercase hex), no ordering across epochs, no learning from snapshots, strict `seq` within an epoch, `epoch_mismatch` on mismatch.
2. Rule 6: the persisted per-epoch snapshot counter in the reaper ledger is a required part of the reaper contract.
3. ADR-017 §13 step 6: the operator pin step covers the forwarder as well as the backend (applied as a dated amendment).

## 15. Limits of this draft

Documentation only. No code was written or changed and no host was touched. The wire shapes, limits, extra reason codes, the inspect reduction and the field types are
proposals; the pipeline order, domains, allow-list rows, authorization fields, snapshot fields (apart from `issued_boot_id`), account model and failure posture come from the
existing ADRs. Nothing here enables `real`, changes a flag, or claims a control exists.
