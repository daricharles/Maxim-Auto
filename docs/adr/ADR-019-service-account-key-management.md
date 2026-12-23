# ADR-019: Service-account Secret Management

**Status:** Proposed (design only; no store, dependency or provisioning exists; revised 2026-12-21 after review, WP-0)
**Date:** 2026-12-21
**Amends:** ADR-011 (narrowed for `system_unix`; see "Relationship to ADR-011")
**Preserves:** ADR-009 (broker model), ADR-014, ADR-015
**Related:** ADR-017, ADR-018

## Context

ADR-011 chose the OS keyring (libsecret via `secret-tool`) with `CYBERSENTINEL_SECRET_<REF>`
environment overrides. That fits a backend running as the desktop user inside a login session.
Under ADR-014 the backend runs as the `cybersentinel` service account with no login session (the rootless
daemon is owned by a different account, ADR-014 Amendment 2, and does not affect this ADR).

**The desktop keyring is unsuitable for the service account because:**

1. Secret Service is a per-user D-Bus session service. A `nologin`, linger-only service
   account has no session bus and no unlocked collection; `secret-tool` fails or blocks on an
   unlock prompt that nobody can answer.
2. The keyring is unlocked by the **desktop user's** login. Reading it from the service
   account would mean giving that account access to the desktop user's session, which reverses
   the isolation ADR-014 exists to create.
3. Desktop-user processes can read their own keyring. If provider keys lived there, any
   process the user runs (including a compromised browser) could read keys that the backend
   is meant to hold privately.
4. Env overrides put secrets into `/etc/cybersentinel/backend.env` or process environments,
   readable through `/proc/<pid>/environ` and `systemctl show` by anyone with access, and
   inherited by child processes. Not acceptable for production.

## Decision

### 1. Mechanism: backend-owned encrypted file store with a systemd-delivered key

Considered mechanisms (detailed in "Alternatives"): system Secret Service, gpg/pass, kernel
keyring only, external Vault, `systemd-creds` only, plaintext file. The choice is an
**application-level encrypted secret store** at `/var/lib/cybersentinel/secrets/`:

- One file per secret reference, `0600`, owner `cybersentinel`, in a `0700` directory, written
  atomically (temp file in the same directory, fsync, rename, fsync directory).
- Each file holds an envelope: `{format_version, ref, secret_version, created_at,
  wrapped_dek, nonce, ciphertext, aad_hash}`.
- **Data-encryption key (DEK)** per secret version, random 256-bit, from the OS CSPRNG;
  **authenticated encryption with AES-256-GCM**. A unique 96-bit nonce is used for every
  encryption under a given DEK (random nonces are safe because each DEK encrypts exactly one
  plaintext, once; a DEK is never reused for a second encryption, and a re-wrap encrypts the DEK, not
  the secret). The **authenticated associated data** binds `format_version`, `ref`, `secret_version`
  and the KEK generation, so an envelope cannot be authenticated under a different ref, version or
  format. AEAD authenticates the envelope's contents; it does **not** by itself prevent replacement
  by an older, genuine envelope (see §3A).
- **Strict envelope validation, fail closed:** unknown `format_version`, wrong field set or
  lengths, a `ref`/version in the header that disagrees with the file name or AAD, a nonce or tag of
  the wrong length, trailing bytes, or any authentication failure rejects the envelope with a
  generic error (no oracle), an audit event, and an unusable provider. There is no "try another
  format" fallback and no partial plaintext.
- DEKs are wrapped by a **key-encryption key (KEK)**. The KEK is **not stored in the data
  directory**. It is delivered to the process as a systemd credential:
  `LoadCredentialEncrypted=kek:/etc/cybersentinel/credentials/kek.cred` (encrypted to the host
  key, optionally sealed to TPM2 PCRs where present) and read from
  `$CREDENTIALS_DIRECTORY/kek` (a root-mounted tmpfs visible only to the unit). The credential is
  not an environment variable and does not appear in `systemctl show`.
- At rest therefore: ciphertext on disk, the KEK only in the unit's credential mount and in
  process memory, and the wrapping bound to the host (and TPM if available).

#### Encryption dependency decision (Q-S-1): recommended, **pending explicit user approval**

The backend today has **no** cryptography dependency (`backend/pyproject.toml`). The recommended
decision is:

- the Python **`cryptography`** package (maintained, widely audited, provides AES-256-GCM and, for
  ADR-017 attestations, Ed25519);
- AES-256-GCM as above; a random 256-bit DEK per secret version; a unique nonce per encryption;
  AAD binding reference, version and format; strict envelope validation; fail-closed authentication
  failure handling.

**This is a proposal, not an authorization.** No dependency is added, `pyproject.toml` and lockfiles
are untouched, and nothing is installed. Adding it requires an explicit user decision under AGENTS.md
(WP-0), including a compatibility check against the project's Python version and the pinned lock.
**AES-256-GCM and Ed25519 remain the preferred mechanisms and there is no weaker or unsigned fallback.** If
the dependency is not approved, any alternative (for example an external tool such as `systemd-creds` or
`age` run as a subprocess, which has argv and process-inspection consequences) requires a **separate security
review** before it is adopted; Ed25519 attestation signing and authorization (ADR-017) share the same
decision.

### 2. Access restrictions

- Only the `cybersentinel` account reads the store. `cybersentinel-reaper` has **no** access
  and needs none; desktop user, other accounts and root-in-container have none. File modes plus the
  unit's `ReadWritePaths` and `InaccessiblePaths` govern the rest.
- The store is opened only by the `SecretStore` implementation selected for `system_unix`.
  In `system_unix`, `CYBERSENTINEL_SECRET_*` environment overrides are **disabled** and a set
  value is logged as a warning (name only) and ignored.
- Core dumps disabled for the unit (`LimitCORE=0`), and `PR_SET_DUMPABLE` cleared, so memory
  holding the KEK/DEK is not trivially dumpable. Unit hardening already sets
  `NoNewPrivileges` and an empty capability set (ADR-014 deploy templates).

### 3. Lifecycle

- **Creation:** only via the provisioning endpoint (§4). The server generates `secret_version = 1`,
  the DEK and the envelope. Plaintext handling follows "Memory handling" below.
- **Retrieval:** in-process only, by the LLM manager at request time and by the broker. Never
  returned over any HTTP route, never logged, never in exception text (`redact_secrets` stays on the
  logging path as defence in depth).
- **Rotation:** the protocol in §3A (high-water mark first, then the new envelope, then commit).
  KEK rotation re-wraps all DEKs under a new KEK generation (online, one file at a time, recorded in
  a journal so a crash leaves each file readable by exactly the old or the new generation), then
  retires the old KEK credential; envelope copies wrapped under a retired KEK generation can no
  longer be decrypted.
- **Revocation:** delete the envelope (atomic unlink + fsync directory), mark the reference
  `revoked` in the version state (§3A) so a restored copy is rejected, drop cached plaintext, and
  revoke every broker token derived from that `ref` (ADR-009). Provider-side revocation is the
  operator's act and is stated in UI copy; the backend does not claim it.
- **Failure:** corrupt envelope, bad AAD, unknown format, rollback detected: fail closed with a safe
  error, provider unusable, audit event (`secret_integrity_failure` or `secret_rollback_detected`).

#### Memory handling

Secret plaintext in a Python process cannot be reliably erased: `str` and `bytes` objects are
immutable, may be copied by the runtime, the allocator or libraries, and can reach swap. This ADR
therefore makes **no guarantee of memory erasure**. It requires, as risk reduction:

- minimise the **lifetime** of plaintext and the number of copies; pass it only to the code that
  needs it;
- prefer **mutable buffers** (`bytearray`/`memoryview`) where practical and zero them on a
  best-effort basis, understanding this does not reach every copy;
- release references promptly; do not cache plaintext beyond one provider request except where
  the provider client requires it, and then for the shortest practical time;
- never log, persist, put in exceptions, argv, environment or labels;
- core dumps disabled, process inspection restricted (§7), swap and `mlock` policy documented as a
  host risk.

#### 3A. Version high-water mark and rollback detection

AEAD authenticates **an** envelope; it cannot tell a current envelope from an older genuine one
that an attacker (or a bad restore) put back. Authenticated version fields help only if the
expected version is known from somewhere that the file itself does not control. Therefore:

- **Authoritative state.** A table `secret_versions(ref, high_water_version, revoked,
  kek_generation, updated_at)` in the backend database (a store different from the envelope
  directory, covered by ADR-016 backup/migration protection) records, per reference, the highest
  version ever committed and whether the reference is revoked.
- **Checked before decryption.** The envelope header (`ref`, `secret_version`, `format_version`) is
  read and validated **first**; if `revoked`, or `secret_version < high_water_version`, the envelope
  is rejected **without attempting decryption**, an audit event `secret_rollback_detected` is
  written, and the provider is unusable until the operator re-provisions. If the version equals the
  high-water mark, the envelope is authenticated and decrypted. If it is **greater**, it is
  authenticated and decrypted and, only on success, the mark is raised (this occurs after a crash
  or database restore, §below).
- **Rotation and crash recovery** (order is part of the contract):
  1. commit `pending_version = n+1` in the database (fsync);
  2. write the new envelope atomically (temp, fsync, rename, fsync directory);
  3. commit `high_water_version = n+1`, clear pending;
  4. remove the old version file.
  Crash after 1: envelope n is still current (equals the mark); on restart a pending record with no
  authenticating file is cleared. Crash after 2: envelope n+1 is above the mark, authenticates, and
  raises the mark. Crash after 3: leftover old file is removed at startup. In no ordering can an
  older envelope become acceptable.
- **A restored older envelope** (single directory restored, tampering, wrong snapshot) is **rejected**
  (version below the mark) and reported; it is never used even though it authenticates.
- **Backup and restore preserve version state.** Backups capture the database (including
  `secret_versions`) and the envelope directory as one *set* with a manifest of `ref -> version`.
  Restoring onto a live system merges `secret_versions` by **maximum**, so restoring an older set
  deliberately makes older secrets unusable; the operator must re-provision (which creates a higher
  version). Restoring onto a new host additionally fails because the KEK is host-bound.
- **Limits, stated plainly.** If the database (including `secret_versions`), the envelope directory
  and every other state are rolled back **together**, or an attacker controls the service account
  and edits both, an older valid envelope is accepted. KEK-generation retirement narrows the window
  (old-generation envelopes become undecryptable after a KEK rotation) but is not a trust anchor.
  An independent anchor (TPM2 NV counter, off-host record) is out of scope here and shares the open
  question Q-9 of ADR-017. Protection is against partial rollback and mistakes, not against a
  fully privileged local adversary.

### 4. Desktop-to-backend provisioning and consent

- A write-only operation: `PUT /api/v1/secrets/{ref}` (create/rotate), `DELETE
  /api/v1/secrets/{ref}` (revoke), `GET /api/v1/secrets/{ref}/status` returning only
  `{ref, exists, version, updated_at}`. There is no read route.
- **Both of the following are required for create, rotate and revoke, and either failing refuses
  the request:**
  1. **Valid peer credentials:** a real `SO_PEERCRED` check that the connecting UID is the intended
     desktop user (ADR-015 amendment; roadmap WP-1). This proves *which UID* connected.
  2. **The existing ADR-016 controlling-session authorization:** the request carries the active
     controlling-session proof that ADR-016 uses for stop/reset and change requests. Peer-credential
     UID verification **alone does not prove** the request came from the controlling desktop
     session: any process of the same desktop user would pass UID verification.
- Callable only on the UDS (`system_unix`). Other clients on the socket are refused.
- **Reference validation (path traversal and unintended file selection).** `{ref}` must match
  `^[a-z0-9][a-z0-9_-]{0,63}$` exactly (no dots, slashes, NUL, whitespace, case folding or Unicode
  normalisation), **and** must be an already-registered credential reference (a row the backend
  created, e.g. for an `llm_providers` entry): clients cannot create arbitrary references. File
  names are produced only from the template `<ref>.v<decimal version>.env.json` and opened relative
  to a held directory descriptor with `O_NOFOLLOW`/`O_DIRECTORY` semantics (no path joining of
  user text, no symlink following, ownership and mode verified); an entry that is not a regular file
  owned by the service account is rejected.
- Explicit user consent in the UI: a dialog naming the provider, the destination ("stored on this
  machine under the CyberSentinel service account; not readable by this desktop user afterwards"),
  and a confirm control. The desktop never keeps the secret after the request completes (no Tauri
  store, no local storage, no log), consistent with AGENTS.md.
- Migrating existing desktop-keyring secrets is a **separate, user-initiated re-entry**. No
  automatic export. Bulk import from old environment variables/files is not provided.

### 5. Provider credentials and the LLM broker (ADR-009 preserved)

- Provider API keys stay in the backend process. The LLM manager resolves `credential_ref`
  from the store at call time. `llm_providers` continues to store only the opaque reference.
- The broker model of ADR-009 is unchanged: tool containers never see provider keys; each
  child execution gets an **execution-scoped, short-lived broker token** bound to
  `(execution_id, assessment_id, engagement_id, provider_id, model_id)`.
- Broker tokens are generated from a CSPRNG, held **in memory only** (not in SQLite, files or logs),
  expire at the execution deadline or on stop (whichever first), and are revoked on stop,
  cleanup, provider secret revocation and backend restart (a restarted backend has no tokens, so
  any previously issued token is invalid by construction). A hash of the token (not the token) may
  appear in audit events.
- The token reaches the container through the per-execution UDS transport / broker
  mechanism, **not** through environment variables or argv, preferring a file descriptor or
  a socket path with `0600` ownership of the mapped UID (mechanism per the existing
  UDS design; implementation pending in the broker wiring).

### 6. Keeping secrets out of assessment containers

- No provider key, KEK, DEK, session credential or reaper wire key in any container
  environment, mount, label, build arg or image layer. Build args are refused for secrets.
- Labels and names carry no secret material (relevant to ADR-017: labels are logged).
- Build-time network credentials (private package indexes) are out of scope and unsupported
  in system mode until a separate ADR; tools needing them are `unsupported`.
- The analyzer and report generator redact before persistence as today.

### 7. Environment variable and process-inspection risks

| Risk | Control |
|---|---|
| `/proc/<pid>/environ`, `systemctl show -p Environment` | No secrets in env; `EnvironmentFile` holds only non-secret settings (already the `backend.env.example` rule) |
| `/proc/<pid>/cmdline`, `ps` | No secrets on argv; no subprocess receives secrets by argument |
| Core dumps and swap | `LimitCORE=0`, dumpable cleared; swap and `mlock` policy documented as a host risk; **no guarantee of memory erasure** (see §3 Memory handling) |
| Same-UID readers | The service account runs only the backend; `ptrace_scope` ≥ 1 and `ProtectProc=invisible`/`ProcSubset=pid` on the unit |
| Child processes | Children (docker CLI) get a scrubbed environment; the Docker CLI never receives provider keys |
| Logs | `redact_secrets` plus structured logging fields allow-list; never log request bodies of secret routes |

### 8. Backup and recovery

- Database backups (ADR-016 online backup API) contain only `credential_ref` strings, not
  secrets. Backups of `/var/lib/cybersentinel/secrets/` contain ciphertext only; **without the
  KEK credential they are useless**, and **with a copied KEK credential on another host they are
  also unusable if host-bound** (host key/TPM).
- Consequence: restoring to new hardware requires re-provisioning provider keys (documented as
  expected behaviour, not a defect). A host reinstall that regenerates the host key loses the
  KEK; the operator re-enters provider keys.
- An optional passphrase-wrapped KEK export for disaster recovery is **not provided** in this
  design (it would create an offline copy of the KEK); recorded as Q-S-2.
- Restores never lower the version state: `secret_versions` is merged by maximum (§3A). Restoring
  an older set deliberately leaves older secrets unusable until the operator re-provisions.
- Backup set integrity: the manifest `ref -> version` is stored with the set so a partial restore is
  detected before use.

### 9. Audit logging without secret values

Events: `secret_created`, `secret_rotated`, `secret_revoked`, `secret_access_denied`,
`secret_integrity_failure`, `kek_rotated`, `broker_token_issued`/`revoked`. Fields: ref, version,
actor session id, execution id (for tokens), outcome, reason. Never value, never ciphertext, never
token, never even a prefix. Reads for ordinary LLM calls are counted per window, not logged
individually, to avoid a high-volume side channel.

## Relationship to ADR-011

- **ADR-011 remains in force** for the desktop-user backend (`development_tcp`, managed dev
  mode and the packaged user-session case): OS keyring primary, env override for dev/headless.
- **ADR-011 is superseded for `system_unix`**: the service backend uses the ADR-019 store; the
  keyring and env overrides are not used there, and env overrides are rejected at startup.
- ADR-011's principle (no plaintext secrets in SQLite, frontend, logs, reports, containers)
  is preserved and strengthened. ADR-011's header is amended to point here (documentation only;
  see "Amendments").

## Consequences

- A new secret-handling component and (pending approval, Q-S-1) a new dependency need review.
- A database table `secret_versions` and a migration are required (WP-2); not added here.
- Provider keys entered after cutover are inaccessible to the desktop user by design.
- Host-bound KEK complicates machine migration (accepted).
- Another route family needs peer-credential and session binding.

## Alternatives rejected

- **Desktop keyring accessed by the service:** reasons in Context. Rejected.
- **System libsecret/gnome-keyring on the service account:** needs a session bus and unlock;
  headless unlock secrets are a bootstrap problem. Rejected.
- **gpg/pass:** requires an unattended private key = the same problem as the KEK, plus a
  heavier surface. Rejected.
- **Kernel keyring only:** not persistent across reboot; usable as a runtime cache later.
- **`systemd-creds` alone:** credentials are provisioned to a unit, not written by the app at
  runtime; fits the KEK, not per-provider rotation by the user. Used for the KEK only.
- **External Vault/KMS:** against local-first MVP and AGENTS.md infrastructure rules.
- **Plaintext file `0600`:** protects only against other accounts; any backup, snapshot or
  disk image leaks keys. Rejected.

## Implementation status

Not implemented. No store, no routes, no credential file, no dependency added.
