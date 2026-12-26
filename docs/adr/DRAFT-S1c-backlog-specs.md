# DRAFT: backlog specifications (`cybersentinel-keys`, phase switch, K3 forwarder signing domain)

**Status:** Draft specifications; **owner decisions 6 to 10 of 2026-12-26 are applied below** (marked **[Decided]**). Other proposals still await review. **Documentation only.** Nothing here is implemented, installed or tested. No code, migration, control
flag or `MockExecutionAdapter` change; **`real` stays denied** and every required-control flag stays `False`. These specs close the "unspecified" items
that ADR-019 Part B (B.3, B.4), ADR-017 §2.3 and §7, and ADR-020 §18.1 left open. Specifying them is not permission to build them: ADR-020 §18 still says
not to start broker, reaper or egress implementation.

**Owner decisions recorded (2026-12-26):** K3 forwarder domains accepted (C.2); the phase-switch no-assessment attestation uses its own domain (B.5, C.2); the
relaxed state is limited to a provisional 900 s, root-configured, never beyond the authorized window (B.6); the key tool is `scripts/cybersentinel-keys` plus a backend library
module (A.2); backlog order is **C, then A, then B** (D). Amendments to ADR-018 and ADR-020 record the same decisions.

**Evidence tags.** **[Measured]** = observed on `wp0s-lab`. **[Recorded]** = stated in a project ADR or in the code I read. **[Unverified]** = depends on a
tool or behaviour I have not checked on a target host (notably `systemd-creds`, TPM2, and `nft` details beyond the one measured rule). **[Proposed]** = a
design choice made here; the owner has not decided it.

**Inputs read for this draft:** ADR-019 Part B (D-1 to D-8, B.1 to B.6), ADR-017 §2.3 and §7, ADR-020 §18.1, and the existing code constants:
`app.creation_broker.signing` (`DOMAIN = b"cybersentinel.creation-broker.v1\x00"`, message = `domain + kind + 0x00 + payload`, `key_id` = SHA-256 of the raw
public key, a `RecordSigner` that takes the domain as a parameter) and `app.reaper.models.SIGNING_DOMAIN = b"cybersentinel.reaper.v1\x00"`. **No forwarder code
exists** in `backend/app` (only references in the reaper engine and ports).

---

## A. `cybersentinel-keys`: the root-run key tool (ADR-019 B.3, D-3)

### A.1 Purpose and non-goals

Generate, install, pin-prepare, rotate and revoke the service signing keys K1 to K4, with **no plaintext key file under A2** and no key ever readable by a
different service account. It replaces ADR-017 §7's `reaper init`. It does **not** sign anything, hold keys after exit, back keys up, or escrow them (D-6).

### A.2 Identity and placement **[Proposed]**

- Runs **only as root** (`geteuid() == 0`, else refuse). Not a service, no listener, no daemon; an operator or installer runs it by hand.
- **[Decided]** Entry point `scripts/cybersentinel-keys`, with the logic in a small library module under the backend (alongside `creation_broker` and `reaper`) so it
  can be tested host-free. Only the CLI wrapper touches real directories.
- Dependency: `cryptography` (already declared, `>=46.0.0,<47.0.0`). **No new dependency.**

### A.3 Verbs

| Verb | Effect | Refuses when |
|---|---|---|
| `generate --key K1\|K2\|K3\|K4 [--mode a2\|a1]` | Generates an Ed25519 key from the OS CSPRNG, installs it per mode, prints the public key (base64 of the raw 32 bytes) and `key_id` | The key already exists (never overwrites; rotation is a separate verb); the holder account does not exist; the directory modes are wrong; the chosen mode is unavailable |
| `show --key Kn` | Prints public key and `key_id`, **never** private material | The key is absent |
| `pin-file --key Kn --verifier <name>` | Writes the root-owned, read-only pin file for a verifier from the public key. The operator **has already compared the fingerprint out of band** (see A.6) | The fingerprint argument is missing or does not match the stored public key |
| `rotate --key Kn` | Generates a new key beside the old (K1, K2, K4: short-lived messages) or writes a rotation statement signed by the old key (K3; attestations are re-verified later) | The old key cannot sign (K3); a rotation is already pending |
| `revoke --key Kn` | Records `revoked_at` in the key-history record and removes the verifier pin. A revoked key is never re-pinned | The key is absent |
| `check` | Read-only checks of §A.7 for every key; exit non-zero on any failure; prints no key material | n/a |

Every verb is non-interactive when given its arguments, prints no secret, and exits with a distinct non-zero code per refusal class.

### A.4 Modes

- **A2 (default):** private key bytes are piped straight into `systemd-creds encrypt` (no plaintext key file ever exists on disk), producing a root-owned
  `.cred` under `/etc/cybersentinel/credentials/`; the holder's unit loads it with `LoadCredentialEncrypted=` into a unit-only tmpfs. Sealed to TPM2 where
  present **[Unverified]**. Exact `systemd-creds` flags and whether the host supports it are **[Unverified]**; `check` must detect "unavailable" rather than assume.
- **A1 (documented weaker fallback, D-2):** a key file owned by the holder, mode `0600`, in a `0700` directory, link count 1, regular file, created with
  `O_CREAT|O_EXCL|O_NOFOLLOW` and written atomically. Protects against other local accounts only (ADR-019 B.2).
- **Neither available:** the tool refuses. There is no third mode, no unsigned and no shared-secret fallback.

### A.5 Files, owners and modes **[Proposed, to be qualified]**

| Path | Owner | Mode | Contents |
|---|---|---|---|
| `/etc/cybersentinel/credentials/<key>.cred` (A2) | `root:root` | `0600` | Encrypted credential |
| `<holder dir>/<key>.pem`-style file (A1) | holder account | `0600` in a `0700` directory | Raw private key |
| `/etc/cybersentinel/pins/<verifier>/<key>.pub.json` | `root:root` | `0644`, directory `0755` | `{key_id, public_key, domain, created_at}` |
| `/etc/cybersentinel/keys/history.jsonl` | `root:root` | `0644`, append-only | `{event, key_id, key, at, operator}`; **no key material** |

All writes use a temporary file in the same directory and an atomic rename. The tool never follows symlinks and refuses if any path component is not owned by root.

### A.6 Pinning flow

1. `generate` prints `key_id` and the public key.
2. The operator reads the verifier's expected fingerprint from a **separate channel** (the install record or the printed screen) and runs
   `pin-file ... --fingerprint <key_id>`.
3. The tool installs the pin only if the fingerprint equals the stored public key's `key_id`. **No trust-on-first-use.**
4. Pin files are loaded by the verifier at startup only; a change needs a controlled restart (ADR-020 §6.8 sticky clamp).

### A.7 `check`

For each key: credential present and loadable (A2), or owner, mode, directory mode, link count and file type correct (A1); pin file present, root-owned,
read-only, with a `key_id` equal to the SHA-256 of the pinned public key; no stray private-key file for an A2 key; the history record is append-only and
has no gaps. A failure is reported; the readiness gate (ADR-020) separately clamps `real`.

### A.8 Audit events (no key material)

`signing_key_generated`, `signing_key_pinned`, `signing_key_rotated`, `signing_key_revoked`, `signing_key_check_failed` (ADR-019 B.3).

### A.9 Tests it must have (host-free, through `scripts/run_tests.sh`)

Run against temporary directories with a fake `systemd-creds` and a fake root check: refuses non-root; refuses overwrite; refuses wrong modes and symlinks;
A1 file is created exclusively with the right mode; A2 path never writes a plaintext key (assert no file contains the key bytes); `pin-file` refuses a wrong
fingerprint; `check` fails on each tampering case; output never contains private-key bytes. Anything that needs real `systemd-creds` or a TPM is a **disposable-host
test, not a unit test**, and is not claimed passed until run.

### A.10 Open and unverified

TPM2 on the target (D-7); `systemd-creds` availability and flags; Ed25519 in TPMs; what happens to a sealed credential after hardware change; the install-time
step that creates the holder accounts (ADR-014) must exist first.

---

## B. The root-owned phase-switch component (ADR-019 B.4, ADR-020 §18.1)

### B.1 Purpose and what it may change

Switches the **runtime's egress backstop** between **deny-all (assessment)** and **relaxed (build)**. It may change **only** the runtime account's rule in its
**own** `nft` table. It has **no authority** over scope, targets, engagements or policy [Recorded, ADR-020 §18.1]. Deny-all is the **default and the failure
state**.

### B.2 Identity **[Proposed]**

- A small root-owned program run as a systemd service, **no network listener**, one Unix socket reachable by **one** peer account (the creation broker,
  `cybersentinel-creator`), `SO_PEERCRED` checked, and the socket mode and ACL as narrow as possible.
- It is root-equivalent, so its surface is minimal: **two verbs**, no parsing of untrusted content beyond fixed-size, length-prefixed, schema-validated
  messages, replay protection as in ADR-020 §6.9.
- It holds **K4** (ADR-019 B.1). It verifies **K2** and **K3** against root-owned pins. It never holds K1, K2 or K3 private keys.

### B.3 The `nft` table **[Measured rule; the rest Proposed]**

- One dedicated table in the `inet` family, loaded at boot **before the runtime daemon's unit** (ordering dependency), containing an output-hook chain with a
  rule `meta skuid <runtime uid> drop` **[Measured on `wp0s-lab`: blocked container IPv4 and DNS, left the Docker API and `none`-network containers working]**.
- **Deny-all is the table's default content.** "Relax" means removing or replacing that one rule's effect for the build phase; "tighten" restores it.
- The match key is a **parameter**, not a literal: `skuid` today; under the S1-c VM shape a host-owned network device (`iifname`/`oifname` of the VM's tap
  device **[Unverified]**). The spec of the component does not change between the two.
- If the table is missing, unloadable or in an unknown state, the component **restores deny-all or refuses to start**; it never leaves a relaxed state.

### B.4 The two verbs

| Verb | Caller | Requires | Effect |
|---|---|---|---|
| `relax(phase=build, execution_id)` | broker | **both** (a) a fresh request signed by **K2** in a new, distinct signing domain, and (b) a fresh **reaper attestation signed by K3** that **no assessment-class resource is registered** for this installation and daemon | Relaxes the backstop for the build phase |
| `deny_all()` | broker, or the component itself (timer, boot, any error) | A K2-signed request (or no request, when the component acts on its own) | Restores deny-all; **idempotent; always allowed**; always re-asserted before the broker creates any assessment-class resource |

The reaper is independent of the broker, so a compromised broker cannot satisfy (b) [Recorded, ADR-019 B.4].

### B.5 Messages **[Proposed]**

All use the existing format: `domain + kind + 0x00 + canonical payload`, Ed25519, `key_id` = SHA-256 of the raw public key, strict closed models, size caps.

| Message | Signed by | Domain **[Proposed]** | Payload |
|---|---|---|---|
| Phase request | K2 | `cybersentinel.phase-request.v1\x00` (proposed) | `{installation_id, daemon_id, execution_id, phase, nonce (128-bit), issued_boot_id, expires_boot_ns (≤ 30 s), request_seq}` |
| No-assessment attestation | K3 | **[Decided]** `cybersentinel.reaper-no-assessment.v1\x00` (its own domain; `cybersentinel.reaper.v1\x00` is not reused) | `{installation_id, ledger_epoch, daemon_id, assessment_resources_registered: 0, attestation_seq, issued_boot_id, expires_boot_ns (≤ 30 s), ledger_head_hash}` |
| Acknowledgement | K4 | `cybersentinel.phase-ack.v1\x00` (proposed) | `{request_nonce, phase_applied, applied_boot_ns, table_digest}` |

**[Decided]** The attestation is **not** carried under `cybersentinel.reaper.v1`: a separate domain means a verifier that knows only one domain can never be tricked into accepting
the other, even if `kind` handling has a bug. The phase request and acknowledgement domains remain proposals.

### B.6 Freshness, replay, state

- Boot-bound: each message names the issuing `boot_id`; expiry is on the component's own `CLOCK_BOOTTIME`. After a restart it **refuses `relax` for 30 s**
  (as the forwarder does), so anything captured earlier has expired.
- A nonce replay cache in memory; `request_seq` must increase per installation; a reused nonce, an old sequence or a different `execution_id` is refused.
- It keeps the **last applied phase** and the table digest in memory and re-reads the real `nft` state before acting; the real state wins, not its memory.
- **[Decided] Relaxed state is time-bounded:** a **provisional maximum of 15 minutes (900 s)**, set by the **root-owned service's own configuration** (not by the broker, the
  backend or any message), after which the component restores deny-all by itself. It **never exceeds the authorized execution window** and never extends it (ADR-020 §6.6, §6.8);
  where the window is shorter, the shorter value wins. The value is provisional and is revisited after a build-phase measurement on a disposable host.

### B.7 Lifecycle contract with the broker and reaper

1. Deny-all at boot, before the daemon starts.
2. For a build-phase pull: the broker sends `relax`; the component verifies K2 request + K3 attestation + its own re-read of the `nft` state; applies; K4 ack.
3. After the build phase: the broker sends `deny_all`; the component applies and acks.
4. **Before creating any assessment-class resource**, the broker must hold a K4 ack for `deny_all` that is newer than the last `relax`. The broker's independent
   validation (ADR-020 §6.5) refuses otherwise.
5. Emergency stop and reaper loss: the component restores deny-all on a signal from the reaper's attestation path or on its own failure.

### B.8 Failure behavior

Every failure leaves **deny-all**: loss of K4 or either pin, a bad signature, an expired message, a missing table, an `nft` error, a crash, a restart. The
component never relaxes on partial evidence. Loss of the reaper attestation (b) means no `relax`, so the build phase cannot start; that is the intended
direction.

### B.9 Audit events

`phase_switch_requested`, `phase_switch_applied`, `phase_switch_refused` (ADR-019 B.3), each with request nonce, caller, reason code and table digest, **no key
material**. Every switch is audited (ADR-020 §18.1 item 2).

### B.10 Tests (host-free where possible)

Message parsing, domain separation (a K3 attestation cannot verify as a phase request and the reverse), freshness, replay, restart-clamp, state-machine
transitions and "relax needs both signatures" are unit-testable with a **fake `nft` driver**. Applying real `nft` rules needs a disposable host and is **not
claimed tested** until run. The existing measured fact (one `skuid` drop rule) is the only host-verified piece.

### B.11 Open and unverified

The component's account and unit hardening; the maximum relaxed duration; whether `nft` replace operations are atomic enough for this use on the target
kernel; behavior on a host with another firewall manager; the VM-device key under S1-c; what the broker does while `relax` is pending.

---

## C. The K3 forwarder signing domain (ADR-017 §2.3, ADR-019 B.1)

### C.1 Problem

K3 (the reaper's key) signs two kinds of messages: **cleanup attestations** (verified by the backend) and **forwarder authorizations** (verified by the
forwarder, which authorizes destructive `kill` and `remove`). ADR-019 D-4 keeps it **one key, two domains**. The attestation domain exists in code
(`SIGNING_DOMAIN = b"cybersentinel.reaper.v1\x00"`). The **authorization domain is "named when the forwarder is specified"**, and the forwarder is not
written. This section names it.

### C.2 Domains **[Decided: the four K3 domains below]**

| Context | Domain | Verifier |
|---|---|---|
| Cleanup attestation (exists) | `cybersentinel.reaper.v1\x00` | Backend |
| Forwarder destructive authorization | `cybersentinel.reaper-forwarder-authz.v1\x00` **[Decided]** | Forwarder |
| Forwarder intent snapshot | `cybersentinel.reaper-intent-snapshot.v1\x00` **[Decided]** | Forwarder |
| Phase-switch no-assessment attestation (B.5) | `cybersentinel.reaper-no-assessment.v1\x00` **[Decided]** | Phase-switch component |

Rationale for separate domains over separate `kind`s: a verifier that only knows one domain cannot be tricked into accepting a message from another, even if
a bug in `kind` handling exists. The cost is one more constant and one more `RecordSigner`/verifier instance per context. The format (domain, kind, 0x00,
payload) and `key_id` rules are unchanged.

### C.3 The authorization message (from ADR-017 §2.3, unchanged)

Signed over `{installation_id, ledger_epoch, execution_id, daemon_id, action, kind, object_id (64-hex), nonce (128-bit), issued_boot_id, expires_boot_ns
(≤ 30 s)}`. The forwarder verifies: signature against the **pinned K3 public key and `key_id`**; expiry on its own `CLOCK_BOOTTIME` and boot id; the nonce
against an in-memory replay cache; and that the HTTP request's `object_id` and `action` equal the authorization's. After a forwarder restart it refuses
destructive requests for 30 s.

### C.4 The intent snapshot (from ADR-017 §2.3 item 4)

Signed over `{ledger_epoch, seq, installation_id, daemon_id, active_execution_ids[], expires_boot_ns (≤ 60 s)}`. The forwarder keeps only the highest-`seq`
verified snapshot for the current epoch and rejects older or differently-keyed ones. It is a **separate domain** from the authorization so a snapshot can
never be presented as an authorization.

### C.5 Cross-domain requirements

- A signature made in one domain **never verifies** in another: a required **negative test** for every pair (attestation ↔ authorization ↔ snapshot ↔
  phase attestation).
- The forwarder **does not accept the attestation domain** at all, and the backend **does not accept** the authorization or snapshot domains.
- All four contexts use the **same K3 key and the same pin**, so the pin file records the **set of domains** the key may sign in, and a verifier loads only its
  own. K3 compromise reaches every context (ADR-019 B.5 and B.6); this spec does not claim otherwise.
- **S1-c effect:** unchanged. The forwarder and K3 stay on the host; a guest never holds them.

### C.6 Code touch points **[Proposed; none edited by this draft]**

Where a future implementation would add the constants and instances: next to `SIGNING_DOMAIN` in the reaper package, and the forwarder (not yet existing). The
existing `RecordSigner` and verifier already take the domain as a constructor parameter, so no signing-layer rewrite is implied.

### C.7 Tests (host-free)

Domain-separation negative tests for all pairs; authorization expiry and replay; snapshot `seq` monotonicity and epoch handling; the forwarder refuses an
attestation presented as an authorization and the reverse; a message re-signed under the wrong domain fails; canonical-encoding strictness (reuse the
existing `ClosedModel` rules).

### C.8 Open

The forwarder's own specification, which is still **not written** and is a prerequisite for implementing C.

---

## D. Decisions (owner, 2026-12-26) and the backlog order

1. **Specs approved as the basis for later implementation planning, not implementation.** ADR-020 §18 still says not to start broker, reaper or egress implementation.
2. **C.2 domain names: accepted** (forwarder authorization, intent snapshot).
3. **B.5: the no-assessment attestation uses its own domain, `cybersentinel.reaper-no-assessment.v1\x00`.**
4. **B.6: provisional 900 s maximum relaxed duration**, root-configured in the phase-switch service, never exceeding the authorized execution window.
5. **A.2: `scripts/cybersentinel-keys` plus a backend library module,** for host-free tests.
6. **Backlog order: C (K3 forwarder signing domains), then A (`cybersentinel-keys`), then B (phase switch).** C is host-free and extends existing code; A needs a disposable host
   only for `systemd-creds`; B needs the most host work. The forwarder's own specification (a prerequisite for implementing C) is **still unwritten** and is the next
   documentation item before C can start.

## E. Limits

Docs only; no host was touched. `systemd-creds`, TPM2 and `nft` behavior beyond the one measured `skuid` rule are unverified. Decisions 6 to 10 are recorded above; the remaining domains, file paths and verbs are proposals. Nothing here changes a control flag or enables `real`.

## Confirmation note (2026-12-26)

The `promote` verb is implemented (`backend/app/keytool/`). The accounts `cybersentinel-reaper` and `cybersentinel-forwarder` and the rotation domain `cybersentinel.key-rotation.v1\x00` are owner-confirmed; see `DRAFT-S1c-ADR-revision-notes.md` §6. The `systemd-creds` flags remain unverified until a host session.
