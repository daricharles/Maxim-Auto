# DRAFT: signing-key custody (ADR-019 scope extension)

**Status:** APPLIED 2026-12-26 as documentation only (uncommitted, awaiting owner review of the diff): ADR-019 Part B, with
cross-references in ADR-017 §7 and ADR-020 §6.5 and §15. Owner decisions recorded: D-1 Part B in ADR-019; D-2 A1 allowed as a
weaker documented fallback; D-3 root-run key tool; D-4 K3 one key with distinct domains; D-5 dual-condition phase switch
with a separate spec; D-6 no backups or escrow; D-7 TPM2 open; D-8 Ed25519 everywhere. This file is the review record; if it
differs from ADR-019 Part B, the ADR governs. No code, migration, control flag, host or VM is touched. `real` stays denied; `MockExecutionAdapter` is untouched; the controls
manifest flags stay `False`.

Labels used below: **[Repo]** read from the repository today; **[ADR]** stated by an existing ADR; **[Proposed]** my
proposal; **[Unverified]** I have not checked it and you should not rely on it.

## 0. Scope finding: ADR-019 does not currently cover signing keys

[Repo] ADR-019's text is "Service-account Secret Management": provider API keys, the AES-256-GCM secret store, the KEK
delivered as a systemd credential, broker tokens. It contains **no section on Ed25519 signing keys**. ADR-017 §7 and
ADR-020 §6.5 both defer signing-key custody to it ("as in ADR-019", "ADR-019 key management"), and ADR-020 lists it as
unresolved decision 8. So this draft is not a revision of existing ADR-019 text; it is **new content that ADR-019 (or a
successor) must hold**. See decision D-1.

Related stale text [Repo]: ADR-019 Q-S-1 / ADR-017 Q-10 call the `cryptography` dependency "pending explicit approval".
`backend/pyproject.toml` already declares `cryptography>=46.0.0,<47.0.0`, and the broker and reaper protocol code uses
it. The ADR text should be updated to say so.

## 1. Signing-key inventory

One key per holding account, each with distinct signing domains for distinct message kinds [Repo: `signing.py` and the
reaper models already take a domain prefix; `key_id` = SHA-256 of the raw public key].

| Id | Key | Holder (account) | Signs | Verified by (pinned public key) | Status |
|---|---|---|---|---|---|
| K1 | Backend record key | `cybersentinel` | Provision records and launch records (domain `cybersentinel.creation-broker.v1`) [ADR-020 §6.5] | Creation broker, from root-owned broker config | Protocol code exists; no key loading or custody |
| K2 | Broker receipt key | `cybersentinel-creator` | Provision receipts [ADR-020 §7.2]; **proposed:** phase-switch requests (new domain) | Backend, from root-owned backend config; **proposed:** the phase-switch component | Protocol code exists; no custody |
| K3 | Reaper key | `cybersentinel-reaper` | Cleanup attestations (domain `cybersentinel.reaper.v1`) [ADR-017 §7]; destructive-request authorizations to the forwarder [ADR-017 §2] | Backend (pinned `key_id` plus fingerprint); forwarder (pinned) | Protocol code exists; no custody |
| K4 | Phase-switch key | the new root-owned phase-switch component | **Proposed:** signed phase acknowledgements (assessment or build) | Creation broker and backend | **Does not exist; the component is unspecified** (ADR-020 §18.1) |

Not custody problems, listed so they are not forgotten:
- **In-process permit HMAC** [Repo: `launch_permission.py`]: random per backend process, memory only, never persisted.
  A restart invalidates every permit. No custody needed; it must never be reused as a persistent key.
- **Provider keys, broker tokens, the secret store's KEK** [ADR-019]: already covered. Broker tokens are memory-only.
- **Host credential secret** (`/var/lib/systemd/credential.secret`): root-owned, systemd's; the root of trust for A2 below.

K3 is [ADR-017]'s single reaper key serving two purposes (attestations, forwarder authorizations). Domain separation
prevents cross-use of a signature, but a K3 compromise affects both. See decision D-4.

## 2. Custody options

Property that frames all options: **the account that holds a key can always ask it to sign.** A hardware module protects
the key from being *copied*, not from being *used* by a compromised holder, unless each use needs a human, which is
incompatible with an autonomous assessment. So custody options differ on theft and leakage, not on misuse; misuse is
bounded by the **verifier-side policy and account separation** that ADR-017 and ADR-020 already specify (see §4).

| | A1. Service-owned key file | A2. systemd encrypted credential (host-bound, TPM2-sealed where present) | B. Hardware-backed (TPM2 or token, non-exportable) | C. External KMS/Vault |
|---|---|---|---|---|
| How | `0600` file in a `0700` directory owned by the holding account | Root-created `.cred` under `/etc/cybersentinel/credentials/`; delivered to the unit via `LoadCredentialEncrypted=` into a unit-only tmpfs; the account never sees a file with the key | Key generated inside the device; the account calls the device to sign | Network service signs or releases keys |
| Other local account reads it | No (mode and owner) | No | No | No |
| Stray copy: backup, snapshot, file leak | **Exposes the key** | Protected: ciphertext bound to the host key | Protected | Protected |
| Full disk image stolen offline | Exposed | Exposed **unless TPM2-sealed** (the host key lives on the same disk) | Protected (non-exportable) | Protected |
| Holder compromised at runtime | Key copyable and usable | Key in process memory: copyable and usable | **Usable, not copyable** | Usable |
| Root compromised | Lost | Lost | Usable; copy still prevented | Usable |
| Unattended boot | Yes | Yes | Yes for TPM; a token must stay attached | Needs network and credentials |
| Fits Ed25519 (decided in ADR-017/020, already coded) | Yes | Yes | **[Unverified]** TPM2 and many tokens favour ECDSA P-256; Ed25519 support varies by device and firmware. Choosing B may force P-256 and a rewrite of the signing layer | Depends |
| New dependency or infrastructure | None | None (systemd) | Device driver or PKCS#11 library | A service; against AGENTS.md "no major infrastructure" and ADR-019's rejection |
| Single-host Linux fit | Good | Good | Only if the host has the hardware | Poor (local-first) |

**Assessment.**
- C is rejected on existing grounds (ADR-019 "Alternatives rejected", AGENTS.md, local-first).
- B gives the best protection against key *copying* but cannot be assumed on the target host, may not support Ed25519,
  and does not improve resistance to a compromised holder. Keep it as a **later hardening option**, not the default, and
  record that choosing it may mean moving the protocol to P-256, a decision to make deliberately, not by accident.
- A1 versus A2: A2 is no harder to operate and removes the key from any backup or directory listing, but its protection
  against *disk* theft depends on TPM2 being present. Without a TPM, A2 mainly defends against stray copies, which is
  still the most likely leak path. It must be said plainly in the UI and docs that it is **not** protection against a
  stolen full disk without a TPM.

## 3. Lifecycle

**Generation.** [Proposed] A root-run provisioning tool (`cybersentinel-keys`, not yet written) generates each key from the OS
CSPRNG with `cryptography`, pipes it straight into `systemd-creds encrypt` so no plaintext key file ever exists, installs
the `.cred` root-owned, and prints the public key and `key_id` fingerprint. This **differs from ADR-017 §7**, which has the
reaper generate its own key; the reason is that with A2 the holding account should never own a key file at all. See D-3.

**Pinning.** [ADR-017 §7, extended] The operator compares the printed fingerprint with the verifier's view out-of-band,
then installs the public key and `key_id` into the verifier's **root-owned, read-only** pin file
(`/etc/cybersentinel/pins/`). No trust-on-first-use. Every pin change is an audit event. Pin files load at startup only;
changing them needs a controlled restart, consistent with the sticky startup clamp (ADR-020 §6.8). The backend's readiness
gate already refuses `real` on invalid pins [Repo: `pinned_keys_invalid`].

**Rotation.**
- K1, K2, K4 sign short-lived messages (records ≤ 60 s, boot-bound, single-use nonces). Rotation is: generate, pin the new
  key alongside the old for one maximum record lifetime, switch the signer at restart, then drop the old pin. No
  historical verification is needed.
- K3 attestations are stored and re-verified later (immutable projections carry `key_id`). Rotation follows ADR-017 §7:
  the old key signs a rotation statement, the operator pins the new key, old public keys stay in the verification set
  with a validity window.

**Revocation.** Remove the pin and restart the verifier. For K3, record a `revoked_at`; attestations by that `key_id` after
that instant are not trusted and are queued for forensic review (ADR-017 §7). A revoked key is never re-pinned.

**Backup and recovery.** [Proposed, consistent with ADR-019 §8] **Private keys are never backed up.** Public pins and
key-history records are part of the configuration backup. Loss of any key means: generate a new one, operator re-pin.
K1 or K2 loss makes `real` unavailable until re-pinned; K3 loss makes the reaper `degraded` and starts no new executions
(ADR-017 §7); K4 loss leaves the host in the **deny-all** egress state, never the relaxed one. There is no escrow.

**Checks at startup and use.** Holder verifies key credential presence, and for A1 only: owner, mode `0600`, directory
`0700`, link count 1, regular file. Any failure clamps `real` for the life of the process. No weaker or unsigned fallback
exists anywhere.

**Audit events (no key material):** `signing_key_generated`, `signing_key_pinned`, `signing_key_rotated`,
`signing_key_revoked`, `signing_key_check_failed`, `phase_switch_requested` / `phase_switch_applied` / `phase_switch_refused`.

## 4. Threat model: what each compromise reaches

| Compromised | Obtains | Cannot do (and why) |
|---|---|---|
| **Backend** (`cybersentinel`, K1, provider secrets in memory) | Mint provision and launch records [ADR-020 §6.5 states this] | Exceed the broker's own policy (items 4 to 7 and re-inspection); forge a receipt (no K2); forge a cleanup attestation (no K3); change the egress phase (no K2, no K4) |
| **Creation broker** (`cybersentinel-creator`, K2, daemon socket) | Create containers on the runtime account's daemon; forge receipts; sign a phase request | Reach the network while the root-owned backstop is deny-all; **relax the backstop on its own, if the phase component also demands the reaper's attestation (proposal below)**; forge attestations (no K3); mint backend records (no K1) |
| **Reaper** (`cybersentinel-reaper`, K3) | Forge `verified` attestations (hiding leaked resources); sign forwarder authorizations | Create containers; sign records or receipts; exceed the forwarder's allow-list (stop, kill, remove by full id of labelled objects) |
| **Phase-switch** (root service, K4) | Relax or tighten the egress backstop | Nothing beyond root, which it already is: **it is root-equivalent**, so keep it tiny (two verbs, no network listener, no parsing of untrusted content) |
| **Host root** | Everything | Out of scope: single-host deployment, one failure domain, stated plainly |

**Closing a gap [Proposed].** Without a rule, the broker (K2) could relax the deny-all backstop while it also controls
containers. Therefore the phase component should **relax only when it holds both** (a) a fresh signed request from K2,
and (b) a fresh signed **reaper attestation that no assessment-class resource is registered**, and it re-asserts deny-all
before any assessment resource is created. The reaper is independent of the broker, so a broker compromise cannot satisfy (b).
The component, its account, its message formats and the exact check are **not yet specified** and need their own ADR-020
section before any implementation.

## 5. Recommendation

1. **Scope:** extend ADR-019 with a "Part B: service signing keys" section (it is the document the other ADRs already
   cite), and correct its title/filename mismatch and the stale Q-S-1/Q-10 text.
2. **Default custody: A2**, systemd encrypted credentials, host-bound, **TPM2-sealed where a TPM is present**. A1 is
   permitted only as a documented fallback for hosts without usable `systemd-creds`, with the owner/mode/link checks and
   the UI stating the weaker protection. If neither can be provided, `real` is unavailable. B is recorded as a future
   hardening path that may require moving to P-256.
3. **Generation:** root-run tool, no plaintext key file; amends ADR-017 §7's "reaper init" wording.
4. **Granularity:** one key per holding account (K1 to K4), distinct domains per message kind; K3 keeps serving
   attestations and forwarder authorizations unless you want them split.
5. **Backups:** private keys never backed up; recovery is re-pin.
6. **Phase switch:** adopt K4 and the dual-condition relax rule, specified in its own section before any code.

## 6. Decisions I need from you before updating ADR-019

| # | Decision | My recommendation |
|---|---|---|
| D-1 | Put signing-key custody in ADR-019 as a new Part B, or in a new ADR (e.g. ADR-021)? | Part B in ADR-019 |
| D-2 | Default custody A2 (with TPM2 sealing where present); is A1 an acceptable fallback, or must `real` be unavailable without `systemd-creds`? | A2 default; A1 fallback allowed, with the weaker protection stated |
| D-3 | Keys generated by a root-run tool (no plaintext file; changes ADR-017 §7 wording) or by each account? | Root-run tool |
| D-4 | One key per account (K3 serves attestations and forwarder authorizations), or split K3 into two keys? | One key per account |
| D-5 | Accept the phase-switch dual-condition rule (broker request plus reaper attestation) and a root-owned phase-switch component, to be specified separately? | Yes |
| D-6 | Private keys never backed up; recovery by re-pin, no escrow? | Yes |
| D-7 | Does the target host have a TPM2 (the spike VM is VirtualBox; I did not check for one)? Is hardware custody (B) a goal or only a later option? | Later option |
| D-8 | Stay with Ed25519 everywhere, even if that rules out some hardware? | Yes; revisit only if you choose B |

**Not decided or measured here:** which concrete account runs the phase-switch component; whether `systemd-creds` and a
TPM2 are available on any real target host; Ed25519 support in specific TPMs or tokens [Unverified]; the provisioning tool's
interface; multi-host or remote deployment, which would need a different custody model.
