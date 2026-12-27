# Lab install templates (L0: written, never run on a host)

**Status: partly verified.** Session A (2026-12-26) ran the forwarder units and `cybersentinel-keys` on `wp0s-lab`; see "Session A results". Everything else is untested.

Originally: Everything here was written without access to `wp0s-lab` and has
never run under systemd, nft, runc or AppArmor. Host-free unit tests cover the Python behind it
(`backend/tests/test_forwarder_service.py`, `test_phase_switch_service.py`,
`test_cs_runc_wrapper.py`, `test_lab_templates.py`). The c0 posture of the lab host is
`operator_attested_lab (unverified)`. This directory does not make `real` execution possible: the
control flags stay `False` and `real` stays denied.

| File | Installs to |
|---|---|
| `units/cybersentinel-forwarder.{socket,service}` | `/etc/systemd/system/` |
| `units/cybersentinel-phase-switch.{socket,service}` | `/etc/systemd/system/` |
| `units/cybersentinel-creation-broker.{socket,service}` | `/etc/systemd/system/` (**never run on a host**) |
| `units/cybersentinel-reaper{.service,-backend.socket,-broker.socket}` | `/etc/systemd/system/` (**never run on a host**) |
| `cs-runc/cs-runc` | `/usr/local/sbin/cs-runc` (root-owned, in the integrity set) |
| `etc/*.example` | `/etc/cybersentinel/` (copy to the real name, then edit) |
| `install.sh` | dry run by default; `--apply` as root; never overwrites, never starts anything |

## Review checklist (before any Session B)

1. Accounts exist: `cybersentinel`, `cybersentinel-creator` (K2), `cybersentinel-reaper` (K3,
   a guessed name), `cybersentinel-forwarder` (new). `install.sh` refuses otherwise.
2. `reaper_uid` and `broker_uid` in the configs are the real numeric IDs; `match.value` is the
   rootless runtime's UID (999 on the spike host).
3. Keys: `cybersentinel-keys generate` for K1-K4, pin files per verifier (forwarder: K3;
   phase-switch: K2 and K3), compare fingerprints out of band, then `check`.
4. K4 credential is `A2` (`systemd-creds`); the `LoadCredentialEncrypted=` line expects
   `/etc/cybersentinel/credentials/K4.cred`.
5. `cs-runc` registered in the **rootless** `daemon.json` (`runtimes` and `default-runtime`),
   `apparmor-profiles.list` created from the example, profiles loaded in the kernel.

## Unverified on the target (do not rely on these)

- nft: the `nft -j` JSON shape that `classify()` reads, atomicity of the `add/delete/ruleset`
  batch, and the path `/usr/sbin/nft`.
- `cs-runc`: the path `/usr/bin/runc`, that Docker 29 passes the OCI bundle in the usual way, and
  that runc surfaces the JSON written to `--log` in the Docker error.
- `systemd-creds` flags used by `cybersentinel-keys` (T1.4; Session B).
- Every hardening directive in the units against the real service (`SystemCallFilter`,
  `MemoryDenyWriteExecute` and `RestrictAddressFamilies` are the likeliest to need adjustment).
- `Before=user@999.service` ordering, and that deny-all is in place before the daemon starts.

## Socket access re-grant

The forwarder account needs access to `/run/user/999/docker.sock`. The spike found that a socket
ACL does **not** survive a rootless-daemon restart. A re-grant mechanism is still to be designed
and tested on the host (for example a path unit or a `docker.service` drop-in of the user manager
that re-applies one named-user ACL). Until then the forwarder will answer `503
daemon_unavailable` after every daemon restart. Never fall back to a group, a world-readable mode
or the rootful socket.

## Known limits

- The forwarder serialises calls to the core, so at most one daemon request is in flight.
- The forwarder exposes counters only as periodic journal lines.
- There is no c0 lab gate yet.
- The reaper service (`backend/app/reaper_service/`, three units and `etc/reaper.json.example`
  here) is host-free tested only (`test_reaper_service.py`). It serves two sockets, one per peer
  role (`backend`, `broker`; `LISTEN_FDNAMES`), checks `SO_PEERCRED` against each role's uid, signs
  with K3 in four domains (ack/attestation, forwarder authorization, intent snapshot,
  no-assessment) and runs the background loop: deadline and heartbeat sweeps, one cleanup pass per
  turn (10 s between passes of one execution), the forwarder snapshot (the port republishes on
  change and every 30 s; 5 s retry pause on failure) and a 60 s orphan sweep that only records.
  `FsRuntimeDirs` uses directory fds with `O_NOFOLLOW`, and leaves a directory alone whose
  device/inode differs from the one in the ack. The forwarder's `accepted_epoch` must be set to
  the ledger epoch (written to `<state_dir>/` at first start) before it will honour anything.
  Clients (host-free tested, `test_reaper_clients.py`): the creation broker talks to the reaper
  through `reaper_service/broker_client.py` (set `reaper_socket` and `k3_pin` in
  `creation-broker.json`; the K3 pin must list the reaper ack domain
  `cybersentinel.reaper.v1` and `cybersentinel.reaper-no-assessment.v1`; without them the broker
  keeps the fail-closed stub). The backend uses `services/real_launch/reaper_client.py`, pinned to
  the ledger epoch. The reaper's `describe` verb gives the backend its readiness view;
  `deployment_fingerprint` is required in `reaper.json` and `accepted_classes` defaults to empty,
  so `class_not_accepted` until an operator lists `real`.
  Epoch alignment (a root step, never done by a service):
  `python -m app.reaper_service.epoch --state-dir /var/lib/cybersentinel-reaper
  --forwarder-config /etc/cybersentinel/forwarder.json --phase-switch-config
  /etc/cybersentinel/phase-switch.json [--apply] [--replace]` shows the change by default, writes
  atomically after the real loader accepts it, refuses to replace a different pinned epoch without
  `--replace`, and restarts nothing. Restart the forwarder and phase switch afterwards.
  The backend's broker client (`services/real_launch/broker_client.py`, C-1) offers `hello`,
  `prepare` and `start`; `prepare` returns a receipt only after `verify_receipt` accepted it
  against a fresh `hello`. The broker answers `hello` for its backend account only, and refuses
  (so readiness denies) until `deployment_fingerprint` is set in `creation-broker.json` (it must
  equal the reaper's) and the daemon answers. `hello` reports `real_enabled`/`controls_hash`
  but grants nothing; `prepare`/`start` re-check the policy every time. Nothing is wired into the
  live launch path and nothing has run on the host.
  Slots and entries (repo-only so far): the broker binds the runtime-directory slot from the
  reaper's K3-signed grant (`creation_broker/slots.py`); output staging still refuses
  (`output_custody_unavailable`) until a custody that guarantees cleanup exists (U-1). Entry
  verification uses a new reaper verb pair (`observe_entries` for the backend, `verify_entries` for
  the broker; read-only, `lstat` only, open executions only). This is the "new reaper method"
  option of ADR-020 §7.8.4 and is still open as contract decision U-2. Observed must equal
  declared; any ACL, extra link or other owner fails closed (ACL grants are not assumed to work,
  §7.8.5). The reaper's `backend_uid` is how it names the backend as an entry owner.
  Output custody (U-1, repo-only so far): the reaper is the single owner of the per-execution
  output-staging directory (`staging_root`, a `0700` reaper-owned subdirectory of its state
  directory). It creates the directory together with the intent and grants its identity in the
  signed ack, rolls it back if the intent cannot be committed, and removes it in every cleanup
  pass (finish, stop, deadline, crash recovery); `runtime_files` is not clean until it is gone
  (`staging_remaining`), and a directory that is no longer the granted one is left alone
  (`staging_identity_changed`). Unaccounted directories are recorded, never deleted. The backend
  harvests only through the reaper (`harvest_list`, `harvest_read`: regular files only, single
  link, no ACL, bounded names/depth/size/count, nothing followed) into a **new** directory with
  hash checks, before it reports the execution finished. For the container to mount it, list the
  output handle in the broker's `per_execution_mounts` and set that handle's path to the same
  `staging_root` (the broker cannot read the directory and cannot check this: it is an operator
  invariant). **Not assumed to work**: the mapped-id access that lets the tool write into a
  `0700` directory (ADR-020 §7.8.5, ADR-017 Amendment 3), and removing files a mapped id owns in a
  subtree the reaper may not enter; both need the qualification session.
- The creation broker (`backend/app/creation_broker/`, units and `etc/creation-broker.json.example`
  here) is host-free tested only (`test_creation_broker_service.py`); it has never run under
  systemd or against a daemon. Its reaper port is the fail-closed `UnavailableReaper`, so a broker
  started today answers every `prepare` with `reaper_not_ready`. Runtime-directory and
  output-staging slots (`NoSlotProvider`) and entry verification (`NoEntryVerifier`) also refuse.
  It keeps requests and receipts in memory for one boot: after a restart `start` refuses with
  `execution_state_unknown`. It never removes, kills, execs or pulls; cleanup is the reaper's.
  `real_enabled` is `false` and `max_containers` is `0` in the example, so it denies by default.
  It needs a one-account ACL on the rootless daemon socket for `cybersentinel-creator` (same
  re-grant mechanism as the forwarder) and `broker_uid` in `phase-switch.json` set to that account.

## Session A results (wp0s-lab, 2026-12-26, c0 `operator_attested_lab (unverified)`)

Verified on the host (local containers only, all host changes reverted afterwards):
- Forwarder socket and service work under real systemd with the hardening in the unit
  (`systemd-analyze security`: 1.4 OK; no capabilities, `NoNewPrivs`, seccomp filter on).
- **Fix found:** `ProtectHome=yes` hides `/run/user` and caused `503 daemon_unavailable`; the unit now
  uses `ProtectHome=read-only`.
- **WP-5:** with socket mode `0600` owned by the reaper, every other account (forwarder, creator,
  cybersentinel, runtime, an ordinary user, `nobody`) gets EACCES from the kernel; the reaper cannot
  reach the daemon socket directly. The service-side `SO_PEERCRED` check is covered only by unit
  tests (it cannot be reached without loosening the socket).
- Reads: the label-filtered list returned only the installation's container; a nonexistent id gave 404.
  Inspect (R4) is not label-scoped by design: it returns the reduced document for any object.
- Destructive pipeline with a real K3 signature: kill and remove of a labelled container succeeded
  (204); foreign-labelled and unlabelled containers were refused (`installation_label_missing`) and
  survived; replay `auth_replayed`; gone object `object_absent` (404); wrong object
  `auth_object_mismatch`; no header `no_authorization`.
- Labels cannot be changed on an existing container (`docker update` has no label option; rename keeps them).
- `accepted_epoch: null` refuses every request with `epoch_mismatch` until an epoch is configured.
- **T1.4 (partly):** `systemd-creds encrypt/decrypt --name=K3 - -` worked for A2 key generation,
  `check`, `rotate` (with a signed statement) and `promote`.
- **ACL re-grant:** the existing user-level drop-in (`ExecStartPost=setfacl ...` for the forwarder and
  creator) re-applied the ACLs after a rootless-daemon restart; the forwarder answered 200 again.
  That drop-in is owned by the runtime account itself, not root; a root-owned
  `/etc/systemd/user/docker.service.d/` would be stricter and is untested.

Not verified: the phase-switch unit and `nft`, `cs-runc`, hold-off timing under load, the reduction of `/info` (the
full document is returned).

## Session B results (wp0s-lab, 2026-12-27, c0 `operator_attested_lab (unverified)`)

All host changes were reverted afterwards (the nft ruleset matched the baseline apart from Docker's packet
counters). The VM has no TPM2 (`systemd-analyze has-tpm2`: partial, no firmware), so A2 credentials are
protected by the host key only.

**Phase switch (real `nft`)**
- The `nft -j` JSON shape and `/usr/sbin/nft` work as assumed (nft 1.1.6). Deny-all on start; `meta skuid 999 drop`
  blocks a uid 999 connection to a local listener and leaves other accounts alone.
- Signed relax (K2 request + K3 attestation) applied; the K4 ack verified and its table digest matched the
  rendered relaxed ruleset. Second relax `already_relaxed`; replay refused; `deny_all` verb applied with a verified ack,
  its replay still applied (no ack, `request_replayed`).
- Timer expiry with no traffic: back to deny-all on its own (60 s limit, applied after 61 s).
- SIGKILL of the service while relaxed: deny-all within 0.32 s (the `ExecStopPost=` run); `systemctl stop` while
  relaxed: deny-all. There is a sub-second relaxed window after a crash.
- Drift: table deleted externally restored in 0.4 s; rule flushed externally restored in 1.0 s.
- Accounts other than the broker (995, 993, 992, an ordinary user, `nobody`) got EACCES at the socket.
- 35 re-applications of deny-all while a uid 999 probe ran: 0 connections got through (small sample).
- `LoadCredentialEncrypted=K4:...` works: the service signed acks with the delivered key.
- **Fix found:** under `Type=simple`, `Before=user@999.service` only orders the fork. The unit is now `Type=notify`
  and the service sends `READY=1` (`app/core/sd_notify.py`) only after deny-all is read back. With
  `Type=notify`, three restarts of both units in one transaction started the switch 200-320 ms before `user@999`.
  A real reboot was not tried (lingering is on for the runtime account, so `user@999` starts at boot).

**`cs-runc`**
- Registered in the rootless `daemon.json`; Docker shows the refusal text (`cs-runc refused: annotation_missing`,
  `profile_not_approved`, `annotation_malformed`), so the `--log` JSON reaches the user.
- **Fix found:** inside the rootless user namespace the wrapper sees host root as the overflow uid (65534) and uid 0
  is the daemon account, so a plain "owned by uid 0" check refused everything (`profile_list_unavailable`).
  `owner_trusted()` now trusts uid 0 only in the host namespace, and only the overflow uid inside a user namespace.
  Not covered: a file owned by some other unmapped host account, and the writability of parent directories.
- Four-part check on a running container: `HostConfig.Runtime = cs-runc`, the annotation, host
  `/proc/<pid>/attr/current = cs-tool-v1 (enforce)`; `AppArmorProfile` in inspect stays empty, as measured before.
- Canary: under `cs-tool-v1` the write failed (rc 1) and the control profile `cs-canary-control` allowed it (rc 0);
  `--security-opt apparmor=unconfined` did not override the annotation. **A `deny` rule is not logged unless it is
  `audit deny`**; with `audit deny` the kernel log had exactly one `apparmor="DENIED" profile="cs-tool-v1"` record per run.
- Not tested: the integrity attestation of `cs-runc` and `runc`, and runs of the real tool profile.

**`systemd-creds` and the key tool**
- `encrypt` and `decrypt` with `--name=KN - -` work; a blob decrypts only under its own name. `rotate`, `promote`
  and `revoke` worked for K2 (A1), K3 and K4 (A2). `revoke` leaves `check` failing ("revoked but still installed")
  until the key is replaced, as designed.
- The first A2 use created `/var/lib/systemd/credential.secret`; it was removed at cleanup.

## c0 host class (operator-attested lab)

`real` needs the host-class record `/etc/cybersentinel/host-class.json` (root-owned, mode 0644, one hard
link, no symlink) and an owner-set engagement lab flag. The record is an *operator's assertion* that the
host is disposable, holds no real data and has no route to production or management networks. The code
cannot verify any of that, so every report and screen says `host_boundary: operator_attested_lab
(unverified)`, never "isolated" or "verified". The record expires within 90 days and is bound to
`/etc/machine-id`; a missing, unsafe, expired, malformed or machine-mismatched record is class `none`.
The broker (`host_class_path`) re-reads it on every `prepare` and `start`, and a launch spec must carry the
same class, record digest and lab flag. Set `C-VMBOUNDARY` and `real` remain untouched: this gate only adds
a refusal. The engagement lab flag is `engagements.lab_host_attested` (migration 0026, default 0 = deny). The owner
sets it through `PUT /engagements/{id}/lab-flag` only while the engagement is a draft; it is audited, and
database triggers freeze it once the engagement is active or any launch decision exists. The fence reads it
through `SqlLabFlagReader` (unreadable means unset, which denies), and `SqlFenceRecorder` re-checks it before
appending the permitted fence decision.

## Fenced launch wiring (backend side; not reachable from any request path yet)

`services/real_launch/factory.py` builds the pipeline's collaborators from one validated config
(broker and reaper-backend sockets, K1 as a systemd credential or an owner-only `0600` file, the root-owned
K2 pin, daemon id, deployment fingerprint, the pinned ledger epoch, the transport mode and the optional host
class path). It contacts no peer and refuses on any doubt. The startup clamp is built from the real controls
manifest, whose flags are all `False`, so `real` stays clamped off (`controls_unmet`); the factory sets no
`accepted_classes`.

After the backend sees a scan stop, `FencedLaunchService.finish(execution_id, scan_stopped=True,
destination=...)` harvests the output through the reaper **first** (the reaper's cleanup removes the staging
directory) and then requests cleanup. Cleanup is requested even if the harvest fails or is cancelled, and a
refused or failed cleanup request is reported. Without `scan_stopped=True` nothing happens.
