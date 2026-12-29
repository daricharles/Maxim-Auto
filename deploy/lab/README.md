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

## Host prerequisite for `internal_only` runs

The creation broker gives an `internal_only` run a per-execution `--internal` network with `icc=false`.
The rootless daemon refuses to create it unless the kernel's bridge netfilter is present: with the
`br_netfilter` module not loaded, `POST /networks/create` fails with `stat /proc/sys/net/bridge/
bridge-nf-call-iptables: no such file or directory` and the broker's `prepare` returns
`daemon_status_500` (Session H). Load it deliberately (`modprobe br_netfilter`) and, when finished,
unload only that module with `rmmod br_netfilter`: `modprobe -r` also removes a dependency such as
`bridge` that has become unused, which deletes existing bridge devices (it removed the rootful
`docker0` in Session H). Record `lsmod | grep bridge` before loading. Do not set
`DOCKER_IGNORE_BR_NETFILTER_ERROR`: it removes the inter-container restriction the broker asks for.
Whether `http-probe` still needs this network is decided in ADR-020 §22.13.

## Review checklist (before any Session B)

1. Accounts exist: `cybersentinel`, `cybersentinel-creator` (K2), `cybersentinel-reaper` (K3,
   a guessed name), `cybersentinel-forwarder` (new). `install.sh` refuses otherwise.
2. `reaper_uid` and `broker_uid` in the configs are the real numeric IDs; `match.value` is the
   rootless runtime's UID (999 on the spike host). The examples use the wp0s-lab layout:
   `cybersentinel` 995 (`backend_uid`), `cybersentinel-creator` 994 (`broker_uid`),
   `cybersentinel-forwarder` 993, `cybersentinel-reaper` 992 (`reaper_uid`), runtime 999.
   Always confirm with `id <account>` on the target; ids differ per host. The broker's
   `controls_hash` must equal the backend's controls-manifest hash, or `prepare` refuses with
   `controls_hash_mismatch`; `host_class_path` must be set, or it refuses with
   `host_boundary_unavailable`. The reaper refuses every intent (`class_not_accepted`) until
   `real` is in its `accepted_classes`, which stays empty while `real` is denied.
3. Keys: `cybersentinel-keys generate` for K1-K4, pin files per verifier (forwarder: K3;
   phase-switch: K2 and K3), compare fingerprints out of band, then `check`.
4. K4 credential is `A2` (`systemd-creds`); the `LoadCredentialEncrypted=` line expects
   `/etc/cybersentinel/credentials/K4.cred`.
5. `cs-runc` registered in the **rootless** `daemon.json` (`runtimes` and `default-runtime`; e.g.
   `"runtimes": {"cs-runc": {"path": "/usr/local/sbin/cs-runc"}}`, then restart the user `docker`
   service). Until the daemon reports that path the broker refuses with `attestation_not_ok`),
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
  output-staging directory (`staging_root`, a `0700` reaper-owned directory; with ACL grants configured it is its
  own state directory, `/var/lib/cybersentinel-reaper-staging`, never inside the ledger's). It creates the directory together with the intent and grants its identity in the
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

## Session C results (wp0s-lab, 2026-12-27, c0 `operator_attested_lab (unverified)`)

Real reaper, forwarder, phase switch and creation broker under systemd, with real K1–K4 keys, on the lab host. A local, loopback-only fixture was used and there were no external targets. `real` stayed denied: `accepted_classes` empty, every control flag `False`, `MockExecutionAdapter` untouched. The reboot test (Step 10) was deferred and was not run. The root-owned drop-in comparison was not run. The host was reverted afterwards (see the end).

**Verified**
- Real account ids on the host: `cybersentinel` 995, `-creator` 994, `-forwarder` 993, `-reaper` 992, `-runtime` 999. The example configs guess others (e.g. reaper `broker_uid` 991), so edit them per host. `install.sh` dry run and `--apply` create no accounts, overwrite nothing and start nothing.
- Keys: K1 (file), K2/K3/K4 (`systemd-creds`, host-key protected, no TPM2). Pins are created and `check` passes. The K3 pin lists all four reaper domains.
- Socket isolation: each account reaches only its own sockets. The backend reaches the reaper-backend and creation-broker sockets, the creator reaches the reaper-broker and phase-switch sockets, and the reaper reaches the forwarder. The forwarder, runtime, `nobody` and an unrelated account reach none.
- Epoch: a forwarder snapshot is refused (403) until `accepted_epoch` is set, as designed. After aligning with the epoch tool, snapshots succeed. A wrong expected epoch gives `ledger_epoch_mismatch`.
- Deployment fingerprint is identical in the reaper, broker and backend hellos. A mismatch gives `deployment_fingerprint_changed` or `daemon_mismatch`. The production clamp reports `controls_unmet`.
- Broker `prepare` with the production config gives `class_disabled`. With a test-only overlay the refusal chain was observed in order: `resource_limit_exceeded`, `attestation_not_ok`, `host_boundary_unavailable`, `image_absent`, then success (runtime dir, container created with `cs-runc`, staging slot, all 0700 and reaper-owned).
- Host-class matrix on the real host (all as expected): missing, valid, 90 days accepted, 91 days refused, expired, not yet valid, other machine, group/world-writable, wrong owner, hard link, symlink, malformed, changed assertion text.
- Harvest drill (real reaper): `observe_entries` identity matches. `harvest_list` accepts plain files and subdirectories and rejects hidden names, ACL files, symlinks and hard links. `harvest_output` writes files 0600 and dirs 0700 with sha256 verified, and refuses an existing destination.

**Findings (repo gaps, not fixed here)**
1. **Broker containers are never recognised as owned by the reaper.** `creation_broker/build.py::labels_for` does not set `cybersentinel.owner=creation-broker` or `cybersentinel.runtime_kind`, but `reaper/ownership.py::ownership_problem` requires both. After `execution_finished` the container survived and the final state was `ownership_unknown` / `unowned_resource`. This blocks cleanup of every real container until the broker stamps both labels (and the reaper's intent must record the same `runtime_kind`).
2. The reaper does not refuse `register_intent` when `real` is not in `accepted_classes`. Only the broker's `real_enabled` and the backend's `LiveReadiness` stop it.
3. The broker needs `controls_hash` and `host_class_path` in its config. Without `host_class_path` it reports `host_boundary_unavailable` even with a valid record. The example config should carry both.
4. The broker reports `attestation_not_ok` until `cs-runc` is registered in the rootless daemon's `daemon.json` (`runtimes.cs-runc.path`).
5. Staging objects created by the mapped container uid (e.g. a 0700 subdirectory, host uid `200000+N-1`) cannot be removed by the reaper, giving `staging_remaining` / `ownership_unknown`. Confirmed on a real host.

**§7.8.5 qualification (plain `docker run`, default runc, as the daemon account)**
- The rootless daemon cannot bind-mount a reaper-owned 0700 directory (`daemon_status_400`). Granting the daemon account alone is not enough: the mapped container uid also needs access.
- With a named ACL for the mapped host uid the container can read the file and list the directory. `connect()` to a unix socket through a read-only bind mount works, and entries created after start are visible.
- A named ACL changes the `ls` mode through the mask, and a later `chmod` zeroes the mask. This conflicts with the independent entry verifier's rule of failing closed on any ACL (ADR-020 §21). Delegation candidate A needs a verifier amendment, or candidate B (`SCM_RIGHTS`). This stays an owner decision.
- `/etc/subuid` and the daemon's `uid_map` are world-readable.
- Not tested: confining the backend's grant to the single execution's directory.

**Not run**
- Step 10 (reboot), the root-owned drop-in comparison, crash/kill drills, emergency stop with deny-all confirmed, and expiry cleanup of an orphan intent.

**Revert (verified)**
Units, sockets, configs, keys, `/opt` trees, state and runtime dirs, the leftover container, the nft table `inet cybersentinel_egress`, `/usr/local/sbin/cs-runc`, the test harness, the `daemon.json` change (restored, daemon restarted, same daemon id), the apt packages (purged) and the `systemd-creds` host secret were all removed. The pre-existing user docker drop-in `10-acl.conf` and its ACLs were left alone. The nft ruleset hash was not stable between runs because of rootful docker, so only the table list was compared (no `cybersentinel` table remains). The throwaway `claude-spike` account, its `authorized_keys` entry and `/etc/sudoers.d/claude-spike` are for the owner to remove.

## Session D results (wp0s-lab, 2026-12-27, c0 `operator_attested_lab (unverified)`)

Candidate A qualification (A to G below; the broker `start` verb and the fenced pipeline were not driven, see Not run). `real` stayed denied: `accepted_classes` empty, every control flag `False`, `MockExecutionAdapter` untouched, migrations untouched. The reboot test (Step 10) was deferred. Code at commit `e23d71d` plus the one fix below. Throwaway account `claude-spike`; scratch configs only.

**A. Exact-ACL round trip on a real kernel (real accounts, real code, scratch root `/run/csD-root`)**
- Subjects resolved from the real `/etc/subuid`: `AclSubjects(backend_uid=995, daemon_uid=999, mapped_uid=265531)`.
- Reaper (992) `prepare_root` and `create`: parent `user::rwx|user:cybersentinel:--x|user:cybersentinel-runtime:--x|group::---|mask::--x|other::---`; directory `user::rwx|user:cybersentinel:rwx|user:cybersentinel-runtime:--x|user:265531:--x|group::---|mask::rwx|other::---`. A directory left from a failed first attempt was adopted, as designed.
- Backend (995) provisioner: socket `user::rw-|user:265531:-w-|group::---|mask::-w-|other::---` (0620), protected file `user::r--|user:265531:r--|group::---|mask::r--|other::---` (0440).
- Reaper `observe_entries`: identity matches, `dir_acl` and `parent_acl` equal the closed table, entries `socket backend 0620 nlink 1` and `file backend 0440 nlink 1` with the table ACL text.
- **Fix found:** the backend could not open the `--x`-only parent for reading (`EACCES`). The provisioner now opens the parent with `O_PATH`.
- Tamper probes, each seen by the reaper's observation as different from the table: `chmod 0600` gives mode 0600 and `mask::---`; `chmod 0440` brings the mask back to `r--` (equal to the table again); a foreign named uid shows as `user:uid:1002:r--` with `mask::rw-`; `setfacl -b` leaves an empty ACL; a default ACL on the directory makes `dir_acl` differ, and removing it makes it equal again.
- Kernel behaviour matches the in-memory model used by the host-free tests for these cases (mode rewrite from the ACL, mask rewrite from `chmod`, entry order).
- Isolation: the backend cannot list the parent, and cannot list another directory that has no grant for it. It **can** list any execution directory whose name it knows, because every directory carries `user:backend:rwx`. The confinement to one execution rests on the parent not being listable and on the ids being unguessable, not on the ACL. `cybersentinel-runtime`, `nobody`, the creator and the forwarder cannot list the directory.
- Not run: the container reading the file and connecting to the socket through the read-only mount (needs E).

**B. Parent ACL on tmpfs across restarts (the real reaper under systemd, `reaper.json` from the example)**
- First start applied `user:cybersentinel:--x`, `user:cybersentinel-runtime:--x`, `mask::--x`, no default entry (`getfacl -p /run/cybersentinel-reaper`).
- `systemctl restart`: unchanged. ACL removed by hand with the service stopped: re-applied on the next start. A default ACL planted with the service stopped: the service starts, logs `runtime_root_acl_unavailable`, and leaves the directory as it found it (no grant, so the backend cannot traverse); removing the default entry and restarting re-applies the ACL.
- The backend and the daemon account can stat a known name below the parent and cannot list it. The parent is on a tmpfs (`/run`), so the grant has to be re-applied after every boot; the reboot itself was not run.

**C. `cs-runc` seccomp denial (registered in the rootless `daemon.json`, test profile `cs-tool-v1`, closed list file, image `busybox` and `python:3-slim`)**
- `mkdir` as uid 65532 under `cs-runc`: `mkdir: can't create directory '/tmp/x': Operation not permitted`; `touch` and a file write work. Python `os.mkdir` and `os.mkdirat` both fail with errno 1. The same `mkdir` under the default runc succeeds (rc 0).
- No annotation: `cs-runc refused: annotation_missing`. `--security-opt seccomp=unconfined`: `cs-runc refused: seccomp_missing`.
- The container's `/proc/<pid>/attr/current` is `cs-tool-v1 (enforce)`.
- A minimal Python runtime works without `mkdir` (a file write is enough). A real tool's runtime was not tried.

**D. Broker ownership labels (real broker, reaper, forwarder, phase switch under systemd; scratch configs with `accepted_classes: ["real"]`, `real_enabled: true`, an approved `python:3-slim` digest, host-class record written for the test)**
- `prepare` succeeded through the real broker. The container carries `cs-runc`, the annotation `io.cybersentinel.apparmor-profile=cs-tool-v1` and the labels `cybersentinel.owner=creation-broker` and `cybersentinel.runtime_kind=rootless`.
- After `credentials_revoked` and `execution_finished` the reaper logged `all_classes_clean` / `verified` and the container, the runtime directory (with its socket and file) and the staging directory were gone. No `ownership_unknown`. Without `credentials_revoked` the pass stays `pending: credentials_unwitnessed` and ends `failed: credentials_unwitnessed:retry_budget_exhausted` after the retry budget (seen on the first run).

**E. First container start under `cs-runc`**
- Backend `RuntimeEntryProvisioner` created `agent.sock` and `secret.txt`; the reaper's `observe_entries` showed exactly the closed ACL text for the directory, the parent and both entries.
- The broker-created container was then started with `docker start` (not through the broker `start` verb). As uid 65532 it printed: `list-dir 13` (the mapped uid has `--x` on the directory, so it cannot list it), `file protected` (read through the mapped-uid ACL), `sock b'pong-from-backend\n'` (connect to the backend's socket through the read-only bind mount, the backend serving it), `mkdir 1` (seccomp), `write-in-ro-mount 30`. Exit 0.
- **Finding:** with an output-staging mount in the same container, `prepare` failed with `daemon_status_400`. The staging directory is `0700` reaper-owned with no grant for the daemon account, and the closed ACL profile only covers the runtime directory. The mount of the runtime directory alone passed. The cause was not isolated further (`docker create` of a container with that source succeeds; the check is at start). Output staging through the broker is therefore **not qualified**; it needs its own grant decision (ADR-020 §22 does not cover it).

**F. Crash and kill drills**
- Backend gone after `prepare` (no heartbeat, no finish), then `kill -9` of the broker, then `kill -9` of the reaper: systemd restarted the reaper in about 2 s, the parent ACL was re-applied, the running state was left alone. The orphan container and its directory stayed for about 9 minutes and were then removed (the intent lifetime was 600 s); the ledger line stayed `pending: credentials_unwitnessed` until the later stop pass, which logged `all_classes_clean` for it. The restart did not clean up earlier, so a crashed backend leaves a container for up to its lifetime.
- The broker's state is in memory only: after its kill it was active again and `start` would refuse with `execution_state_unknown` (documented, not exercised).

**G. Emergency stop**
- With a running container (uid 65532, `sleep 300`), the backend client sent `handshake`, then `stop`. The reply was `ok=True`, state `stop_failed`; `status` was `latched` at once and stayed latched. The container and the runtime directory were gone at the next check (about 25 s later) and the log shows `all_classes_clean`. The reply state `stop_failed` is unexplained (probably the first pass found credentials unwitnessed) and needs a closer look; the `stopping` display was not observed. The nft table kept `meta skuid 999 drop` throughout (network mode `none`, so no relax was involved).

**Not run:** the broker `start` verb and the fenced pipeline end to end (nothing calls the factory), a phase-switch relax, a container with network, a protected-file content source, the reboot (Step 10), the root-owned drop-in comparison, `cargo test`.

**Revert (verified):** units, sockets, configs, keys, credentials, pins, the host-class record, `/opt` trees, state and runtime dirs, `/usr/local/sbin/cs-runc`, the AppArmor test profile (unloaded), the nft table, the `daemon.json` change (restored; the daemon id is unchanged and `cs-runc` is no longer listed), the `systemd-creds` host secret and the temporary files were removed. No container remains. `claude-spike`, its `authorized_keys` entry and `/etc/sudoers.d/claude-spike` are for the owner to remove. The Session D private key stays only in the local scratchpad.

## Session E results (wp0s-lab, 2026-12-27, c0 `operator_attested_lab (unverified)`)

Real reaper, forwarder, phase switch and creation broker under systemd with fresh K1-K4 keys, `cs-runc` registered in the rootless `daemon.json`, a scratch `cs-tool-v1` AppArmor profile, a scratch host-class record, scratch configs (reaper `accepted_classes: ["real"]` and broker `real_enabled: true` **in the scratch files only**) and a loopback-only `python:3-slim` fixture. `real` stayed denied in the repository: shipped `accepted_classes` empty, every control flag `False`, `MockExecutionAdapter` and migrations untouched. The reboot test was skipped as agreed. Code at commit `aa1589e` plus the staging-root fix below. Drivers and scratch configs lived only in the local scratchpad and on the host until the revert.

**1. Staging ACL and systemd (`StateDirectory=cybersentinel-reaper-staging`)**
- First start: `/var/lib/cybersentinel-reaper-staging` was `cybersentinel-reaper` 0710 with exactly `user::rwx|user:cybersentinel-runtime:--x|group::---|mask::--x|other::---` and no `default:` entry. The runtime parent matched `RT_PARENT_ACL_V1`.
- **Finding (failure, fixed in the repo):** after `systemctl restart` systemd reset the mode to 0700, which zeroed the mask (`user:cybersentinel-runtime:--x #effective:---`, `mask::---`), and the old `prepare_root` refused the root as "another ACL" (`staging_root_acl_unavailable`, twice). The daemon could not have traversed it. The runtime parent in `/run` was not affected.
- **Fix:** `prepare_root` now repairs exactly one state: the closed ACL with a zeroed mask (every entry the closed one, no default ACL, reaper-owned). It reapplies the exact closed profile. A default ACL, a foreign or extra uid, a wider daemon entry, a group entry, non-empty group or other, or another mask are still refused and left byte-for-byte unchanged. Execution directories get no repair (a zeroed-mask execution directory stays as it is and `observe` reports it). `tests/test_staging_acl.py` covers each case.
- After the fix, two restarts: mode 710 (mask-derived), ACL read back as the exact closed profile both times, no `staging_root_acl_unavailable`. With the mask zeroed by hand (`setfacl -m m::---`) a `prepare` was refused (`port_unavailable`) and a reaper restart repaired it.
- An execution directory carried exactly `RT_STAGING_DIR_ACL_V1` (`user:cybersentinel-runtime:--x`, `user:265531:rwx`, `mask::rwx`, 0770 by mask, no default).

**2. Bind mount, mapped-uid flat writes, harvest, cleanup (broker `prepare` with the output slot, then `docker start` as the daemon account)**
- `prepare` succeeded with the staging slot, so the signed ack carried the staging grant and no `staging_acl_mismatch` appeared. The container had runtime `cs-runc`, annotation `cs-tool-v1`, label `cybersentinel.owner=creation-broker` and mounts `.../reaper-staging/<id> -> /mnt/output`, `.../reaper/<id> -> /mnt/runtime`. **No `daemon_status_400`.**
- As uid 65532 (host 265531): three flat files written (`umask 022`: 0644), `mkdir` returned errno 1 (seccomp), the protected file was read (`protected-content`), the socket answered `pong-from-backend`, listing `/mnt/runtime` gave errno 13.
- Harvest through the reaper took the three files (sha256 verified, destination files 0600, directory 0700). `credentials_revoked` then `execution_finished`: `all_classes_clean` / `verified`, container, runtime directory and staging directory gone.
- Files the tool wrote 0600 (`umask 077`): harvest was refused fail-closed (`the reaper refused: port_unavailable`, reported by the client as `reaper_unavailable`) and cleanup still verified. This is the owner-accepted backstop; the entrypoint of an approved tool must set `umask 022`. The refusal reason is opaque to the backend.

**3. Live stop (`ReaperStopPort` against the real reaper)**
- Before any stop: `stop_unconfirmed` ("the reaper is not latched"). A row that never got `credentials_revoked` ended `failed: credentials_unwitnessed:retry_budget_exhausted` after five passes (about 50 s).
- With a second execution running, `stop` returned `stopping` with `older_failed` listing the failed row. The container and directories were gone within seconds, but the state stayed `stopping` until the backend revoked credentials (`credentials_unwitnessed`), then became `stop_unconfirmed` with `older_failed` still listed. `reset` returned False.
- `operator_retry` as root (`--operator claude-spike`; `sessionE` was refused as an operator name): `would retry ... failed (...), attempts 5`, then `retry recorded`. The row went `verified`, the state became `stopped` and `reset` returned True (status `ready`).
- Reaper stopped: `state()` and `request_stop()` both `stop_unconfirmed` ("the reaper cannot be reached").
- `credentials_revoked` ahead of `execution_finished` worked in every finish above; without it the row stays `pending` as designed.
- **Finding:** nothing in the backend's emergency stop sends `credentials_revoked` for the executions it stopped (only `FencedLaunchService.finish` does). Through `ControlPlane` alone a stop therefore stays `stopping` and ends `stop_failed` after the retry budget. The stop path needs to revoke credentials for active executions.

**4. `FileContentSource` and the broker**
- The backend-owned content store supplied the protected file (18 bytes) for the broker `prepare` above; the reaper's `observe_entries` showed the closed ACL text for the file and the socket.
- Refusals on the host: 0640 and 0604 `content_not_private_file`, 5000 bytes `content_too_large`, hard link `content_not_private_file`, symlink `content_absent`, absent name or execution `content_absent`, `../good` `content_name_invalid`, store 0750 `content_store_not_private`. A 0600 file read `ok`.
- **Finding:** a `prepare` refused because the staging root was unusable left the runtime directory `/run/cybersentinel-reaper/<id>` behind (no intent, no journal line, ACL intact). The orphan sweep only records. It stays until removed or reboot; the revert removed it.

**Not run:** the broker `start` verb and the fenced pipeline (a launch spec needs a permitted fence, which stays denied), the backend route against a live backend, the reboot, `cargo test`.

**Revert (verified):** units, sockets, configs, keys, credentials, pins, host-class record, `/opt/cybersentinel` (code, venv, vendored packages, driver), state, runtime, content and harvest directories, `/usr/local/sbin/cs-runc`, the AppArmor profile (unloaded), the nft table `inet cybersentinel_egress`, `/var/lib/systemd/credential.secret`, temporary files and the `python3-pydantic` package were removed. `daemon.json` is back to `{"live-restore": true}` and the daemon id is unchanged (`332529fe-...`) with no containers. The docker socket ACL for the forwarder and creator accounts is as before. `claude-spike`, its `authorized_keys` entry and `/etc/sudoers.d/claude-spike` are for the owner to remove. The Session E private key stays only in the local scratchpad.

## Session F results (wp0s-lab, 2026-12-28, c0 `operator_attested_lab (unverified)`)

Host: Ubuntu 26.04.1 LTS, kernel 7.0.0-48-generic, AppArmor parser 5.0.2, rootless Docker 29.10.2 (daemon id `332529fe-...`). Code at commit `c0aaca8`. Real reaper, forwarder, phase switch and creation broker under systemd (scratch config: reaper `accepted_classes: ["real"]` and broker `real_enabled: true` **in the scratch files only**, fresh K1-K4, scratch host-class record), loopback-only fixtures, no external targets. `real` stayed denied in the repository: shipped `accepted_classes` empty, every control flag `False`, `MockExecutionAdapter` and `backend/migrations` untouched. The reboot test was not run. The only outside access was the official Nuclei release download (Part 4). Drivers lived only in the local scratchpad and on the host until the revert.

**Verdict: Nuclei v3.11.1 cannot run under the current isolation model (Part 4). Parts 1-3 passed, with two profile fixes and one deployment-ordering finding.**

### 1. `cs-tool-v1` AppArmor profile (`execution/policies/apparmor/cs-tool-v1`)

- `apparmor_parser -QK -v` gave `Addition succeeded for "cs-tool-v1".` (rc 0, no warnings). `apparmor_parser -r` gave `Replacement succeeded`; `aa-status --json` showed `enforce`. No `cs-*` profile was loaded before the session.
- Probe: a static C binary installed as `/usr/local/bin/nuclei`, started through a static `umask 022` wrapper installed as `/usr/local/bin/cs-umask-exec`. First run as uid `claude-spike` through `aa-exec -p cs-tool-v1` (the kernel logged `change_profile unprivileged unconfined converted to stacking`), then in a real container (below).
- **Control (unconfined, shell `umask 077`, no wrapper):** every write, `link`, `mkdir`, nested write, `/tmp` and `/var/tmp` write, `/mnt/runtime` write, listing and exec succeeded. Only `/etc` writes and `/etc/shadow` reads (DAC) and raw and packet sockets (`EPERM`, no capability) failed.
- **Confined, through the wrapper (host, `aa-exec`):** `write /mnt/output/a.jsonl` OK, `mode=0644` (the wrapper's umask beat the shell's 077). Denied with errno 13: hard link, `mkdir /mnt/output/newdir`, `write /mnt/output/pre/f`, `/tmp`, `/var/tmp`, `/etc`, `/mnt/runtime/prot` write, `/opt/cs-templates` write, `opendir /mnt/runtime`, `opendir /mnt/output`, `/home/*` read, raw and packet sockets, a UDP socket, `exec /bin/sh`, `exec /usr/bin/dash`. Allowed: read `/mnt/runtime/prot`, read `/opt/cs-templates`, read `/etc/passwd`, `connect /mnt/runtime/s.sock` (reply `pong-from-backend`), TCP to `127.0.0.1`, unlink of its own output file.
- **Real attach path:** `docker run --runtime cs-runc --annotation io.cybersentinel.apparmor-profile=cs-tool-v1 --network none --read-only --cap-drop ALL --user 65532:65532`, with the probe and wrapper bind-mounted into a `busybox` image and `--entrypoint /usr/local/bin/cs-umask-exec` (not the broker, not an approved image). The entrypoint started under the profile; the wrapper wrote `a.jsonl` as uid 65532 with `mode=0644`; `mkdir` returned **errno 1** (cs-runc seccomp, before AppArmor); nested write, hard link, listing of both mounts, shell exec, raw, packet and UDP sockets were denied; `/mnt/runtime/prot` was read (`protected-content`).
- **Finding 1 (profile bug, fixed in the repo):** a plain `deny /var/** w` silenced the overlapping `audit deny /var/tmp/** w`: `/var/tmp` writes returned `EACCES` with no log line. Every guard `deny` is now `audit deny`. After the fix the log shows `/var/tmp/sf-x`, `/etc/sf-x`, `/opt/cs-templates/t.yaml` and `/home/claude-spike/.profile` denials.
- **Finding 2:** the kernel rate-limits audit lines (`kauditd_printk_skb: 9 callbacks suppressed` in one run). The denial itself always returned `EACCES`/`EPERM`; the log is best-effort evidence, not a complete record.
- **Finding 3 (profile bug, fixed in the repo):** `connect()` to a unix socket is mediated by the path the *server bound*, not by the container's `/mnt/runtime` view. In the container the first run logged `DENIED operation="connect" name="/srv/sf-nuc/rt/s.sock" requested_mask="wr" fsuid=265531` and `connect` returned errno 13. With `/run/cybersentinel-reaper/*/*.sock rw` added, a socket bound at `/run/cybersentinel-reaper/sfprobe/s.sock` and mounted at `/mnt/runtime` connected from the container (`reply=pong-from-backend`) with no `connect` denial.
- AppArmor also refused `mkdir` itself (the `/mnt/output/*` rule does not match a directory path). Directory listing of `/mnt/output` is denied. A UDP socket is denied, so there is no DNS: loopback IP-literal targets only.
- Profile sha256: `f01f5e8c...` (as committed), `8dded3c2...` (after the audit fix), `c7315879...` (final, with the host-path socket rule; **uncommitted**). `deploy/lab` does not install the profile yet.

### 2. `5735ae9` stop-credential revoke and runtime-directory rollback (real reaper, broker, forwarder)

- **Finding 4 (deployment ordering):** the first broker `prepare` was refused with `daemon_status_400`. The daemon's message, read by posting the create body to the socket, was `invalid mount config for type "bind": bind source path does not exist: /run/cybersentinel-reaper/<id>`. The rootless daemon runs in its own mount namespace with a copy of `/run` taken when it starts; I had restarted it (for `daemon.json`) before the reaper created `/run/cybersentinel-reaper`. After restarting the daemon again, `prepare` succeeded. After a reboot the daemon (`user@999`) must start after `/run/cybersentinel-reaper` exists; no ordering for that exists yet, and a reboot was not tested.
- **Stop with credentials:** intents `4c377ddc` (committed, then refused at the daemon create above, so it has no container) and `f23ed54d` (container created, `owner=creation-broker`). `ReaperStopPort.request_stop` returned `state='stopping'` with `awaiting_credentials=('4c377ddc-...', 'f23ed54d-...')`. Eight seconds later, with no revoke, `status` was unchanged. The reaper's cleanup passes logged `credentials_unwitnessed` / `pending` for both, repeatedly. `revoke_credentials()` returned `2 intents`; the next status was `stopping` with nothing awaited, then `stopped` within 12 s. The passes then logged `all_classes_clean` / `verified` for both; runtime dirs 0, staging dirs 0, containers 0. `reset` returned `True`; the status afterwards was `stop_unconfirmed` ("the reaper is not latched"), the port's own wording for an unlatched reaper.
- **Rollback of a refused prepare:** a committed intent `f073f488` (container created) was kept. The staging-root mask was zeroed with `setfacl -m m::---` (`user:cybersentinel-runtime:--x #effective:---`, `mask::---`) and a second `prepare` was refused (`port_unavailable`). The refused id `af106189` had no runtime directory and no staging directory afterwards (the first refusal above is the contrast: a refusal after the intent committed leaves its directories for the cleanup path). `f073f488`'s runtime directory kept its identity (`27:5807` before and after) and its container remained. Restarting the reaper repaired the mask (`mask::--x`, exact closed ACL).

### 3. Live heartbeat and `POST /executions/{id}/real-launch`

- **Heartbeat (real reaper, shipped 5 s interval, own process as `cybersentinel`):** `handshake` ok, `liveness` counter **1** ok 2 ms later, counter 2 at +5.02 s, then 3, 4, ... every 5.0-5.4 s (counter 55 reached with no refusal). Restarting only the service did not interrupt it (socket activation). With `cybersentinel-reaper-backend.socket` and the service stopped: `liveness` raised `ClientUnavailable`, state `healthy=false reason=reaper_unreachable`, `handshake` retried every 5 s (`ClientUnavailable` twice). After the units were started again: `handshake` ok with the **same generation**, then `liveness` counter 1, `healthy=true reason=ok`.
- **Route (in-process app, `env=testing`, `real_launch_config` pointing at a root-owned `/etc/cybersentinel/real-launch.json`, throw-away database with one real-shaped `queued` row, the app's own heartbeat against the real reaper):**
  - no config, no token: `(401, 'unauthorized')`; no config, token: `(503, 'real_launch_not_configured')`.
  - configured: heartbeat `healthy=False not_started` before the first tick, `healthy=True ok` within 0.5 s; no token `(401)`; unknown id `(404, 'not_found')`; the real-shaped row `(409, 'real_adapter_planner_missing', {'reasons': [], 'status': None})`.
  - reaper taken down for 20 s: `(503, 'reaper_heartbeat_unhealthy')` with `reason=reaper_unreachable`; after it came back: `(409, 'real_adapter_planner_missing')` again, `reason=ok`. The row stayed `queued` throughout (no claim).
  - Caveat: the `testing` environment starts no worker, so without help the row gave `(503, 'real_launcher_unavailable')`. The run therefore set `app.state.execution_worker` to the throw-away database's rootless `LocalExecutionWorker` (from the test helper). The gateway, handoff precheck, heartbeat and reaper client are the real ones; the worker and database are test fixtures. The production backend was not started.

### 4. Nuclei Session A metadata (official release only; `docs/adr/DRAFT-nuclei-first-adapter.md`)

- Release `v3.11.1`, published `2026-08-08T12:21:32Z` (GitHub API). `nuclei_3.11.1_checksums.txt` sha256 `8c55f4113c54dfa4a202e32eaaa8b78abc741a13ed7941651322748fb233a05e` (equals the API `digest`). `nuclei_3.11.1_linux_amd64.zip` sha256 `ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6`: matches the line in the official checksums file **and** the API `digest` (`sha256sum -c`: OK). Binary sha256 `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251`, static Go ELF.
- License: `LICENSE.md` in the zip is byte-identical to the file at tag `v3.11.1`: MIT, `Copyright (c) 2025 ProjectDiscovery, Inc.` (templates are a separate repository and were not examined).
- `nuclei -version` and `-h` ran in a throwaway container (`busybox@sha256:850f8d5d...`, `--network none --read-only --cap-drop ALL --user 65532:65532`): `Nuclei Engine Version: v3.11.1`. Flags read from `-h`: `-u/-target`, `-t/-templates`, `-j/-jsonl`, `-o/-output`, `-or/-omit-raw`, `-ot/-omit-template`, `-nc/-no-color`, `-silent`, `-duc/-disable-update-check`, `-ni/-no-interactsh`, `-rl/-rate-limit`, `-c/-concurrency`, `-timeout`, `-pt/-type`, `-config`, `-ud/-update-template-dir`, `-ut/-update-templates`, `-dut/-disable-unsigned-templates`, `-code`, `-headless`, `-dast`, `-p/-proxy`, `-mt/-max-time`. There is no separate "no template update" flag; `-duc` covers the update check.
- Loopback run (host, unconfined, a one-template `http` fixture against a Python server on `127.0.0.1:18082`): one JSONL record. **Observed top-level fields:** `template-id`, `template-path`, `template-encoded` (omitted by `-ot`), `info` (`name`, `author` as a **list**, `tags` list, `description`, `severity`), `type`, `host` (`"127.0.0.1"`, **no port**), `port`, `scheme`, `url`, `matched-at`, `request` and `response` (omitted by `-or`), `ip`, `timestamp`, `curl-command` (**still present with `-or`**), `matcher-status` (bool). The candidate list in `nuclei.py` rejects `template-path`, `port`, `scheme`, `url`, `curl-command`, a list-valued `info.author`, and its same-origin check fails for `host` without a port. The parser was **not** changed in this session.
- **Finding 5 (blocker):** without a writable home Nuclei is fatal even with `-config /dev/null`: `Could not create runner: ... could not create config file` (`/nonexistent/.config/nuclei`). With a writable `HOME` it creates `.cache/nuclei/index.gob`, `.config/nuclei/{config.yaml,reporting-config.yaml,.templates-config.json}` and `.config/uncover/provider-config.yaml`. With those directories pre-created it still calls `mkdirat("/tmp/nucleiNNNN", 0700)` three times. With `mkdir`/`mkdirat` returning `EPERM` (systemd `SystemCallFilter=~mkdir mkdirat`, `SystemCallErrorNumber=EPERM`, as the flat-output seccomp rule does) it exits: `[FTL] Could not initialize protocols: could not create dialer: mkdir /tmp/nuclei3445096741: operation not permitted`. A `/tmp/openssl.cnf` owned by `claude-spike` also appeared during the Nuclei runs (removed at the revert). Under the owner's Option 1 (flat output, `mkdir` denied) Nuclei v3.11.1 is therefore **unsupported**, and `cs-tool-v1` would also need `/tmp` and a home; the run under `cs-tool-v1` itself was not attempted. This is an owner decision: another first tool, a tool-specific writable scratch area (needs path-scoped `mkdir`, which seccomp cannot do), or dropping the seccomp rule in favour of AppArmor alone (the owner chose Option 1 for flat output).
- Template subset, template hashes and the approved-image manifest entry were not produced.

### Revert (verified)

Units, sockets, configs, keys, pins, credentials, the host-class record, `/opt/cybersentinel` (code, venv, vendored packages), `/opt/sf-drv`, state, runtime and staging directories, `/usr/local/sbin/cs-runc`, `/usr/local/bin/nuclei` and `cs-umask-exec`, `/mnt/output`, `/mnt/runtime`, `/opt/cs-templates`, `/srv/sf-nuc`, `/tmp/sessionF`, `/tmp/sf-*`, `/tmp/openssl.cnf`, `/var/lib/systemd/credential.secret` (created at 01:27 by the first A2 key), the nft table `inet cybersentinel_egress`, the loaded `cs-tool-v1` profile and the `daemon.json` change (restored to `{"live-restore": true}`, daemon restarted, id unchanged, runtimes `runc` only) were removed. `python3-pydantic` and the five packages it pulled in were purged (the apt history shows the installed and removed sets are identical). No container remains; images are unchanged (`python:3-slim`, `busybox`, `hello-world`); the docker socket ACL is as before. No pre-existing process was touched; `hb`, `route`, the HTTP and socket fixtures were stopped by pid. `claude-spike`, its `authorized_keys` entry and `/etc/sudoers.d/claude-spike` are for the owner to remove. The Session F private key stays only in the local scratchpad.

## Runtime-directory ACL profile and no-`mkdir` containers (ADR-020 §22; repo only, not yet run on a host)

- **Output staging (§22.6, written after Session D, not yet run on a host):** the unit has a second
  `StateDirectory=cybersentinel-reaper-staging` and `reaper.json` sets `staging_root` to
  `/var/lib/cybersentinel-reaper-staging`. With the three subject keys configured the reaper gives that
  root `--x` for the daemon account on every start (systemd resets the mode of a state directory when it
  starts the unit, which zeroes the ACL mask; the reaper repairs exactly that state, see Session E) and each execution directory
  `user:daemon:--x,user:mapped:rwx`; check with `getfacl -p /var/lib/cybersentinel-reaper-staging`. The
  broker's `output` mount handle must name the same path (`per_execution_mounts`). The broker refuses the
  grant unless the signed ack carries the closed ACL texts (`staging_acl_mismatch`), so without the subject keys
  there is no staging through the broker. A tool that writes `0600` files as the mapped id makes harvest
  report them as unreadable; try `umask 022` in the entrypoint. Session D must show the daemon's
  bind mount of the directory, the mapped id's flat writes, and the reaper's harvest and removal of them.
- **Stop state and failed cleanups (§22.7):** `stop` no longer reports an old failure as its own
  (`data.older_failed` lists them) and `finish` sends `credentials_revoked` before `execution_finished`. A
  cleanup row that ended `failed` (retry budget spent) stays failed until root retries it:
  `python -m app.reaper_service.operator_retry --state-dir /var/lib/cybersentinel-reaper --execution-id ID
  --operator NAME [--apply]` (shows the row without `--apply`; the reaper picks it up on its next pass).

- **Reaper config:** `daemon_uid`, `runtime_account` and `container_uid` go together (all or none). The
  reaper reads `/etc/subuid` on every observation and computes the mapped host uid as
  `start + container_uid - 1`; container uid 0, a missing or duplicated range, or an out-of-range
  uid leaves `mapped` unresolved, and then no ACL can match.
- **What the reaper now reports** for `observe_entries` / `verify_entries`: the canonical ACL text of
  each entry, of the runtime directory (a default ACL makes it unequal on purpose) and of the parent
  directory. Callers compare for **equality** with the closed table in
  `app/creation_broker/posix_acl.py`; a different mask, a group or other grant, an unknown uid or an
  unparseable attribute denies.
- **Grants (written, not yet run on a host):**
  - The reaper gives each execution directory the closed ACL when it creates it
    (`user:backend rwx`, `user:daemon --x`, `user:mapped --x`, mask `rwx`, nothing else) and refuses
    to adopt a directory that carries any other ACL, a default ACL, or a changed mode.
  - The reaper gives the **parent directory** (`runtime_root`) its closed ACL on **every start**
    (`--x` for the backend and the daemon account, no `r`, so execution ids cannot be listed). It
    lives on a tmpfs (`RuntimeDirectory=`), so an install-time `setfacl` would not survive a reboot.
    There is no manual install step; check it with `getfacl -p /run/cybersentinel-reaper`, which
    must show exactly `user:<backend>:--x`, `user:<daemon>:--x`, `mask::--x` and no `default:` lines.
    The directories above `runtime_root` (`/run`) must stay traversable by those two accounts.
  - These grants are applied only when the reaper config has the three subject keys
    (`daemon_uid`, `runtime_account`, `container_uid`). Without them nothing is granted, and the
    entry verification refuses the directory.
  - The backend creates its socket (`0620`) and protected file (`0440`) itself, applies the closed ACL
    for that kind and checks the result. Configure it with `RealLaunchConfig.entry_grants`
    (`runtime_root`, `reaper_uid` 992, `daemon_uid`, `runtime_account`, `container_uid`). Without it
    no entry is created and `real` stays refused. A protected file also needs a content source,
    which is not wired.
  - Session D qualifies it: the real kernel's behaviour with these ACLs, the mask after the
    backend's own operations, a real container start, and connecting through the read-only mount.
- **`cs-runc`** now refuses a bundle with no seccomp profile (`seccomp_missing`) and removes
  `mkdir`/`mkdirat` from it, so tools that need output subdirectories are unsupported under `real`
  for now. Re-install the wrapper (`/usr/local/sbin/cs-runc`) when updating.

## Start-up ordering (first-tool work; repo-only, not yet run across a reboot)

**Problem (Session F):** the rootless daemon takes a copy-up of `/run` in its own mount namespace
when it starts. `/run/cybersentinel-reaper` was created only when the socket-activated reaper
service started, so a daemon that started first could never bind-mount from it: `prepare` failed
with `daemon_status_400` ("bind source path does not exist") until the daemon was restarted.

**Fix (templates):**

- `etc/cybersentinel-reaper-runtime.tmpfiles.conf` -> `/etc/tmpfiles.d/cybersentinel-reaper-runtime.conf`
  creates `/run/cybersentinel-reaper` (`0700`, reaper-owned: the same owner and mode as the reaper
  unit's `RuntimeDirectory=`/`RuntimeDirectoryPreserve=yes`) at boot.
- `dropins/user@999.service.d/10-cybersentinel-reaper-dir.conf` orders `user@999.service` (which
  starts the rootless daemon) after `systemd-tmpfiles-setup.service`. `999` is the lab account's
  uid; use the runtime account's uid on another host.
- `install.sh` now also copies `execution/policies/apparmor/cs-tool-v1` to `/etc/apparmor.d/` (never
  overwriting, dry run by default). It does not load it: run `apparmor_parser -r
  /etc/apparmor.d/cs-tool-v1` by hand, then confirm with `aa-status`.

**Still to verify on the host (Session G):** a real reboot (lingering starts `user@999` at boot),
that the per-execution ACLs the reaper applies still work on a tmpfiles-created parent, and that the
first `prepare` after boot succeeds without restarting the daemon. If the directory exists but the
daemon predates it, restart the user `docker` service once.

## Wiring the first tool (`http_probe` section; repo-only, not yet run on the host)

The backend installs the `cs-http-probe` planner and run supervisor only when the root-owned
real-launch configuration file (`CYBERSENTINEL_REAL_LAUNCH_CONFIG`) has an `http_probe` section.
Without it neither seam exists and the hand-off refuses with `real_adapter_planner_missing` /
`real_supervisor_missing`. A section that is present but wrong stops startup.

```json
"http_probe": {
  "image_digest": "sha256:<64 hex of the reviewed image>",
  "harvest_dir": "/var/lib/cybersentinel/harvest",
  "entrypoint": ["/usr/local/bin/cs-umask-exec", "/usr/local/bin/cs-http-probe"]
}
```

- `harvest_dir` must exist, be a real directory (not a link), be owned by the backend account and
  have no group/other access (`0700`). Each run is copied into a new `<harvest_dir>/<execution_id>`.
- `entrypoint` must equal the argv the creation broker holds for `http-probe-v1` in its closed
  `entrypoints` map, and `image_digest` must also be in the broker's `approved_images`. The backend
  cannot read the broker's policy, so Session G checks that the two files agree; the broker's own
  policy is what actually gates the launch.
- Installing the seams grants nothing: the prelaunch decision, every control flag, the engagement
  and the reaper's `accepted_classes` still apply.

## Session G results (wp0s-lab, 2026-12-28, c0 `operator_attested_lab (unverified)`)

Host: kernel 7.0.0-48-generic, machine-id `42bbfe37fc14456393d7912a9f878488`, rootless Docker 29.10.2 (daemon id `332529fe-6b39-412b-8b42-9b1ebbe41358`). Code at commit `6137fdf`. Same scratch-only rules as Session F: reaper `accepted_classes: ["real"]` and broker `real_enabled: true` **in the scratch files only**, fresh K1-K4, loopback-only fixture, no external targets. In the repository `real` stayed denied: shipped `accepted_classes` empty, every control flag `False`, `MockExecutionAdapter`, `nuclei.py` and `backend/migrations` untouched. No design change was made during the host session. No reboot was attempted.

**Verdict: this was the failure-path run only. The image, config agreement, `scan_state`, supervisor, harvest, interpreter and recording all worked against the real rootless daemon, `cs-runc` and `cs-tool-v1`. A loopback success run is impossible with the current code (finding 1).**

### 1. Builder and image

- Builder `gcc@sha256:5a07fd96b737548c7e4a006560bbec0b7b9ee49903d23b25d0241def7d372567` (GCC 14.4.0, linux/amd64). The digest was resolved independently from the Docker Hub registry (OCI index of `library/gcc:14`) and the host pulled the same digest. No image-signature verification was done (none available for this image).
- Default builds add BuildKit provenance, so the digest differs on every build (`19c5b207...` vs `dda64b56...`). Two `--no-cache` builds with `--provenance=false --sbom=false -o type=image,name=...,rewrite-timestamp=true` and `SOURCE_DATE_EPOCH=0` gave the identical image id `sha256:33d68808c9209c8fa938aa7627af2e635376302815707c7423e1d6d18070ee1a` (user 65532:65532, 2996387 bytes, created 1970-01-01). The Dockerfile and `execution/images/http-probe/README.md` do not yet say that these flags are needed.
- BuildKit prints `InvalidDefaultArgInFrom` for the intentionally empty `ARG BUILDER_IMAGE`.
- Agreement check on the host: backend `http_probe.image_digest` equals the broker's single `approved_images` entry; the configured entrypoint `["/usr/local/bin/cs-umask-exec","/usr/local/bin/cs-http-probe"]` equals the broker's `entrypoints["http-probe-v1"]` and `BROKER_ENTRYPOINT`; the broker's map holds only that id (`AGREE: True`).

### 2. Failure-path run (supervisor, harvest, interpreter, recording)

- `create_app` with the installed config installed `HttpProbePlanner` and `HarvestingSupervisor` (harvest root `/var/lib/cybersentinel-harvest`); the heartbeat was healthy; the plan from the `url` target was `('sha256:33d688...', 'http-probe-v1', ('http://127.0.0.1:18080',), 'internal_only')`.
- Driver (host-only deviation): the adapter's network mode was switched to `none` with `dataclasses.replace`, then the real `build_real_request` and `build_provision_record` ran and the broker `prepare` returned `True`. Container: runtime `cs-runc`, annotation `cs-tool-v1`, user 65532:65532, entrypoint as above, cmd `[http://127.0.0.1:18080]`, network none, read-only rootfs, CapDrop ALL, one mount (staging dir to `/mnt/output`, ACL = closed profile plus `user:265531:rwx`).
- The broker `start` verb was **not** run (it needs a fence-bound launch record, unavailable while the flags are `False`); the container was started with `docker start` as the runtime user.
- Result: exit 0 after the probe wrote its line; the supervisor finished in 0.2 s. The row ended `failed`, cleanup `pending`, audit `execution.failed` with `reason_codes: ["tool_reported_connect_failed"]`, 0 evidence rows, 0 findings. Harvested `results.jsonl` (mode 0600, 85 bytes): `{"schema":"cs-http-probe/1","url":"http://127.0.0.1:18080","error":"connect_failed"}`. Reaper attestation `all_classes_clean` / `verified`; container and directories gone; `scan_state` after finish was refused (`not_open`). No kernel audit denial for `cs-tool-v1`.
- The driver crashed on my own reporting query (wrong audit column) after the supervisor had finished; details were read from the scratch DB afterwards.

### 3. `scan_state` against the real rootless daemon

| Situation | Answer |
|---|---|
| container created, never started | `exited` (imprecise, finding 3) |
| manually labeled `busybox sleep 25` (labels `cybersentinel.installation_id`, `cybersentinel.execution_id`) | `running` for 10 polls, then `exited` |
| after `finish` | refused, `not_open` |

The reaper did not remove that foreign (non-broker) labeled container (ownership safety); it was removed by hand.

### 4. Start-up ordering (non-reboot test only)

- Control A (no tmpfiles creation; the rootless daemon started before `/run/cybersentinel-reaper` existed; request mounting runtime and output via a driver): `prepare` failed `daemon_status_400` (the daemon's namespace had no `/run/cybersentinel-reaper`).
- Test B (stop all units and `user@999`, `rm -rf` the directory, `systemd-tmpfiles --create` gave a reaper-owned 0700 directory, start `user@999`): inside the daemon's namespace `/run/cybersentinel-reaper` is a symlink to `.roNNN/cybersentinel-reaper`; `prepare` with runtime and output mounts returned `True`, then `credentials_revoked` and `finished` succeeded. After the reaper started the directory mode read 710 (ACL mask).
- The current real builder mounts only the output handle, so the request it builds succeeds in both orders; the discriminating control therefore used a driver-built request.
- **Not demonstrated:** the effect of the `user@999.service` drop-in (`After=systemd-tmpfiles-setup.service`) across a real boot. A reboot test remains open and needs the owner's go-ahead.

### Findings

1. **ADR-020 §7.3 loopback/egress-proxy gap.** The real builder mounts only the output handle (no `/mnt/runtime`) and declares no socket entries; the probe image is `FROM scratch` and has no loopback shim; nothing starts the backend egress proxy for real runs. An `internal_only` run cannot reach the fixture (the host answered 200 from the host side; the container could not reach it). A success run needs design work: runtime mount and socket entry in the builder, proxy start-up, and the shim in the image or a UDS client mode in the probe.
2. The image is reproducible only with `rewrite-timestamp` and without provenance/SBOM (section 1); the recipe docs need updating.
3. `scan_state` reports `exited` for a created-never-started container. The supervisor only polls after start, so it is harmless today, but imprecise.
4. A failure-path run persists no evidence rows; the raw output exists only in the harvest directory.
5. The forwarder `holdoff_after_restart` (HTTP 403 on DELETE) combined with the reaper retry budget left one driver exec's cleanup `failed` (`forwarder_unavailable:retry_budget_exhausted`); its `Created` container was removed by hand (root `operator_retry` would be the supported path).
6. The mount target `/mnt/output` did not need to exist in the `FROM scratch` image.
7. AppArmor `who`-profile denials in the kernel log are unrelated noise.

### Revert (verified)

All containers; images `cs-http-probe:*` and the pulled `gcc@sha256:5a07...` (BuildKit cache pruned, 567.5 MB); the nft table `inet cybersentinel_egress`; the loaded `cs-tool-v1` profile (`aa-status` count 0); `/etc/systemd/system/cybersentinel-*`, `/etc/systemd/system/user@999.service.d`, `/etc/tmpfiles.d/cybersentinel-reaper-runtime.conf`, `/etc/apparmor.d/cs-tool-v1`, `/usr/local/sbin/cs-runc`, `/etc/cybersentinel`, `/opt/cybersentinel`, state, harvest and runtime directories, `/var/lib/systemd/credential.secret` (created during this session by keytool), `/tmp/g*` and `/tmp/lab*`; the fixture process was gone. `daemon.json` is `{"live-restore": true}` again (daemon id unchanged, runtimes `runc` only, socket ACL intact). `python3-pydantic` and its five dependencies were purged (0 remain). Remaining images: `python:3-slim`, `busybox`, `hello-world`. Journal entries cannot be reverted. `claude-spike`, its `authorized_keys` entry and `/etc/sudoers.d/claude-spike` are for the owner to remove; the Session G private key stays only in the local scratchpad.

### Egress path of an `internal_only` run (repo-only, not yet run on the host)

A plan with a pinned destination makes the request carry the runtime directory entries `egress.sock`
and `egress.auth` and a read-only `/mnt/runtime` mount (ADR-020 §22.12). The broker configuration must
therefore also hold: `mount_handles.runtime` (`ro`, path `/run/cybersentinel-reaper`),
`per_execution_mounts` listing `runtime` next to `output`, and `permission_profiles` `rt-socket-v1`
and `rt-file-v1` with the literal policies shown in `execution/images/http-probe/README.md`. The
planner now takes a bare `http://<IPv4>:<port>` origin that is not loopback, because the proxy refuses
loopback by design: a host run needs a fixture on a non-loopback address and an engagement with
`allow_private_targets` (a private address). Any host session after this one should confirm that a
container can `connect()` to the socket under `cs-runc`, that the read-only runtime mount works, and
that teardown leaves nothing listening.

## Session H results (wp0s-lab, 2026-12-28, c0 `operator_attested_lab (unverified)`)

Host: kernel 7.0.0-48-generic, machine-id `42bbfe37fc14456393d7912a9f878488`, rootless Docker 29.10.2 (daemon id `332529fe-6b39-412b-8b42-9b1ebbe41358`). Code at commit `1124557` (egress wiring). Same scratch-only rules as Session G: reaper `accepted_classes: ["real"]` and broker `real_enabled: true` **in the scratch files only**, fresh K1-K4, a fixture on a private address, no external targets. In the repository `real` stayed denied: shipped `accepted_classes` empty, every control flag `False`, `MockExecutionAdapter`, `nuclei.py` and `backend/migrations` untouched. No repository file other than this README changed. No reboot.

**Verdict: the egress path works end to end on the host (success, tool-reported failure, policy refusal, teardown) once `br_netfilter` is loaded. Without it the broker's `--internal`/`icc=false` network cannot be created (finding 1). The revert had one side effect on the rootful Docker bridge (finding 5).**

### 1. Image, configuration, profile

- Builder `gcc@sha256:5a07fd96b737548c7e4a006560bbec0b7b9ee49903d23b25d0241def7d372567` pulled to the identical digest. Two `--no-cache` builds (`--provenance=false --sbom=false`, `rewrite-timestamp=true`, `SOURCE_DATE_EPOCH=0`) gave the identical image id `sha256:2861efaeb939bec9c2cfb877f38a4f52bf0ba458e8b7faf066896a36a3dbf077` (user 65532:65532, 2997080 bytes, created 1970-01-01).
- Broker and backend configuration agree (`AGREE: True`): the single `approved_images` entry equals the backend `http_probe.image_digest`, and the entrypoint `["/usr/local/bin/cs-umask-exec","/usr/local/bin/cs-http-probe"]` equals the broker's `entrypoints["http-probe-v1"]` and the repository's `BROKER_ENTRYPOINT`. The broker config carried `mount_handles.runtime` (`ro`, `/run/cybersentinel-reaper`), `per_execution_mounts: ["runtime","output"]` and the closed `permission_profiles` `rt-socket-v1` / `rt-file-v1`.
- `cs-tool-v1` loaded with `apparmor_parser -r`; `aa-status --json` reported `{'cs-tool-v1': 'enforce'}`. Reaper, forwarder, phase switch and creation broker were active; the nft table `inet cybersentinel_egress` existed.
- `cs-runc` registered in the rootless `daemon.json` (`runtimes: cs-runc, io.containerd.runc.v2, runc`).

### 2. Finding 1: the internal network needs `br_netfilter`

First `prepare` (fixture `10.0.2.15:18080`, `allow_private_targets`): `reserve` passed, the request declared `runtime_dir`, `egress.sock`, `egress.auth`, the network, the scanner and the output staging, and the broker refused with `daemon_status_500`. The rootless daemon's log: `POST /networks/create ... cannot restrict inter-container communication or run without the userland proxy: stat /proc/sys/net/bridge/bridge-nf-call-iptables: no such file or directory`. The module was not loaded (`/proc/sys/net/bridge` absent). No earlier session had created this network (E to G used network `none`). The reaper cleaned the refused execution (attested `all_classes_clean`, `verified`). After the owner approved it, `modprobe br_netfilter` (exit 0) created `/proc/sys/net/bridge/*` with `bridge-nf-call-iptables = 1` and the same request then succeeded. `DOCKER_IGNORE_BR_NETFILTER_ERROR` was not used. ADR-020 §7.3 puts the scanner on network `none` unless a sidecar needs `cs-internal-<id>`; the builder currently adds the internal network for every `internal_only` request although this tool needs none (design question, not changed here).

### 3. Entries, mounts and container (prepared, before start)

- Reaper's independent observation (`ReaperEntryEvidence`, verifier `reaper`): `egress.auth` file `rt-file-v1` `{'owner': 'backend', 'mode': '0440', 'acl': 'user::r--,user:mapped:r--,group::---,mask::r--,other::---'}`; `egress.sock` socket `rt-socket-v1` `{'owner': 'backend', 'mode': '0620', 'acl': 'user::rw-,user:mapped:-w-,group::---,mask::-w-,other::---'}`.
- On the host (`stat`, `getfacl`): `-r--r-----+ cybersentinel cybersentinel egress.auth` with `user:265531:r--`; `srw--w----+ cybersentinel cybersentinel egress.sock` with `user:265531:-w-`; the execution directory `drwxrwx---+ cybersentinel-reaper` with `user:cybersentinel:rwx`, `user:cybersentinel-runtime:--x`, `user:265531:--x`.
- Container: runtime `cs-runc`, annotation `io.cybersentinel.apparmor-profile:cs-tool-v1`, user 65532:65532, read-only rootfs, CapDrop ALL, not privileged, entrypoint `[cs-umask-exec cs-http-probe]`, cmd `[--egress http://10.0.2.15:18080]`, network `cs-net-<id>`. Mounts: `/var/lib/cybersentinel-reaper-staging/<id> -> /mnt/output rw=true`, `/run/cybersentinel-reaper/<id> -> /mnt/runtime rw=false`. Network: `internal=true driver=bridge icc=false`.
- The broker `start` verb was not run (it needs a fence-bound launch record, unavailable while the flags are `False`); containers were started with `docker start` as the runtime user, as in Session G. The pipeline order was driven by hand: `reserve`, broker `prepare`, entry creation, reaper evidence, `activate`, `docker start`, supervisor.

### 4. Runs (fixture: `python3 -m http.server 18080 --bind 10.0.2.15`)

| Run | Result |
|---|---|
| Success (fixture up, `allow_private_targets`) | proxy served; fixture log `10.0.2.15 "GET / HTTP/1.0" 200`; row `completed`, exit 0; harvested `results.jsonl` (0600 copy, 140 bytes) `{"schema":"cs-http-probe/1","url":"http://10.0.2.15:18080","status":200,"bytes":739,"server":"SimpleHTTP/0.6 Python/3.14.4","elapsed_ms":6}`; 1 evidence row; finding `HTTP service answered with status 200` (info) on `http://10.0.2.15:18080`; audit `execution.completed`, cleanup `pending`; supervisor finished in 0.2 s |
| Failure (fixture stopped) | the proxy's dial failed (502 with `X-CS-Egress-Error`); harvested `{"schema":"cs-http-probe/1","url":"http://10.0.2.15:18080","error":"connect_failed"}` (85 bytes); row `failed`, audit `execution.failed` with `reason_codes: ["tool_reported_connect_failed"]`, 0 evidence rows, 0 findings; supervisor 2.7 s |
| Refused (engagement without `allow_private_targets`) | `reserve REFUSED -> EgressUnavailable egress_scope_refused`; `egress.active: ()`; nothing was provisioned |

After each run: `egress.active` was empty, connecting to the socket path gave `FileNotFoundError`, no container remained, the network `cs-net-<id>` was gone, `/run/cybersentinel-reaper` and `/var/lib/cybersentinel-reaper-staging` held no per-execution directory, `scan_state` was refused (`not_open`) and the reaper attested `all_classes_clean` / `verified`. The kernel log held no `apparmor="DENIED"` record for `cs-tool-v1` during the runs: the container's `connect()` to the socket on the read-only runtime mount, the credential read and the flat output write all worked under `cs-runc` and the global seccomp policy.

### Findings

1. `br_netfilter` is a prerequisite of the broker's internal network on this host (section 2).
2. First attempt of the success run (my driver started supervision before `docker start`): `scan_state` reports `exited` for a created, never-started container (Session G finding 3), so supervision ended at once, the harvest was empty (`output_files_unexpected`) and cleanup removed the container. The fixture log still showed the probe's proxied request. The supervisor must not begin before the start has been confirmed; today the hand-off calls it only after a successful start, so only this hand-driven order was affected.
3. Reaper `status` reads `degraded` after a driver exits (backend heartbeat lapse), as in Session G; each run's own heartbeat was healthy.
4. Reporting bug in my driver (column name), as in Session G; no effect on results.
5. **Revert side effect on the rootful Docker bridge.** `modprobe -r br_netfilter` also unloads dependencies that become unused, and unloading `bridge` deletes existing bridge devices. The interface `docker0` (172.17.0.1/16) was present at the start of the session and was absent after the revert. The rootful `docker` service is active with 0 containers. `bridge` was reloaded afterwards; `docker0` returns when the rootful daemon starts again. Future sessions should use `rmmod br_netfilter` (no dependency removal) and record `lsmod | grep bridge` before loading.

### Revert (verified, except finding 5)

All containers; images `cs-http-probe:b1`, `:b2` and the pulled `gcc@sha256:5a07...` (BuildKit cache pruned, 552.3 MB); nft table `inet cybersentinel_egress`; the `cs-tool-v1` profile (`aa-status` count 0); `/etc/systemd/system/cybersentinel-*`, `/etc/systemd/system/user@999.service.d`, `/etc/tmpfiles.d/cybersentinel-reaper-runtime.conf`, `/etc/apparmor.d/cs-tool-v1`, `/usr/local/sbin/cs-runc`, `/etc/cybersentinel`, `/opt/cybersentinel`, the state, harvest and runtime directories, `/var/lib/systemd/credential.secret` (created this session), `/tmp/h*`; the fixture process was stopped by pid. `daemon.json` is `{"live-restore": true}` again (daemon id unchanged, runtimes `runc` only, socket ACL intact). `python3-pydantic` and its five dependencies were purged (0 remain). `br_netfilter` is unloaded (`/proc/sys/net/bridge` absent). Images remain `python:3-slim`, `busybox`, `hello-world`. Journal entries cannot be reverted. `claude-spike`, its `authorized_keys` entry and `/etc/sudoers.d/claude-spike` are for the owner to remove; the Session H private key stays only in the local scratchpad.

## Session I results (wp0s-lab, 2026-12-28, c0 `operator_attested_lab (unverified)`)

Host: kernel 7.0.0-48-generic, rootless Docker 29.10.2 (daemon id `332529fe-6b39-412b-8b42-9b1ebbe41358`). Code at commit `3401aae`. Same scratch-only rules as Session H: reaper `accepted_classes: ["real"]` and broker `real_enabled: true` **in the scratch files only**, fresh K1-K4 (K3 also pinned for the backend's attestation verifier at `/etc/cybersentinel/pins/reaper/K3.pub.json`), a fixture on a private address (`python3 -m http.server 18080 --bind 10.0.2.15`), no external targets. In the repository `real` stayed denied: shipped `accepted_classes` empty, every control flag `False`, `MockExecutionAdapter`, `nuclei.py` and `backend/migrations` untouched. The host clock was about 6 hours behind the workstation (tar "time stamp in the future"); nothing depended on it.

**Verdict: step 1 passed. Step 2 failed: the reaper's `verified` attestation is rejected by the backend's verified projection, so a real run can never reach `verified` (finding 1). Per the session rules the run stopped there: steps 3 (restart reconciler), 4 (checkpoint handshake) and 5 (reboot ordering) were NOT run, and no check was loosened.**

### Step 1: §22.14 no-network egress shape (PASS)

Before the run: `lsmod` showed `bridge` loaded and `br_netfilter` **not** loaded; `/proc/sys/net/bridge` absent (the condition that made Session H fail with `daemon_status_500`). Image `sha256:2861efaeb939bec9c2cfb877f38a4f52bf0ba458e8b7faf066896a36a3dbf077` reproduced bit-for-bit by two `--no-cache` builds (`--provenance=false --sbom=false`, `rewrite-timestamp=true`, `SOURCE_DATE_EPOCH=0`, builder `gcc@sha256:5a07fd96...`), the same id as Session H; the recipe is now in the Dockerfile and README. Configuration agreement (`agree.py`): `AGREE: True`.

Run `214d3cf2-5455-4f95-a29f-31388c039f4b` (installation `c4394d2e-143e-4021-94f5-ccdf0ac75b88`, ledger epoch `5a673d2b31ab65d5e714f8a459725cf4`), plan `('sha256:2861efae...', 'http-probe-v1', ('--egress','http://10.0.2.15:18080'), 'internal_only', EgressPins(ip='10.0.2.15', port=18080), 'not_applicable_ip_target')`:

- Slots in the request: `runtime_dir`, `runtime_dir_entry egress.sock`, `runtime_dir_entry egress.auth`, `scanner_container`, `output_staging`. **No network slot.** Broker `prepare -> True` with `br_netfilter` still not loaded and `/proc/sys/net/bridge` still absent; `docker network ls` before and after: `bridge host none` (no `cs-net-*`/`cs-internal-*` network was created).
- Container (before start): runtime `cs-runc`, annotation `io.cybersentinel.apparmor-profile:cs-tool-v1`, user 65532:65532, `NetworkMode=none`, networks `none`, read-only rootfs, `CapDrop=[ALL]`, not privileged, entrypoint `[cs-umask-exec cs-http-probe]`, cmd `[--egress http://10.0.2.15:18080]`. Mounts: `/var/lib/cybersentinel-reaper-staging/<id> -> /mnt/output rw=true`; `/run/cybersentinel-reaper/<id> -> /mnt/runtime rw=false`.
- Reaper's independent observation (`ReaperEntryEvidence`, verifier `reaper`): `egress.auth` file `rt-file-v1` `{'owner': 'backend', 'mode': '0440', 'acl': 'user::r--,user:mapped:r--,group::---,mask::r--,other::---'}`; `egress.sock` socket `rt-socket-v1` `{'owner': 'backend', 'mode': '0620', 'acl': 'user::rw-,user:mapped:-w-,group::---,mask::-w-,other::---'}`. Host `stat`/`getfacl`: `-r--r-----  cybersentinel:cybersentinel egress.auth` with `user:265531:r--`; `srw--w----  cybersentinel:cybersentinel egress.sock` with `user:265531:-w-`; execution directory `drwxrwx---+ cybersentinel-reaper` with ACL `user:cybersentinel:rwx`, `user:cybersentinel-runtime:--x`, `user:265531:--x`.
- `scan_state` before start: `unknown` (the `created`-never-started fix of commit `3401aae`, previously `exited`).
- Result: the fixture log shows the proxied `GET / HTTP/1.0 200` at 07:06:25; row `completed`, exit 0; harvested `results.jsonl` (0600, 140 bytes) `{"schema":"cs-http-probe/1","url":"http://10.0.2.15:18080","status":200,"bytes":196,"server":"SimpleHTTP/0.6 Python/3.14.4","elapsed_ms":4}`; 1 evidence row; finding `HTTP service answered with status 200` (info) on `http://10.0.2.15:18080`; supervisor finished in 5.5 s; `egress.active` empty afterwards; connecting to the socket path gave `FileNotFoundError`; no container remained; `/run/cybersentinel-reaper` and the staging root were empty; `scan_state` after finish was refused (`not_open`); the last kernel `cs-tool-v1` denial in `dmesg` is from 01:53 (an earlier Nuclei session), none during the 07:06 run.
- Not demonstrated: the broker `start` verb (still needs a fence-bound launch record; the container was started with `docker start` as the runtime user, as in Sessions G and H).

### Step 2: §22.15 live attestation fetch (FAIL; stopped)

With `attestation: {k3_pin, installation_id}` in the backend configuration the supervisor's `attest` hook ran after the finish. Driver-side tap of every `get_attestation` reply and the supervisor's log line:

```
[tap] get_attestation ok=True seq=2 state=verified reason='all_classes_clean'
real_supervisor_attested outcome AttestOutcome(state=None, reasons=('attestation_rejected:verified_missing_classes',))
row: status=completed cleanup_status=pending
```

The reaper journal confirms its own verdict (`cleanup_pass`, `reason: all_classes_clean`, `state: verified`), and a later `get_attestation` (seq 4) returned `"state": "verified", "reason": "all_classes_clean", "witnesses": []`. The backend refused it (`REQUIRED_CLASSES` needs one clean, witnessed entry for each of `containers`, `networks`, `runtime_files`, `credentials`) and left the cleanup `pending`, which is the designed fail-closed behaviour. The fail-closed refusals (wrong pin, wrong installation, wrong epoch, unknown execution, unreachable reaper, replay) and the `pending -> verified` path were not exercised on the host.

**Finding 1 (blocking, found by this session): the reaper never serves witnesses to the backend.** `Reaper.get_attestation` (`backend/app/reaper/engine.py`) re-signs the stored state and reason with `witnesses=[]`; only the attestation built inside the cleanup pass (`_settle`) carries the four witnesses, and that one is not delivered to the backend (`execution_finished` returns a plain reply; the pass runs in the reaper's loop). The backend can only ask through `get_attestation`, so no `verified` claim can ever pass `_verified_claim_problem`. The host-free tests used a fake source that supplied witnesses, so they could not see it. Design options for the owner: (a) persist the witnesses of the last settle in the reaper ledger and re-serve them (a reaper ledger schema change; the witnesses are the reaper's own observations, so the backend still verifies the signature and every class); (b) have `get_attestation` re-observe live (more expensive, and the daemon may be unavailable); (c) relax the backend to accept an empty witness list (rejected: it removes the per-class check). Recommendation: (a). **Fixed in the repository afterwards (ADR-020 §22.19, option (a) without a schema change: the witnesses ride in the settle's hash-chained state event); not yet re-run on a host.**

### Other findings

2. **Stale `docker0` handle in the rootless daemon.** After the owner recreated the rootful `docker0` (Session H finding 5), the already-running rootless daemon (it shares the host network namespace here) failed every container start and every `RUN` build step with `adding interface vethXXXX to bridge docker0 failed: Device does not exist`. `systemctl --user -M cybersentinel-runtime@ restart docker` fixed it (daemon id unchanged). Restart the rootless daemon after any `docker0` recreation.
3. The `vendor` archive used for the host (`sessionF/vendor.tgz`) lacks the `py` shim that the test helper's `pytest` import needs; `py.py` was copied in for the driver only. The driver imports `tests.test_real_launch_handoff` for its database helper; nothing in the product does.
4. The reaper journal showed `snapshot_failed: forwarder refused snapshot (status 403)` once after the rootless daemon restart (the forwarder hold-off, Session G finding 5); the run itself was unaffected.

### Revert (verified)

The fixture process (by pid); all `cybersentinel-*` units and sockets (stopped; `list-units` empty); nft table `inet cybersentinel_egress` (0 tables); the `cs-tool-v1` profile (`aa-status` count 0); `/etc/systemd/system/cybersentinel-*`, `/etc/systemd/system/user@999.service.d`, `/etc/tmpfiles.d/cybersentinel-reaper-runtime.conf`, `/etc/apparmor.d/cs-tool-v1`, `/usr/local/sbin/cs-runc`, `/etc/cybersentinel`, `/opt/cybersentinel`, the reaper, staging, broker and harvest state directories, `/run/cybersentinel*`, `/var/lib/systemd/credential.secret` (created this session by the key tool), `/tmp/i*`; images `cs-http-probe:b1`/`b2` and the pulled `gcc@sha256:5a07...` (BuildKit cache pruned, 552.4 MB). `daemon.json` is `{"live-restore": true}` again (daemon id unchanged, runtimes `runc` only, rootless Docker restarted; `docker run busybox true` works). `python3-pydantic` and its five dependencies were purged (0 remain). `br_netfilter` was never loaded; `bridge` was already loaded and `docker0` is present (`DOWN`, no containers). Remaining images: `python:3-slim`, `busybox`, `hello-world`. Journal entries cannot be reverted. `claude-spike`, its `authorized_keys` entry and `/etc/sudoers.d/claude-spike` are for the owner to remove; the Session I private key stays only in the local scratchpad.

## Session J results (wp0s-lab, 2026-12-28, c0 `operator_attested_lab (unverified)`)

Host: kernel 7.0.0-48-generic, rootless Docker 29.10.2 (daemon id `332529fe-6b39-412b-8b42-9b1ebbe41358`). Code at commit `ab67bba` (the witness fix of ADR-020 §22.19). Same scratch-only rules as Session I (scratch `accepted_classes: ["real"]` / `real_enabled: true`, fresh K1-K4, a fixture on `10.0.2.15`, `cs-http-probe` only, no external targets); installation `c4394d2e-143e-4021-94f5-ccdf0ac75b88`, ledger epoch `6e7457bd2f74b335c0674907078c407f`. In the repository `real` stayed denied (flags `False`, `accepted_classes` empty, `MockExecutionAdapter`, `nuclei.py`, `backend/migrations` untouched). The owner approved the reboot (step 5) in the session.

**Verdict: the §22.19 fix works on the host. Steps 2, 4 and 5 passed. Step 3 passed for the cases it could reach (reaper-settled, `failed`, operator retry, restart recovery) but its "container still running" case was NOT demonstrated, because the only way I found to hold a container running exposed a defect (finding 1).**

### Step 2: §22.15 attestation fetch (PASS)

- Run `0dc4b73a-618a-4e07-83b5-04e3719e9123` (success, same egress shape as Session I): the supervisor's `attest` hook logged `AttestOutcome(state='verified', reasons=())`. The backend's `reaper_attestation_projections` row: `attestation_seq 2`, `attested_state verified`, `reason all_classes_clean`, `previous_state pending`, `projected_state verified`, four witnesses stored; `execution_cleanup_tasks.state = verified`.
- `pending -> verified` as a poll sequence, observed after the reboot (run `4bd3fe88-ac89-472e-9f2c-33edf3073916`, a tool-reported `connect_failed` run because my fixture had not started): the forwarder refused for about 20 s after boot (hold-off), so the supervisor's taps read `state=pending reason='forwarder_unavailable'` nine times (seq 2-11) and then `state=verified reason='all_classes_clean'` (seq 13); cleanup task `verified`.
- Fail-closed refusals against a live pending run (`44fcff1a-9c1e-40b8-969f-f3e079a0b0d9`, state `pending`; driver `F.py`, real reaper, real pin, real database). Each row left the cleanup task `pending`:

| Case | Result |
|---|---|
| good pin, installation, epoch (non-final state) | `state=registered`, `attestation_wait_timeout` (one projection row) |
| wrong K3 key | `attestation_rejected:signature_invalid`, no new row |
| wrong installation id | `attestation_rejected:installation_mismatch`, no new row |
| wrong ledger epoch | `attestation_rejected:epoch_mismatch`, no new row |
| unknown execution id | `attestation_refused:unknown_execution`, no new row |
| reaper socket absent | `attestation_source_unavailable`, no new row |
| the same signed record projected twice | first `applied`, second `seq_not_increasing` |

### Step 3: §22.16 restart reconciler (partial)

Driver `R.py`: the production start-up path (`create_app` with the worker enabled, so `reconcile_interrupted_on_startup`, the heartbeat and the reconcile loop all run), after a hard crash of the first process (`os._exit(9)` after the container started).

| Case | Observed |
|---|---|
| `1ca2418b-429a-4270-9c6b-7bc4901aa1f8`: backend dead, container exited; the reaper's 15 s lapse path settled it alone (`credentials_unwitnessed`, then `all_classes_clean`) | restart recovery: execution row `running -> failed`; reconciler: glance attestation `verified` (4 witnesses) projected, task `pending -> verified`; no backend write of its own |
| `1f0f3f69-4284-4c73-91d0-0227df7c623d`: reaper cleanup failed (`forwarder_unavailable:retry_budget_exhausted`) | reconciler projected `failed` on every pass (`cleanup_failed`), never `verified`, history kept; after root `operator_retry` (`--apply`, operator `claude-spike`) the reaper cleaned it and the next reconcile projected `verified` |
| `554497f8-8ef7-4635-8d7f-3c9ede23bf5a`: container paused, backend restarted 0.3 s after the crash | **defect, see finding 1** |

Not demonstrated: the reconciler's own path (`scan_state=running` leaves everything unchanged; later `exited` makes the backend attest `credentials_revoked` and `execution_finished` itself, then wait for `verified`). It needs a container that is genuinely running while the restarted backend sees it.

### Step 4: §22.18 checkpoint handshake (PASS)

Driver `K.py`, rollout order as in the design: the reaper (new code, `hello` returns `data.checkpoint`) was already running.

1. Scratch database at `20261224_0026`, table absent; backend **without** the `checkpoint` section: heartbeat healthy.
2. `20261224_0027` applied on the scratch database (alembic `upgrade head`): table present, triggers `trg_reaper_checkpoints_forward_only` and `trg_reaper_checkpoints_no_delete`, 0 rows.
3. Backend **with** the section, first use (trust on first use, logged `reaper_checkpoint_first_use`): healthy; row `(epoch 6e7457bd…, seq 56, head 3b2113caaee7475e…)`. The reaper ledger was copied at this position (reaper stopped briefly).
4. A normal run advanced the ledger; a backend restart then stored `seq 63` (`f76a30573c7c9e7f…`), healthy; a second restart left it unchanged. A restart alone does not advance the position (`hello` appends no ledger event).
5. Direct SQL: lowering `seq`, changing the head at the same `seq` and `DELETE` were each refused by the triggers (`A reaper ledger checkpoint only moves forward` / `Reaper ledger checkpoints cannot be deleted`); the row stayed unchanged.
6. The old ledger copy (seq 56) was restored into the reaper and the reaper restarted (it opens: marker and chain match). A backend restart then sent its stored position (63): the reaper answered `rollback_suspected`; the heartbeat reported `healthy: False, reason rollback_suspected`, stayed that way on a second tick (sticky) and on a fresh backend start; the stored row was unchanged.

### Step 5: reboot ordering (PASS, with one honest limit)

Before: boot id `29279cac-eba8-4cd7-9be0-d2dbee0a89cd`; the tmpfiles file and the `user@999.service` drop-in installed; nothing enabled. After `systemctl reboot` (owner-approved): boot id `fcd3b5da-45c7-40ca-9f02-ec82e3c54d55`; `systemd-tmpfiles-setup.service` active at 5.48 s, `user@999.service` at 7.84 s (monotonic); `/run/cybersentinel-reaper` existed, `cybersentinel-reaper` 0700; inside the rootless daemon's mount namespace it was present (`-> .ro…/cybersentinel-reaper`) **without any manual daemon restart**; the daemon was up with runtime `cs-runc` from `daemon.json`; `cs-tool-v1` was `enforce` (loaded by `apparmor.service` at boot from `/etc/apparmor.d`, nothing loaded by hand); `docker0` was recreated by the rootful daemon. After starting the scratch services by hand, the first run's broker `prepare` returned `True` (run `4bd3fe88…`). Limit: the critical chain shows `user@999.service` already follows `sysinit.target` (which holds tmpfiles), so this run cannot show that the drop-in itself is what orders them; it shows that with the drop-in the order holds and the first `prepare` works.

### Findings

1. **`scan_state` reports a paused container as `exited` (defect).** The reaper's container list reports `State: "paused"`; `forwarder_port.py` maps every list-form state other than `running` to `running=False` (only `created` was fixed in `3401aae`), so `Reaper.scan_state` answered `exited` for a frozen container that was still alive (verified in run `554497f8…`: the reconciler's first pass read `exited`, requested the cleanup, and the reaper then failed to remove the paused container five times). An operator `docker pause` is the realistic cause. The safe mapping is `running` only for `running`, `False` only for `exited`/`dead`, and `None` (unknown) for `paused`, `restarting`, `removing`, `created` and anything unrecognised. **Fixed in the repository afterwards** (`forwarder_port.py`: only `exited`/`dead` read as stopped, a paused container that is alive still reads as running in the inspect form, everything else is unknown; parametrised tests for both forms); not yet re-run on a host, so the reconciler's running-container case is still undemonstrated.
2. **A paused container cannot be cleaned.** The reaper's removal (`kill`, then delete) does not remove a paused container; the pass ended `failed:retry_budget_exhausted`, and root `operator_retry` after `docker unpause` settled it (runs `1f0f3f69…`, `554497f8…`).
3. **The execution row's `cleanup_status` never follows the projection.** After `execution_cleanup_tasks.state = verified`, `assessment_executions.cleanup_status` still read `pending` (and `failed` after restart recovery). The verified projection updates only the cleanup task table. Whether the UI and the report read the task table or the row is a decision for the owner before `real` is enabled.
4. The reaper's own lapse path (15 s without a backend heartbeat) settles a crashed run by itself; a restarted backend then only records the result. Starting the restarted backend quickly (about 0.3 s after the crash in `R.py`) did not prevent that when the cleanup had already been requested.
5. A restarted backend's first heartbeat once logged `reaper_heartbeat_down: reaper_unreachable` about 10 s into start-up while the reaper was busy with another run's cleanup (it serves one request at a time); it recovered without help.
6. The checkpoint row stores `reaper_boot_id = unreported` (the heartbeat does not pass the boot id); harmless, but the column is not informative yet.
7. The forwarder refuses for about 20 s after a fresh start (hold-off); the attester's non-final polling waited it out (step 2).
8. The `py` shim and the `tests` helper imports are needed by the host driver only (Session I finding 3).

### Revert (verified)

Containers (all removed; 0 remain); all `cybersentinel-*` units and sockets (`list-units` empty); the nft table (0); the `cs-tool-v1` profile (unloaded and `/etc/apparmor.d/cs-tool-v1` removed, count 0); `/etc/systemd/system/cybersentinel-*`, `/etc/systemd/system/user@999.service.d`, `/etc/tmpfiles.d/cybersentinel-reaper-runtime.conf`, `/usr/local/sbin/cs-runc`, `/etc/cybersentinel`, `/opt/cybersentinel`, the reaper, staging, broker and harvest state directories, `/run/cybersentinel*`, `/var/lib/systemd/credential.secret`, `/tmp/i`, `/var/tmp/i-save`; images `cs-http-probe:b1`/`b2` and the pulled `gcc` builder (BuildKit cache pruned, 552.3 MB). `daemon.json` is `{"live-restore": true}` again (rootless Docker restarted, daemon id unchanged, runtimes `runc` only, `docker run busybox true` works). `python3-pydantic` and its five dependencies were purged (0 remain). `br_netfilter` was never loaded; `bridge` was already loaded; `docker0` is present (`DOWN`, no containers). Remaining images: `python:3-slim`, `busybox`, `hello-world`. Journal entries cannot be reverted. The host was rebooted once (owner-approved). `claude-spike`, its `authorized_keys` entry and `/etc/sudoers.d/claude-spike` are for the owner to remove; the Session I/J private key stays only in the local scratchpad.

## Session K results (wp0s-lab, 2026-12-28, code at `b896405`, c0 `operator_attested_lab (unverified)`)

`cs-http-probe` only, scratch configs and databases under `/tmp/i`, fixtures on `10.0.2.15:18080/18081` (no external targets). Real execution stays denied in the repository (all flags `False`, `accepted_classes` empty).

### Step 1: image id (PASS)

Two independent builds (`--no-cache --provenance=false --sbom=false`, `rewrite-timestamp=true`, `SOURCE_DATE_EPOCH=0`, builder `gcc@sha256:5a07fd96…2567`) both produced `sha256:2861efaeb939bec9c2cfb877f38a4f52bf0ba458e8b7faf066896a36a3dbf077`, equal to the pinned value. Config agreement check: `AGREE: True`. `br_netfilter` was not loaded.

### Step 2: created, never started (PASS)

Run `f2fe81e4-d481-47a1-ad85-98ad9e2a4938`, container `e96a86594d54`: state `created running=false`; `scan_state` → `unknown` before start and again after the abort; `credentials_revoked` and `execution_finished` ok. Docker events for the container: `create destroy` only (no `kill`, `die` or `stop`); 0 containers left. The reaper attested `verified` / `all_classes_clean` (seq 9, 4 witnesses) after six `pending forwarder_unavailable` polls (fresh-start hold-off). The backend refused it (`attestation_rejected:execution_not_finished`, task stayed `pending`) only because my abort driver never finished the execution row (harness artifact; fail closed).

### Step 3: paused (PASS)

Run `3b662898-8b67-4396-a478-6fe1276f58b2`, container `e9cb10157275` (`paused running=true paused=true`). The restarted backend (production `create_app`, `RealRunReconciler`) passes 1–4: `scan_state=unknown`, result `scan_unknown`, `mutating_calls=[]`, task `pending` (the reconciler left it alone). After `docker unpause` (16:50:47), pass 5: `scan_state=exited` → `credentials_revoked`, `execution_finished` → attestation seq 7 `verified` / `all_classes_clean`, 4 witnesses → task `verified`; execution row `failed/failed`; 0 containers left.

### Step 4: running → exited (PARTIAL: the `exited` transition PASS, a held `running` state NOT demonstrated)

Observed three times (runs `469bdb67-…`, `817d0dd8-…`, `986a4ae3-…`): container already `exited`; the restarted backend pass 1 read `scan_state=exited`, called `credentials_revoked` then `execution_finished`, the reaper attested seq 3 `verified` / `all_classes_clean` with 4 witnesses, task `verified`, projections `(1, registered)`, `(3, verified)`. The paused → unpaused case (step 3) shows the same transition after a non-final reading.

A genuinely `running` container could **not** be held: `cs-http-probe` runs for about 0.17 s (`start=17:02:01.024`, `end=17:02:01.191`, exit 0). Attempts: freezing the backend (the frozen process kept the SQLite file lock, so a restarted backend could not open the database; the reaper's 15 s lapse backstop also removed the container); `kill -s STOP` immediately after `start` through the API (lost the race: events `create start die`). The `running` → `True` mapping is therefore covered only by the host-free unit tests in `test_reaper_forwarder_port.py`, not by a live host reading.

### Findings

1. A second backend cannot open a database another live process holds (`DatabaseInUseError`), even when that process is SIGSTOPped; a freeze harness must copy the database.
2. The reaper's lapse backstop reaps a container 15 s after the backend heartbeat stops; a frozen backend does not keep a run alive.
3. Forwarder fresh-start hold-off again produced `pending forwarder_unavailable` polls (about 20 s).
4. Harness-only problems (not product defects): scratch logs owned by root blocked reruns, and a `pkill -f` pattern killed my own SSH shell.

### Revert

All scratch work removed: fixtures stopped by pid; containers 0; all `cybersentinel-*` units/sockets 0; nft table 0; `cs-tool-v1` unloaded and removed (aa-status count 0); `/etc/cybersentinel`, `/opt/cybersentinel`, `/var/lib/cybersentinel-*`, `/run/cybersentinel*`, the tmpfiles file, the `user@999.service.d` drop-in, `/usr/local/sbin/cs-runc`, `/var/lib/systemd/credential.secret`, `/tmp/i`, `/tmp/k` removed; rootless `daemon.json` restored to `{"live-restore": true}` and the user docker service restarted (daemon id `332529fe-6b39-412b-8b42-9b1ebbe41358`, unchanged; only the default `runc` runtime); `cs-http-probe:b1/b2`, the pinned `gcc` builder image and the build cache removed; the six apt packages purged; `br_netfilter` not loaded; `docker run busybox true` ok; images left `python:3-slim busybox hello-world`. `docker0` reads `DOWN` with no container running. `claude-spike`, its `authorized_keys` entry and `/etc/sudoers.d/claude-spike` remain for the owner to remove.

## Session L results (wp0s-lab, 2026-12-28, code at `b2b01ce`, c0 `operator_attested_lab (unverified)`)

Host: kernel 7.0.0-48-generic, rootless Docker 29.10.2 (daemon id `332529fe-6b39-412b-8b42-9b1ebbe41358`), fresh K1-K4, installation `b0ae0cf9-ec48-4ece-90e1-fa755d9cebf8`, ledger epoch `430ebe69020fd7a39f479e18cce19317`. Scratch configs only (reaper `accepted_classes: ["real"]`, broker `real_enabled: true` in the scratch files), fixtures on `10.0.2.15:18080/18081`, no external targets, `cs-http-probe` only. In the repository `real` stayed denied: `C-SIDECAR` is the only control flag that is `True` (the other 22 are `False`), shipped `accepted_classes` empty, `MockExecutionAdapter`, `nuclei.py` and `backend/migrations` untouched. No reboot.

**Verdict: 3a, 3b, 3c and 3d passed for what they could reach. Not demonstrated: a genuinely `running` container held across a backend restart (as in Session K), the `signature_invalid` refusal against a same-domain wrong key (Session J ran it; here the wrong pin was refused earlier, see 3d), and the broker `start` verb (still needs a fence-bound launch record, so containers were started with `docker start`).**

### 3a: profile load (PASS)

The installed `/etc/apparmor.d/cs-tool-v1` is byte-identical to `execution/policies/apparmor/cs-tool-v1` (`cmp`). Before: `aa-status` listed no `cs-tool-v1`. `apparmor_parser -Q -K` (validate only): exit 0. `apparmor_parser -r`: exit 0. After: `aa-status --json` reported `cs-tool-v1: enforce`, and `/sys/kernel/security/apparmor/profiles` listed `cs-tool-v1 (enforce)`. The source carries exactly these runtime-entry rules: `/mnt/runtime/egress.auth r`, `/mnt/runtime/egress.sock rw`, `/mnt/runtime/llm.auth r`, `/mnt/runtime/llm.sock rw`, `/run/cybersentinel-reaper/*/egress.sock rw`, `/run/cybersentinel-reaper/*/llm.sock rw`. (The compiled policy was not dumped; the behaviour below is the evidence that the rules are in force.)

### 3b: the four entries under confinement (PASS)

A throwaway static C program (installed in a scratch image as `/usr/local/bin/cs-http-probe`, the one path the profile lets execute) ran under `--runtime cs-runc --annotation io.cybersentinel.apparmor-profile=cs-tool-v1`, user 65532, read-only rootfs, `--cap-drop ALL`, network `none`. The scratch runtime directory was `/run/cybersentinel-reaper/l3b` mounted read-only at `/mnt/runtime`, with `egress.sock`, `llm.sock` and a decoy `other.sock` served by a scratch script, plus `egress.auth`, `llm.auth` and a decoy `other.txt` (all world-readable by mode, so a denial of the decoys is the profile's, not file permissions), and a scratch output directory at `/mnt/output`.

| Attempt (confined) | Result |
|---|---|
| `connect` `/mnt/runtime/egress.sock`, write, read | ALLOWED (`egress-ok`) |
| `connect` `/mnt/runtime/llm.sock`, write, read | ALLOWED (`llm-ok`) |
| read `/mnt/runtime/egress.auth`, `/mnt/runtime/llm.auth` | ALLOWED |
| `connect` `/mnt/runtime/other.sock` | DENIED, EACCES (kernel: `operation="connect" profile="cs-tool-v1" name="/run/cybersentinel-reaper/l3b/other.sock" requested_mask="wr" denied_mask="wr"`) |
| read `/mnt/runtime/other.txt` | DENIED, EACCES (kernel: `operation="open" ... name="/mnt/runtime/other.txt" requested_mask="r" denied_mask="r"`) |
| `socket(AF_INET, SOCK_RAW)`, `socket(AF_PACKET, SOCK_RAW)` | DENIED, EACCES (kernel: `operation="create" class="net" family="inet"/"packet" sock_type="raw"`) |
| write `/mnt/output/ok.txt` | ALLOWED |
| `socket(AF_INET, SOCK_STREAM)` | ALLOWED |
| list `/mnt/runtime`; write `/mnt/runtime/llm.auth`, `/mnt/runtime/new.txt`, `/etc/x`; write `/tmp/x`, `/var/tmp/x` | DENIED, but the same in the unconfined control (file mode, read-only mount or read-only rootfs), so these are **not** evidence for the profile |

Control: the same image with `--security-opt apparmor=unconfined` reached `other.sock` (`OTHER-REACHED`) and read `other.txt`, which shows the two decoy denials come from `cs-tool-v1`. There was no kernel record for the four allowed entries. The journal also showed unrelated `apparmor="DENIED" profile="who"` lines (the host's own `who` profile, from the SSH session). Not done: running the same test with a profile that lacks the `llm` lines to show those lines are what allow `llm.sock` (the decoy denial shows the allow-list is specific, not that these two lines are the cause).

### 3c: attestation fetch, reconciler, checkpoint handshake, controls hash

- **Controls-manifest hash.** The pinned `controls_hash` in the scratch `creation-broker.json` was regenerated for the current manifest (`C-SIDECAR` `True`, 22 others `False`, 23 required controls): **old `817e0205f6f869c44d21bce6ab8ec344c9cc49a29fa0a95109e9e7207a739aa2`, new `bb77488941399f99c207ba2977d80ab8e07c2dd5192b40ae03f6cd74a83201ae`** (equal to `controls_manifest_hash()` of the deployed code). With the new hash the broker `prepare` returned `True`. With the broker pinned to the old hash it answered `prepare -> False controls_not_covered` (run not prepared); restoring the new value gave `True` again.
- **Attestation fetch (PASS).** Runs `485ff221-6721-467e-abb7-081404c018f6` and later: the supervisor's attester read `get_attestation ok=True seq=2 state=verified reason='all_classes_clean' witnesses=4`; the execution row `completed`, the cleanup task `verified`, fixture log `GET / HTTP/1.0 200`, 0 containers left, docker events `create start die destroy`. `reaper evidence` for `egress.auth` (`rt-file-v1`) and `egress.sock` (`rt-socket-v1`) came from the reaper.
- **Reconciler (PASS, same two cases as Sessions J/K).** The production start-up path (`create_app`, worker enabled, `R.py`) after a hard crash of the first process. (a) Container already `exited` (`08670ec9-0034-4ade-a590-b802e959e161`; the probe finished before the pause): pass 1 `scan_state=exited` -> `credentials_revoked`, `execution_finished`, attestation seq 3 `verified` with 4 witnesses, task `verified`; projections `(1, registered)`, `(3, verified)`. (b) Paused container (`3715364d-e234-410c-8974-5eebb2582687`, probe held open by a silent listener): passes 1-4 `scan_state=unknown`, result `scan_unknown`, `mutating_calls=[]`, task `pending`, attestation `registered` each time; after `docker unpause` pass 5 `scan_state=exited` -> the two reaper verbs -> seq 7 `verified`, task `verified`. Docker events: `create start pause unpause die destroy` (no `kill`). A second unpause watcher left over from case (a) printed `is not paused`; harness artifact.
- **Checkpoint handshake (PASS).** Driver `K.py`: scratch database at `20261224_0026`, backend without the section healthy; `upgrade head` created the table and the triggers `trg_reaper_checkpoints_forward_only` and `trg_reaper_checkpoints_no_delete`; first use stored `(epoch 430ebe69..., seq 30, head b8866d7c481c5307)`; the ledger was copied there (reaper stopped briefly); a normal run and a backend restart stored `seq 36` (`eafa85886161b341`), a second restart left it unchanged; a lowering `UPDATE` and a same-seq different-head `UPDATE` were refused (`A reaper ledger checkpoint only moves forward`), `DELETE` was refused (`Reaper ledger checkpoints cannot be deleted`); after restoring the old ledger copy the backend's heartbeat read `healthy: False reason: rollback_suspected`, still unhealthy on a second tick and on a fresh start, row unchanged. Harness note: my first copy of `K.py` selected a column that does not exist (`first_seen_boot_id`; the table has `reaper_boot_id`); fixed and rerun from phase A.

### 3d: cleanup facts only from the reaper's signed attestation (PASS for what it could reach)

- In the good-pin run the backend stored the cleanup fact only as the projection of the reaper's attestation: `reaper_attestation_projections` `(installation b0ae0cf9..., seq 2, attested_state verified, reason all_classes_clean, previous pending, projected verified)` and `execution_cleanup_tasks.state = verified`, while the row's own `assessment_executions.cleanup_status` stayed `pending` (it is not the source of truth: ADR-020 decision, the cleanup task table is).
- While the reaper's state was `registered` (paused case) the task stayed `pending` through four passes; nothing was claimed from the backend's side.
- With the backend's attestation pin pointed at the wrong key file (the K2 backend pin instead of the reaper K3 pin) the backend refused to build the attester at all (`RealLaunchConfigError: the K3 pin is not usable: pin file does not list a domain this service verifies in`), the run was not prepared, `execution_cleanup_tasks` stayed `pending` and there were 0 projection rows. This is fail-closed at start-up, not the `signature_invalid` path; that path (and wrong installation, wrong epoch, unknown execution, unreachable reaper, replay) was last run on the host in Session J and not repeated here.

### Findings

1. `assessment_executions.cleanup_status` still reads `pending` after the task is `verified` (known since Session J finding 3; the owner decided the task table is authoritative). Anything that shows `cleanup_status` from the row would disagree with the task table.
2. `K.py` is a host-only driver kept in the scratchpad, not in the repository; the version recovered from the transcript needed the column fix above.
3. The `list /mnt/runtime` and `/etc`, `/tmp`, `/var/tmp` write denials in 3b are the base container's, not `cs-tool-v1`'s; only the decoy socket, decoy file and raw-socket denials are the profile's.

### Revert (verified)

Fixtures stopped by pid (`30435`, `31931`); containers 0; all `cybersentinel-*` units and sockets (`list-units` count 0); nft table `inet cybersentinel_egress` (0); `cs-tool-v1` unloaded and `/etc/apparmor.d/cs-tool-v1` removed (`aa-status` count 0); `/etc/systemd/system/cybersentinel-*`, `/etc/systemd/system/user@999.service.d`, `/etc/tmpfiles.d/cybersentinel-reaper-runtime.conf`, `/usr/local/sbin/cs-runc`, `/etc/cybersentinel`, `/opt/cybersentinel`, `/var/lib/cybersentinel-*`, `/run/cybersentinel*` (including the scratch `l3b` runtime dir), `/var/lib/systemd/credential.secret`, `/var/tmp/ledger-save`, `/tmp/i`, `/tmp/k`, `/tmp/b3` removed; rootless `daemon.json` restored to `{"live-restore": true}` and the user docker service restarted (daemon id unchanged, runtimes `io.containerd.runc.v2 runc` only); images `cs-l3b:t`, `cs-http-probe:b1/b2` and the pulled `gcc` builder removed and the build cache pruned (554.7 MB); the six apt packages purged (`dpkg -l | grep -c python3-pydantic` = 0); `br_netfilter` was never loaded; `docker0` present (`DOWN`); remaining images `python:3-slim busybox hello-world`; `docker run busybox true` works. Journal entries cannot be reverted. `claude-spike`, its `authorized_keys` entry (the Session L throwaway key) and `/etc/sudoers.d/claude-spike` are for the owner to remove; the Session L private key stays only in the local scratchpad.

## Session M results (wp0s-lab, 2026-12-29, code at `079a76b`, c0 `operator_attested_lab (unverified)`)

Host: kernel 7.0.0-48-generic, rootless Docker (daemon id `332529fe-6b39-412b-8b42-9b1ebbe41358`), fresh K1-K4, ledger epoch `23ae54bc48933cec3a711cf9b5203fa4`. The harness (tarballs, scratch configs, drivers) was rebuilt from the repository because the scratchpad had been emptied; the Python dependencies were shipped as a vendor directory built from the repository's virtual environment, plus the distribution's `python3-pydantic` as in earlier sessions. Scratch only: reaper `accepted_classes: ["real"]` and broker `real_enabled: true` in the scratch files, fixtures on `10.0.2.15:18080`, no external targets, `cs-http-probe` only. In the repository nothing changed: 22 of 23 flags `True`, `C-LLMBROKER` `False`, shipped `accepted_classes` empty, `backend/migrations`, `nuclei.py` and `MockExecutionAdapter` untouched. No reboot.

**Verdict: the Item 6 manifest works with the deployed stack (hash accepted and old hash refused), the gate still denies `real`, and the production flow for `cs-http-probe` runs end to end on the host when the scratch deployment drives it. Not run on the host: the Emergency Stop path and the engagement-withdrawal and HTTPS-without-attestation cases (host-free tests only).**

### Step 1: controls hash

Old (Session L, only `C-SIDECAR` true) `bb77488941399f99c207ba2977d80ab8e07c2dd5192b40ae03f6cd74a83201ae`; new (22 of 23 true) `97977c143776d58db05565dcb462f854557e3efeb5056a9a6179e66369c414d5`, equal to `controls_manifest_hash()` of the deployed code. Image id reproduced (`sha256:2861efae…f3dbf077`, two `--no-cache` builds), configuration agreement `AGREE: True`, `cs-tool-v1` `enforce`, `cs-runc` registered. With the new hash in the scratch broker config `prepare` returned `True`; with the broker pinned to the old hash it answered `prepare -> False controls_not_covered`; restoring the new value gave `True` again.

### Step 2: gate in the deployment (output of `G.py`)

`true flags: 22 of 23`; `unmet_real_controls(): ('C-LLMBROKER',)`; `real_controls_satisfied(): False`; `ELIGIBLE_EXECUTION_CLASSES: ['simulation']`; `creation_denial_reasons(real, [simulation, real], adapter=None): ('execution_class_not_eligible',)` and with `('http-probe','1.0.0')`: `()`; the start-up clamp with production inputs: `ready=False reasons=('controls_unmet',)`. Reading the source: the prelaunch and fence evaluators append `real_launch_not_supported` for **every** real request (not only while a control is unmet) and the worker permit reads only `ELIGIBLE_EXECUTION_CLASSES`. So making all 23 flags `True` is necessary but **not sufficient** to launch `real`: those two gates (and the shipped reaper `accepted_classes`) are separate, still-closed changes.

### Step 3: flow (driven by the scratch driver; the production `launch` path is still gated, so the supervisor, egress, broker, reaper and attester were exercised directly)

- **Success** (`485…` series: run `f3598cca-48ec-4d7b-a692-42496c6b5bd0`): heartbeat healthy; plan `('sha256:2861efae…', 'http-probe-v1', ('--egress', 'http://10.0.2.15:18080'), 'internal_only', EgressPins(ip='10.0.2.15', port=18080))`; `prepare -> True`; reaper evidence for `egress.auth` (`rt-file-v1`, `0440`) and `egress.sock` (`rt-socket-v1`, `0620`); `scan_state before start -> unknown`; egress activated; container `create start die destroy` (0 left); fixture log `GET / HTTP/1.0 200`; attestation `seq=2 state=verified reason='all_classes_clean' witnesses=4`; row `completed`, exit 0; cleanup task `verified`; projection `(seq 2, verified, verified)`; one `execution_evidence` row and one `execution_findings` row (`HTTP service answered with status 200`, severity `info`, asset `http://10.0.2.15:18080`); audit `assessment.created`, `policy.snapshot_created`, `policy.checkpoint_b_evaluated`, `execution.queued`, `execution.claimed`, `execution.completed`. `assessment_executions.cleanup_status` still `pending` (the cleanup task table is authoritative).
- **Tool-reported failure** (nothing listening on `10.0.2.15:18082`): `prepare -> True`; row `failed`; no evidence or findings; attestation `verified`, task `verified`; audit `execution.failed`.
- **Policy refusal** (engagement without `allow_private_targets`): `reserve` raised `EgressUnavailable egress_scope_refused`; nothing was provisioned; 0 containers.

### Not run on the host

Emergency Stop (active `real` cancel refused with `409 real_run_use_emergency_stop`, stop confirmed by termination), engagement withdrawal before the next decision, and an HTTPS hostname without attestation: these are covered by host-free tests in the suite (2911 passed at `079a76b`), not rehearsed on the host. The broker `start` verb and the real `launch` path are not run (gated). `C-LLMBROKER`, the production claude-proxy upstream dispatcher and shipped `accepted_classes` remain the blockers for a gate-open `real` run.

### Revert (verified)

Fixture stopped by pid; containers 0; all `cybersentinel-*` units and sockets (count 0); nft table (0); `cs-tool-v1` unloaded and removed (`aa-status` 0); `/etc/systemd/system/cybersentinel-*`, `/etc/systemd/system/user@999.service.d`, the tmpfiles file, `/usr/local/sbin/cs-runc`, `/etc/cybersentinel`, `/opt/cybersentinel`, `/var/lib/cybersentinel-*`, `/run/cybersentinel*`, `/var/lib/systemd/credential.secret`, `/tmp/i`, `/tmp/k` removed; `daemon.json` restored to `{"live-restore": true}` (daemon id unchanged, runtimes `io.containerd.runc.v2 runc`); images `cs-http-probe:b1/b2` and the `gcc` builder removed, build cache pruned (552.3 MB); the six apt packages purged (0 remain); remaining images `python busybox hello-world`; `docker run busybox true` ok; `br_netfilter` never loaded; `docker0` present (`DOWN`). Journal entries cannot be reverted. `claude-spike`, its `authorized_keys` entry (the Session M throwaway key) and `/etc/sudoers.d/claude-spike` are for the owner to remove.

## Session N results (wp0s-lab, 2026-12-29, code at `ae10746`, c0 `operator_attested_lab (unverified)`)

Host: kernel 7.0.0-48-generic, rootless Docker (daemon id `332529fe-6b39-412b-8b42-9b1ebbe41358`), fresh K1-K4, ledger epoch `eec741aa1447ecec090810a8ae6fccf7`. Scratch only: reaper `accepted_classes: ["real"]` and broker `real_enabled: true` in the scratch files, a loopback stub standing in for claude-proxy (`POST /complete` on `127.0.0.1:18765`, canned replies, no model call), no external targets. In the repository nothing changed: 23 of 23 flags `True`, `ELIGIBLE_EXECUTION_CLASSES = {simulation}`, shipped `accepted_classes` empty, `backend/migrations`, `nuclei.py` and `MockExecutionAdapter` untouched. No reboot was requested by me; **the VM stopped by itself part-way through the first pass** (SSH refused for several minutes, uptime afterwards 12:21). After it came back I checked what had survived (files, images and the loaded AppArmor profile persisted; `/tmp`, the units and the stub did not), restarted the services in the Session M order and re-ran the cases below. `install.sh` was first called with a flag it does not know (`--dry-run`, usage error, nothing done) before `--apply`.

**Verdict: the LLM path works on the host for what it could reach. Not demonstrated: the production `launch` path (still gated), the supervisor, and a backend-recorded cleanup verdict (see "Gap").**

### 1. Controls hash and gate (PASS)

Pinned in the scratch broker config: `20575b9405f1882afe9e61a3542ff9c86427f5d14f8c333691c67dc8e82e3a4a` = `controls_manifest_hash()` of the deployed code. `G.py`: `true flags: 23 of 23`, `unmet_real_controls(): ()`, `real_controls_satisfied(): True`, `ELIGIBLE_EXECUTION_CLASSES: ['simulation']`, `creation_denial_reasons(real, [simulation, real], adapter=None): ('execution_class_not_eligible',)`, start-up clamp `ready=True reasons=()`; the prelaunch/fence evaluators still add `real_launch_not_supported` (source, not run). Image id reproduced by two `--no-cache` builds (`sha256:2861efae…f3dbf077`). A scratch client image `cs-llm-client:n1` (`sha256:e13125bf30121d05a61b49bc6d9e886b4bf4a19828a437a4f22a5617757608e6`, built from the repository Dockerfile with a throwaway static C client installed as `/usr/local/bin/cs-http-probe`) was added to the scratch broker's approved images; `agree.py` was therefore not run (it requires exactly one approved image).

**Old hash refused.** With the broker pinned to `97977c143776d58db05565dcb462f854557e3efeb5056a9a6179e66369c414d5`: `prepare -> False controls_not_covered`, and the lease reserved before it was revoked by teardown (`verify_lease` refused). Restoring the new value and restarting the broker was verified (`active`).

```
containers left after slow case: 0
== broker pinned to OLD: "controls_hash": "97977c143776d58db05565dcb462f854557e3efeb5056a9a6179e66369c414d5"  active=active
NOT PREPARED
request: network_mode=none image=sha256:e13125bf30121d05a61b49bc6d9e886b4bf4a19828a437a4f22a5617757608e6 args=('ok',)
reserve ok; leases held: ('8676a863-0baa-4f83-a091-daffc48ce69f',)
prepare -> False controls_not_covered
refused prepare: lease revoked by teardown (verify_lease refused)
== restored: "controls_hash": "20575b9405f1882afe9e61a3542ff9c86427f5d14f8c333691c67dc8e82e3a4a"  active=active
containers: 0
```

### 2. Fail-closed cases (PASS; `N.py failclosed`, backend account)

```
F1 no proxy URL: build_llm_lifecycle -> None
F1 pipeline without a lifecycle: reserve -> llm_not_configured
F2 URL without provider id -> DispatcherConfigError: provider_id_required
F3 non-loopback URL without opt-in -> DispatcherConfigError: non_loopback_proxy_not_allowed
F4 other provider id -> DispatcherError: provider_mismatch | stub requests received: 0
F5 nothing listening on the proxy port -> DispatcherError: upstream_unreachable after 0.8s (one retry, then fail closed)
F6 control, configured provider -> content='stub-reply' provider_model='stub-model' | stub requests: 1
F7 after revoke_execution -> DispatchRevoked; stub requests: 1
--- stub log lines: 1
```

### 3. Valid request through the confined `llm.sock` (PASS)

Run `n_ok`: broker `prepare -> True` for a no-network run with the `llm.sock` and `llm.auth` entries; container user `65532:65532`, read-only rootfs, network `none`, runtime `cs-runc` (AppArmor profile `cs-tool-v1`), `cap-drop ALL`. The reaper observed `llm.auth` as `rt-file-v1` (`0440`) and `llm.sock` as `rt-socket-v1` (`0620`). The client (read `llm.auth`, connected `llm.sock`, one chat request containing `api_key=hunter2hunter2secret`, an `sk-` key and its own token) got `HTTP/1.1 200` with the stub's reply. The stub received exactly one request with the secrets and the token secret redacted (the token id is left), the audit record carries the provider (matches) and model `stub-model`, `prepare`/teardown order was reserve, prepare, entries, activate, start, exit, teardown. After teardown: lease list empty, old token refused (`credential has been revoked`), a later upstream call for that execution raised `DispatchRevoked`. The reaper accepted `credentials_revoked` and `execution_finished`; `get_attestation` returned `verified`, `all_classes_clean`, 4 witnesses.

```
execution=8f72ec43-3bca-44ba-96d9-682dcc7bb15a container=0527e4292b2d
===== client output (docker start -a)
token-bytes=86
mode=ok bytes=361
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 270
Connection: close

{"id": "chatcmpl_592952fe-b5d", "object": "chat.completion", "model": "stub-model", "choices": [{"index": 0, "message": {"role": "assistant", "content": "stub-reply"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 23, "completion_tokens": 2, "total_tokens": 25}}
container exit code: 0
===== driver log
prepare -> True None
container exited: True
broker audit records (provider, model, outcome, tokens): [(True, 'stub-model', 'success', 23, 2, None)]
after teardown: leases held: ()
old token refused: Tool LLM Broker credential has been revoked.
later upstream call for this execution -> DispatchRevoked
stub received 1 request(s) in this case
  stub saw: path=/complete model='stub-model' system_prompt='' user_prompt='user: hello api_key=[REDACTED] [REDACTED] tok=592952fe-b5dd-4f12-ab82-5b811ebcd06c.[REDACTED]'
  stub body contains raw secrets: False
get_attestation ok=True reason=None ('verified', 'all_classes_clean', 4)
attest outcome -> AttestOutcome(state=None, reasons=('attestation_rejected:no_cleanup_task',))
cleanup task: []
===== docker events
create attach start die destroy
```

### 4. Refusals (PASS): no token, bad token, wrong path

| Case | Client got | Stub requests | Broker audit records |
|---|---|---|---|
| no `Authorization` | `401 unauthorized` (`Missing Tool LLM Broker credential.`) | 0 | none |
| last byte of the token flipped | `401 unauthorized` (`Invalid or unknown Tool LLM Broker credential.`) | 0 | none |
| `POST /v1/other` with a valid token | `404 endpoint_not_allowed` | 0 | none |

```
execution=b071cd38-641b-4ab9-b691-b224cc7be085 container=e3ab3a9edb36
===== client output (docker start -a)
token-bytes=86
mode=notoken bytes=174
HTTP/1.1 401 Unauthorized
Content-Type: application/json
Content-Length: 74
Connection: close

{"error": "unauthorized", "detail": "Missing Tool LLM Broker credential."}
container exit code: 0
===== driver log
prepare -> True None
container exited: True
broker audit records (provider, model, outcome, tokens): []
after teardown: leases held: ()
old token refused: Tool LLM Broker credential has been revoked.
later upstream call for this execution -> DispatchRevoked
stub received 0 request(s) in this case
get_attestation ok=True reason=None ('verified', 'all_classes_clean', 4)
attest outcome -> AttestOutcome(state=None, reasons=('attestation_rejected:no_cleanup_task',))
cleanup task: []
===== docker events
create attach start die destroy
execution=70ebd689-3b4b-4090-af2a-2f4c5c5a3d11 container=1df9414d39b0
===== client output (docker start -a)
token-bytes=86
mode=badtoken bytes=185
HTTP/1.1 401 Unauthorized
Content-Type: application/json
Content-Length: 85
Connection: close

{"error": "unauthorized", "detail": "Invalid or unknown Tool LLM Broker credential."}
container exit code: 0
===== driver log
prepare -> True None
container exited: True
broker audit records (provider, model, outcome, tokens): []
after teardown: leases held: ()
old token refused: Tool LLM Broker credential has been revoked.
later upstream call for this execution -> DispatchRevoked
stub received 0 request(s) in this case
get_attestation ok=True reason=None ('verified', 'all_classes_clean', 4)
attest outcome -> AttestOutcome(state=None, reasons=('attestation_rejected:no_cleanup_task',))
cleanup task: []
===== docker events
create attach start die destroy
execution=389c6a9a-7d3e-4c7f-9048-77ff83149b71 container=90468cc591c2
===== client output (docker start -a)
token-bytes=86
mode=badpath bytes=172
HTTP/1.1 404 Not Found
Content-Type: application/json
Content-Length: 75
Connection: close

{"error": "endpoint_not_allowed", "detail": "Broker endpoint not allowed."}
container exit code: 0
===== driver log
prepare -> True None
container exited: True
broker audit records (provider, model, outcome, tokens): []
after teardown: leases held: ()
old token refused: Tool LLM Broker credential has been revoked.
later upstream call for this execution -> DispatchRevoked
stub received 0 request(s) in this case
get_attestation ok=True reason=None ('verified', 'all_classes_clean', 4)
attest outcome -> AttestOutcome(state=None, reasons=('attestation_rejected:no_cleanup_task',))
cleanup task: []
===== docker events
create attach start die destroy
```

### 5. In-flight revoke (PASS)

Run `n_slow`: the stub holds a request for 40 s; once the stub had received it the driver ran teardown. Teardown took 0.00 s; the client's connection was closed with no response (`EMPTY-RESPONSE`, client exit 4) instead of waiting for the stub; no audit record was written; the lease list was empty, the old token refused, and a later upstream call raised `DispatchRevoked`. The stub saw its one request with the secrets redacted. 0 containers were left. (The `destroy` event fell outside the 120 s event window the harness reads; `docker ps -a` showed 0 containers afterwards.)

```
execution=ada21aa5-804f-48a1-992b-29a079b22213 container=65d6c1fc3e6a
===== client output (docker start -a)
token-bytes=86
mode=slow bytes=0

EMPTY-RESPONSE (connection closed)
container exit code: 4
===== driver log
prepare -> True None
slow case: stub has received the in-flight call: True -> teardown now (revoke while the upstream call is in flight)
teardown took 0.00s
broker audit records: []
after teardown: leases held: ()
old token refused: Tool LLM Broker credential has been revoked.
later upstream call for this execution -> DispatchRevoked
stub received 1 request(s) in this case
  stub saw: path=/complete model='stub-model' system_prompt='' user_prompt='user: SLOW please answer api_key=[REDACTED] [REDACTED] tok=3de94b20-8fde-42d0-a31a-32558a9dd733.[REDACTED]'
  stub body contains raw secrets: False
get_attestation ok=True reason=None ('verified', 'all_classes_clean', 4)
attest outcome -> AttestOutcome(state=None, reasons=('attestation_rejected:no_cleanup_task',))
cleanup task: []
===== docker events
create attach start die
```

### Gap

The scratch driver does not create the `execution_cleanup_tasks` row that the supervisor creates, so the backend's `attest` step returned `attestation_rejected:no_cleanup_task` and `cleanup task: []` in every run. That is a harness limitation, not a finding about the product. What was shown is the reaper's own verdict (`get_attestation` `verified`, `all_classes_clean`, 4 witnesses) and the two reaper verbs being accepted; **no backend-recorded cleanup verdict was demonstrated in Session N**. Also not run: the supervisor, the broker `start` verb (containers were started with `docker start -a`), the Emergency Stop path, and a revoke exercised through `RealLaunchPipeline` on the host (the pipeline orders are covered by host-free tests).

### Revert (verified)

Stub stopped by pid (0 processes, port 18765 closed); containers 0; all `cybersentinel-*` units (0); nft table (0); `cs-tool-v1` unloaded and `/etc/apparmor.d/cs-tool-v1` removed (`aa-status` 0); `/etc/systemd/system/cybersentinel-*`, `user@999.service.d`, the tmpfiles file, `/usr/local/sbin/cs-runc`, `/etc/cybersentinel`, `/opt/cybersentinel`, `/var/lib/cybersentinel-*`, `/run/cybersentinel*`, `/var/lib/systemd/credential.secret`, `/tmp/k`, `/tmp/i`, `/tmp/stub.py`, `/tmp/k-*.tgz` and `/var/tmp/k-daemon.json.orig` removed; `daemon.json` restored from the saved copy to `{"live-restore": true}` (daemon id unchanged, runtimes `io.containerd.runc.v2 runc`); images `cs-http-probe:b1/b2`, `cs-llm-client:n1` and the `gcc` builder removed and the build cache pruned (557 MB); the `python3-pydantic` packages purged (0 remain); remaining images `python busybox hello-world`; `docker run busybox true` ok; `br_netfilter` never loaded; `docker0` present (`DOWN`). Journal entries cannot be reverted. `claude-spike`, its `authorized_keys` entry (the Session N throwaway key) and `/etc/sudoers.d/claude-spike` are for the owner to remove.

## Session O results (wp0s-lab, 2026-12-29, code at `de1ee81`, c0 `operator_attested_lab (unverified)`)

**Verdict: STOPPED, 1 of 7 cases attempted, none completed.** The production `POST /executions/{id}/real-launch` route was reached and recorded a real prelaunch decision, but two findings block the rest of the rehearsal on this host layout. No check was loosened to get past either. Nothing in the repository was changed in this session; the scratch driver (`O.py`, `V.py`) lives only in the scratchpad.

Host: rebuilt from the repository as in Sessions M and N (vendor directory, `install.sh --apply`, fresh K1-K4, image `sha256:2861efae…f3dbf077` reproduced by two `--no-cache` builds, controls hash `20575b94…e3a4a`, ledger epoch `734d22bb4ab3acb0289783f87932d8c0`, all four services `active`). Rehearsal-only setting: the scratch reaper configuration carried `accepted_classes: ["real"]` (the shipped default stays empty).

### What worked (through the production code)

- A `real` `http-probe` `1.0.0` execution was created with the production services (engagement, URL target, authorization, checkpoint A, assessment, checkpoint B, `prepare_execution`), frozen to the rootless daemon. Owner-side facts (private targets, lab flag, permitted classes) were set by SQL on the scratch database, as the owner would. Checkpoint A denied a non-canonical URL (`POLICY_INPUT_INVALID`); `http://10.0.2.15:18080/` (trailing slash) was accepted (`policy_verified`, `SCOPE_MATCHED_OFFLINE`, `DESTINATION_PRIVATE_OPT_IN_PERMITTED`).
- Reaper heartbeat healthy through the app object (`heartbeat healthy: True ok`).
- The route, gateway and hand-off ran: claim, then the shared prelaunch recorded `provision_requested` and `provision_authorized`.

### Finding 1: the backend cannot claim a `real` execution on this host layout

`claim_real` asks the backend's own runtime for the daemon identity (`verify_daemon`). That runtime is `RootlessDockerCliRuntime` bound to `/run/user/<backend uid>/docker.sock`. The lab's rootless daemon belongs to `cybersentinel-runtime` (uid 999); the backend runs as `cybersentinel` (uid 995). Output of `V.py` run as the backend account:

```
backend uid: 995 endpoint socket: /run/user/995/docker.sock
verify_daemon -> RuntimeUnavailableError: Rootless Docker daemon socket is not accessible.
/run/user/995/docker.sock: No such file or directory; /run/user/999/docker.sock: Permission denied
```

Result in the route: `409 claim_refused` (the execution stays `queued`). The reviewed design says the backend has no daemon access in `real`, yet the claim step needs a daemon identity from it. Getting past it in the scratch driver required a stand-in runtime that returns the broker's configured daemon id; that is not the production behaviour and is recorded here only to show what lies beyond.

### Finding 2: the in-process driver cannot be in `system_unix` mode, so readiness denies

With the stand-in runtime the hand-off reached the pipeline and ended `failed` with `readiness:mode_not_system` (the prelaunch decision `provision_authorized` was recorded; cleanup task `verified`, nothing provisioned, 0 containers). The check is correct: the app was in `development_tcp`. `create_app` refuses `system_unix` without a systemd-passed socket, and `system_unix` also enforces the desktop control session. Running the real `python -m app.serve` under socket activation with a control-session handshake was not attempted.

### Cases not run

1 success, 2 failure, 3 refusal by the shipped reaper, 4 Emergency Stop confirmed by termination, 5 409 on per-run cancel, 6 mid-run withdrawal refusal, 7 HTTPS hostname with and without attestation: not run on the host. Host-free coverage is unchanged (`test_real_production_path.py`, `test_real_cancel_refusal.py`, `test_hostname_attestation.py`). The broker `start` verb was not reached.

### Revert (verified)

Fixture stopped (0 `http.server` processes); containers 0; `cybersentinel-*` units 0; nft table 0; `cs-tool-v1` unloaded (0); `/etc/cybersentinel`, `/opt/cybersentinel`, `/var/lib/cybersentinel-*`, `/run/cybersentinel*`, `/usr/local/sbin/cs-runc`, `/tmp/i`, `/tmp/k`, `/var/lib/systemd/credential.secret` gone; `daemon.json` restored to `{"live-restore": true}`; daemon id `332529fe-6b39-412b-8b42-9b1ebbe41358` unchanged; images `python busybox hello-world`; `busybox` runs; `python3-pydantic` purged (0); `docker0` present (state `DOWN`, no containers). One slip: my first revert attempt used `pkill -f` and killed its own SSH session before doing anything; I re-ran it with a process-count check instead.
