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
- There is no creation broker service, no reaper service and no c0 lab gate yet.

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
