# Lab install templates (L0: written, never run on a host)

**Status: UNTESTED TEMPLATES.** Everything here was written without access to `wp0s-lab` and has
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
