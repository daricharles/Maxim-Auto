# ADR-014: Isolated Service Account for the Backend and Rootless Runtime

**Status:** Accepted (implementation staged; see "Implementation status")  
**Date:** 2026-12-20

## Context

The backend runs as the desktop user (`destiny`), who is a member of `docker`, `sudo` and `lxd`.
The rootless Docker daemon runs as the same user. A read-only investigation showed that its
daemon processes keep the `docker` supplementary group and can reach the rootful socket, which is
equivalent to root. A compromise of the backend, the rootless daemon or the runtime is therefore a
host compromise.

## Decision

1. **Dedicated account.** A `cybersentinel` account with a `nologin` shell, a locked password, a
   `0700` home at `/var/lib/cybersentinel`, its own non-overlapping subordinate UID/GID ranges and
   no membership in `docker`, `sudo`, `lxd`, `adm` or the desktop user's group. It owns both the
   backend and its rootless Docker daemon.
2. **System-managed backend.** The backend runs as a system service (`User=cybersentinel`),
   independently of Tauri. The rootless daemon runs as that account's systemd **user** service with
   linger, because Docker does not support rootless `dockerd` as a system unit.
3. **Desktop communication** uses systemd socket activation on a protected Unix socket (ADR-015).
4. **ID mapping is read, never assumed.** Container-to-host UID/GID translation comes from
   `/proc/<child_pid>/uid_map` and `gid_map`. Malformed, overlapping or insufficient maps, and maps
   that place subordinate IDs on host root or the daemon owner, fail closed.
5. **Data is preserved.** Migration copies the database with SQLite's online backup API and keeps
   execution history, `runtime_kind`/`daemon_id`, evidence and hashes unchanged. Existing
   executions are never reassigned to the new daemon, and resources are never marked verified
   because a different daemon does not know them. Originals are left untouched.
6. **AppArmor remains a separate, unresolved security gate.** Rootless containers currently run
   without AppArmor enforcement. This ADR does not change that, and third-party tools stay blocked
   on it.

## Accepted limitation

Any process running as `destiny` can do whatever the desktop application can do, because it can
open the same socket. The Tauri process itself also keeps `destiny`'s privileges, including
`docker`. This design removes the **backend's and runtime's** access to them, not the desktop
user's.

## Consequences

- The service account cannot read the desktop user's files or keyring. Report export and local
  source import must go through the desktop application, and secrets need a new store.
- Backend code must be installed outside the developer checkout, read-only to the service.
- A new daemon has a new engine ID, so active and unfinished cleanup work must be settled on the
  old daemons before cutover.
- The shared kernel remains a boundary; only a virtual machine would remove it.

## Implementation status

Implemented: dynamic ID mapping (item 4) and the backend transports of ADR-015.  
Not implemented: the account, subordinate ranges, service and socket units, rootless daemon,
desktop connect mode, secret store and data migration. No host configuration has been changed.
