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

## Amendment (2026-12-21, scoped)

This amendment adds conditions and does not change the decision above.

- Enabling linger, creating the account and ranges, and installing units are installer steps that
  are **gated** by [SYSTEM_MODE_ROADMAP.md](../SYSTEM_MODE_ROADMAP.md); they must not be done by hand
  on a workstation holding real data.
- Data migration is preceded by the cutover preflight in
  [REAPER_ENGINEERING_DESIGN.md](../REAPER_ENGINEERING_DESIGN.md) §10. Old rootful cleanup state that
  is `pending`, `failed` or `ownership_unknown` blocks cutover; ownership is never transferred to
  the rootless daemon and no override exists.
- The independent reaper runs as a separate account (`cybersentinel-reaper`) and reaches the rootless
  daemon **only through a restricted Docker API forwarder that runs under its own dedicated account
  (`cybersentinel-forwarder`)**; it never holds the raw Docker socket
  ([ADR-017](ADR-017-independent-execution-reaper-and-recovery-watchdog.md) §2).
- **Superseded by Amendment 2 below:** that the `cybersentinel` account owns the rootless daemon
  (items 1 and 2 of the Decision) and the earlier statement that blocker B-1 awaited a decision.
- Rootless is not AppArmor confinement; see [ADR-018](ADR-018-apparmor-confinement-for-rootless-execution.md).
- The secret store is specified in [ADR-019](ADR-019-service-account-key-management.md).

## Amendment 2 (2026-12-21): separate daemon ownership (Q-12, Option B)

**Status of this amendment: Proposed, like this ADR's sibling decisions. User decision recorded; design only.**

**Decision.** The rootless Docker daemon runs under a **dedicated daemon-owner account**,
`cybersentinel-runtime`, separate from the backend account (`cybersentinel`), the reaper
(`cybersentinel-reaper`), the forwarder (`cybersentinel-forwarder`) and the creation broker
(`cybersentinel-creator`). This **supersedes** items 1 and 2 of the Decision for the daemon only:

- `cybersentinel` owns the **backend** only. It has **no** subordinate UID/GID ranges, **no** user manager or
  linger for a daemon, no daemon socket access and no `docker` membership. The backend unit drops its
  `Wants=`/`After=` dependency on `user@<its UID>.service`.
- `cybersentinel-runtime` (nologin, locked, no `docker`/`sudo`/`lxd`/`adm`, own subordinate UID/GID ranges
  disjoint from all others) owns the rootless daemon, runs as its lingering user service with
  `Restart=always`, and owns the daemon socket and data-root. No other account may start, stop,
  reconfigure or replace it.
- **Item 4 (ID mapping read, never assumed)** and its fail-closed rules still hold, now evaluated for the
  runtime account's ranges and performed by the creation broker or an owner-side helper, not by the backend.
- **Item 5 (data preserved; no ownership transfer)** is unchanged and reinforced: the new daemon has a new
  engine ID; old executions and rootful resources are never reassigned to it (cutover preflight, ADR-017 §15).
- **Item 6 (AppArmor)** is unchanged; the create-inspect-canary gate is performed by the creation broker
  ([ADR-018](ADR-018-apparmor-confinement-for-rootless-execution.md)).
- The backend reaches Docker **only** through the **creation broker**: a closed set of typed operations, no Docker
  API passthrough, policy-fixed security options, approved images, labels set by the broker, **intent registered
  with the reaper before any Docker operation** and a signed ack required. The broker does **not** remove
  containers or networks (reaper-only, via the forwarder). Full design:
  [REAPER_ENGINEERING_DESIGN.md](../REAPER_ENGINEERING_DESIGN.md) §15; decision text in
  [ADR-017](ADR-017-independent-execution-reaper-and-recovery-watchdog.md) §2A.

**Reconciliation of B-1 and R-1.** R-1 (shared-UID forwarder) is resolved by the dedicated forwarder account.
B-1 (the backend owned the daemon) is **resolved in design** by this amendment and is **not closed** until the
disposable-host feasibility spike (roadmap WP-0S) and the trust-separation tests (WP-5) pass.

**Feasibility is not assumed.** Whether a dedicated lingering account can run a working rootless daemon with
correct subuid/subgid, cgroup delegation, networking and AppArmor on the target host; whether two other
accounts can be granted access to the daemon socket without groups; and whether per-execution UDS transport,
output extraction and source mounts work across four UIDs are **open qualification items** (design §15.10,
F-1 to F-9). If any is infeasible this ADR is amended again and the decision returns to the user; no group,
shared-UID, world-readable or temporary workaround is permitted.

**Consequences.** Five service accounts; the backend's direct Docker use must be replaced by a creation-broker
client (not done here); the deploy templates under `deploy/systemd/` (which currently give the backend a
`user@UID` dependency and a single account) must later be revised (not touched now); new residual risks R-5 to
R-8 in ADR-017.

**Dependency note.** Ed25519 authorization and AES-256-GCM remain the preferred mechanisms and the `cryptography`
dependency is still **pending explicit user approval**. There is **no unsigned fallback**; any alternative needs
a separate security review.

## Amendment 3 (2026-12-25, WP-0S results; documentation only)

Evidence: `docs/HOST_SPIKE_REPORT.md` (one disposable VM, Ubuntu 26.04.1, kernel 7.0.0-48-generic, Docker 29.10.2).
Nothing here is implemented; no host is configured by this ADR.

- **The daemon runs as `cybersentinel-runtime` under linger and starts at boot with no login.** Verified after a
  full VM reboot. The generated rootless unit uses `Restart=on-failure`, which does **not** restart the daemon
  after a clean exit (a `SIGTERM` to `dockerd` ended the service with status 0) and then hits
  `start-limit-hit` after repeated restarts. The `Restart=always` stated above is therefore **not met by the
  default unit**. Require a drop-in owned by the runtime account that sets `Restart=always`, a restart delay and
  `StartLimitIntervalSec=0`.
- **ACL drop-in.** The same drop-in directory carries the `ExecStartPost` lines that re-apply the creator and
  forwarder grants (ADR-017 Q-14). It is owned by the runtime account and not editable by the backend.
- **`live-restore` is not enabled** by the installer. It was measured not to preserve containers (ADR-017 Q-20).
- **Rootful `dockerd` on the same host.** The VM also starts a root `dockerd` at boot (installed by the distro
  package). The creation broker and forwarder must hard-code the rootless socket path, must never honour
  `DOCKER_HOST`, a Docker context or the default `/var/run/docker.sock`, and the host preflight reports a running
  rootful daemon. Whether the installer masks it is an operator decision; this ADR does not make it.
- **Accounts.** The five accounts and the runtime account's subordinate range `200000-265535` worked as specified
  and are disjoint from the others. Nothing here adds a group, shared UID or world-readable permission.
- **Network range.** The daemon's slirp4netns network uses `10.0.2.0/24`, which overlapped this host's own NIC.
  The installer must set a non-overlapping range (whether the setup tool can is **not measured**).
