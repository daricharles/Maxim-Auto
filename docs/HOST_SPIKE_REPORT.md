# WP-0S Host Spike Report

**Run:** 2026-12-25, over SSH from the development session to the disposable VM `wp0s-lab`
(tunnel 127.0.0.1:2222, account `claude-spike`, passwordless sudo on that VM only).
**Procedure:** `docs/HOST_SPIKE_RUNBOOK.md`, run in order. No item failed outright, so I did not
stop early; several runbook commands needed correction and each is recorded. Ground Rule 2 was observed: no shared group, no shared UID, no world-readable permission,
no rootful fallback, no `docker`-group membership. Local targets only. Every number below is from
output seen in this run; items I did not test are listed as untested.

## Host facts (§1)

| Fact | Value |
| --- | --- |
| OS / kernel | Ubuntu 26.04.1 LTS (Resolute Raccoon), 7.0.0-48-generic, VirtualBox guest (`systemd-detect-virt`=oracle) |
| cgroup | `cgroup2fs` |
| `kernel.unprivileged_userns_clone` | 1 |
| `kernel.apparmor_restrict_unprivileged_userns` | **1** (did not block F-1; `rootlesskit` AppArmor profile was already loaded) |
| Docker | 29.10.2 (docker-ce, apt repo "resolute"), containerd v2.4.3, runc 1.5.3, rootlesskit 3.4.0+dev, slirp4netns 1.3.3, fuse-overlayfs 1.14 |
| ACL tools | getfacl 2.3.2 |
| Pre-existing on the VM | rootful `dockerd` (root, active, **never used or touched**), account `cybersentinel-runtime` (UID 999) with subuid/subgid 200000-265535 and linger |
| Not found | `systemd --version` on PATH (command missing; irrelevant to results) |

## Results

| Item | Result |
| --- | --- |
| F-1 rootless daemon | **pass, with one gap** (below) |
| F-2 / Q-14 ACL socket access | **pass** (full-VM reboot untested) |
| F-3 / Q-15 / Q-19 per-execution UDS | **pass** with a specific, minimal ACL set |
| F-4 / Q-16 output extraction | **pass** (with constraints) |
| Q-20 restart / live-restore | recorded: containers do **not** survive a restart |
| §7 network and limits | recorded; several findings that change the egress design |

### F-1: rootless daemon under a dedicated lingering account — pass

- `dockerd-rootless-setuptool.sh install` as `cybersentinel-runtime` with
  `XDG_RUNTIME_DIR=/run/user/999` and `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/999/bus`. Installed a
  user unit, `systemctl --user is-active docker` = `active`.
- `ps -o user,pid,cmd -C dockerd`: rootless `dockerd` and `rootlesskit` run as `cybersentinel-runtime`; the
  only other `dockerd` is the pre-existing rootful root one.
- `docker info` security options: `name=seccomp,profile=builtin name=rootless name=cgroupns`, cgroup v2.
- `user@999.service/cgroup.controllers`: `cpu memory pids`.
- A container with `--cpus 0.5 --memory 64m --pids-limit 50 --network none --read-only --cap-drop ALL
  --security-opt no-new-privileges --user 65532:65532`: `docker inspect` showed NanoCpus=500000000,
  Memory=67108864, PidsLimit=50, ReadonlyRootfs=true, CapDrop=[ALL]; inside, `memory.max`=67108864,
  `pids.max`=50, `cpu.max`=`50000 100000`. uid_map: `0 999 1`, `1 200000 65536`.
- `hello-world --network none` ran (one image pull over the VM's network).
- **Gap (measured further in the follow-up run below):** no AppArmor profile appears in the container security
  options, and the daemon silently ignores `--security-opt apparmor=`. Container-level AppArmor is not in effect
  for rootless containers on this host. seccomp is.
- Workaround rejected: none needed.

### F-2 / Q-14: socket access via ACLs, no groups — pass

- Socket: `srw-rw---T runtime:200981 /run/user/999/docker.sock`, parent `/run/user/999` is `drwx------`.
- `setfacl -m u:cybersentinel-creator:--x /run/user/999` plus `...:rw docker.sock`: the creator connects
  (`docker version` server 29.10.2); `cybersentinel` (backend) gets `permission denied`. **A traverse-only ACL does
  work on the 0700 directory.**
- The daemon owner can set these itself (`sudo -u cybersentinel-runtime setfacl ...`): root is not needed.
- After `systemctl --user restart docker` the directory ACL persisted but the socket ACL did not (node
  recreated); creator and forwarder were refused.
- Fix that works: drop-in `~/.config/systemd/user/docker.service.d/10-acl.conf` owned by the runtime account:
  two `ExecStartPost=/usr/bin/setfacl ...` lines (directory `--x`, socket `rw`) for creator and forwarder.
  Re-established after `restart` **and** after `kill -s KILL`, no human step.
- Untested: full VM reboot (would drop the tunnel); `/run/user/999` is recreated by logind at boot, and the
  drop-in re-applies the directory ACL too, but this was not observed.
- Workaround rejected: none needed.

### F-3 / Q-15 / Q-19: container connects to a backend-created socket — pass

Runbook ACLs alone were **not** enough. The complete minimum, each set by the owner of the object:

| Object | ACL entry | Set by | Why |
| --- | --- | --- | --- |
| `runtime/` (0700, reaper) | `u:cybersentinel:--x` | root at setup | backend must traverse to reach `exec1` |
| `runtime/` | `u:cybersentinel-runtime:--x` | root at setup | daemon `stat`s the bind source |
| `exec1/` | `u:cybersentinel:rwx` | root (runbook) | backend creates the socket |
| `exec1/` | `u:cybersentinel-runtime:--x` | root at setup | daemon `stat`s the bind source |
| `exec1/` | `u:265531:--x` | reaper | container's mapped host UID may traverse |
| `agent.sock` | `u:265531:rw` | backend (owner) | container's mapped UID may `connect()` |

- Mapped host UID for container UID 65532 = `200000 + 65532 - 1 = 265531`, confirmed by the failure before
  the grant (`PermissionError` on `listdir` and `connect`) and success after.
- Container could `connect()` but **not** list the directory (no `r`).
- A **read-only** mount still permits `connect()`.
- A container run as UID 1000 (different mapped UID) was refused.
- No `nsenter` or `chown` was needed. The backend must learn the daemon's subuid base and compute the mapped
  UID; that is a daemon fact the broker must provide.
- My own setup mistake, recorded: I first made `/var/lib/cs-spike` itself `0700`; the runbook intends the
  parent to be ordinary (`root:root 0755`).
- Workaround rejected: none needed (no group, no `o+x`, no root container).

### F-4 / Q-16: extracting output — pass, with constraints

- The runbook command writes nothing as written: a fresh volume root is owned by container-root, so UID
  65532 gets `PermissionError`. An init container (`--cap-drop ALL --cap-add CHOWN`, `chown 65532:65532 /out`)
  fixed it. The broker's provisioning step must do this.
- Extraction mechanism: `docker cp <container>:/out -` run as the creator account, read as a tar stream. The
  backend cannot read the volume directly (`Permission denied` under the runtime home).
- The stream marks entry types: symlink (`l`), hard link (`h`), FIFO (`p`), regular, directory. A streaming
  validator (Python `tarfile` in stream mode) refused the symlink, the FIFO, the hard link, and a 300 MiB
  sparse file over a 5 MiB per-file bound, without reading their data, and accepted two small files.
- Total-bytes and file-count caps are enforceable in the stream. A sparse 300 MiB file expands to a full
  314,578,944-byte stream, so the cap must be on the stream.
- `docker cp -L` follows symlinks inside the container (it returned the container's `/etc/passwd`). The
  broker must never use `-L` and must copy only the fixed `/out` root.
- Cost: with a hard link, tar names one entry the file and marks the other a link, so refusing hard links
  also refuses the second name (`ok.json`).
- Owner shown in the stream is the in-container UID (65532), not the subordinate host UID.
- Workaround rejected: backend reading subordinate-UID files directly; following symlinks.

### Q-20: restart and live-restore — recorded

- No `live-restore`, `systemctl --user restart docker`: container killed, `Exited (137)`. Full 64-hex ID
  and label unchanged.
- `live-restore: true` in `~/.config/docker/daemon.json`, whole-service restart: container still `Exited
  (255)`; ID and label unchanged. In this rootless setup, restarting the service tears down the user
  namespace, so containers do not survive either way.
- `SIGTERM` to `dockerd` alone: the service ended with status 0 and was **not** restarted
  (`Restart=on-failure`). Repeated restarts later hit `start-limit-hit` and needed `reset-failed`.
- Observation, uncharacterized: while the unit was in the failed state, a container process (`sleep 600`) was
  alive although Docker reported its container exited; it was gone by the next check. The reaper must not
  trust the daemon's status alone.
- `live-restore: true` is still set in `daemon.json` on the VM.

### §7: network and resource facts

- Internal network: `docker network create --internal` works for the runtime account; a container on it has
  only `172.18.0.0/16`, no default route, and reached nothing ("Network is unreachable").
- **Address collision:** slirp4netns uses `10.0.2.0/24` inside the daemon's namespace, the same range as this
  VM's NIC (10.0.2.15). A container's attempt to reach `10.0.2.15` gave "No route to host", which is not a
  filtering result.
- **Default rootless bridge reaches host-local addresses.** A container reached an HTTP listener bound to a
  dummy address on the VM's loopback (203.0.113.10/32), both ports. The default bridge is therefore not an
  egress boundary against services on the host's own addresses.
- **Host-side egress control works.** slirp4netns runs as the runtime account, so outbound traffic carries
  UID 999. An `nft` table in the output hook (`meta skuid 999 ip daddr 203.0.113.10 tcp dport 8100 accept`,
  then a drop for that address) allowed port 8100 and dropped 8099 (counters 6 accepted, 5 dropped). The
  container has no `nft` and no access to the host rules. My own UID was unaffected.
- **Limit of that mechanism:** the match is per daemon, not per container; every container shares UID 999.
- Disk limit: `--storage-opt size=64m` is **silently ignored** (a container wrote 200 MB, no error;
  graph driver `overlayfs`). A `--tmpfs /work:size=8m` limit **is** enforced (`dd` stopped at 8 MB).
- CPU, memory, PID limits: enforced and visible (see F-1).
- Not tested: IPv6 egress, DNS egress, per-execution rules, concurrent executions.

## Needs ADR amendment: yes

1. **Container AppArmor:** the design's AppArmor assumption does not hold for rootless containers here; decide
   whether seccomp plus no-new-privileges plus dropped capabilities is acceptable or the tool is unsupported.
2. **Mapped-UID ACLs:** document the six-entry minimum above and that the broker needs the daemon's subuid base.
3. **Output volume preparation:** provisioning must chown the output directory via a cap-limited init container.
4. **Extraction policy:** fixed `/out` root only, no `-L`, refuse links and special files, stream-level byte and
   file-count caps; accept that hard-linked pairs lose one name.
5. **Disk limits:** `--storage-opt size` is not available; use size-bounded tmpfs or another enforced quota.
6. **Restart behavior:** containers do not survive; the reaper treats `Exited` as not proof the process is gone
   and verifies independently. Add `Restart=` and a start-limit override to the unit.
7. **Egress:** a rootless default bridge reaches host-local addresses; the 10.0.2.0/24 slirp range collides with
   common LANs; `meta skuid` rules are per daemon, so per-execution allowlists need either serialized
   executions or a separate daemon account per execution. Choose before building the egress control.

## Follow-up run (same day): AppArmor attach, id map, IPv6 and DNS, quota, reboot

Same VM and procedure rules. Test artifacts were removed after each step.

| Item | Result |
|---|---|
| AppArmor attach (ADR-018 §3.2/§3.3) | **fail: the option is silently ignored** |
| Q-19 unprivileged id-map read | **pass** (with a `hidepid` caveat) |
| §7 IPv6 / DNS under a deny-all rule | recorded |
| Data-root quota | facts only, not enabled |
| F-2 full-reboot persistence | **pass** |

### AppArmor attach: fail

- Baseline: a default container reported `runc (unconfined)`. The daemon processes `rootlesskit`, `slirp4netns` run
  under same-named profiles in `(unconfined)` mode; `dockerd` and `containerd` inherit `rootlesskit (unconfined)`.
- A root-owned profile `cs-spike-test` (enforce, one deny rule) was loaded with `apparmor_parser -r`; the kernel listed it
  as `(enforce)`. A rootless container started with `--security-opt apparmor=cs-spike-test` ran with no error, but:
  `AppArmorProfile` empty, `/proc/1/attr/current` and `/proc/self/attr/current` = `runc (unconfined)`, the denied write
  succeeded (exit 0), and no `apparmor="DENIED"` record existed for the profile. The write also succeeded in an
  unconfined control container, so the control step of the §3.3 canary was satisfied and the profile was the only
  difference, yet it had no effect.
- Controls: stock `docker-default` behaved identically; a **nonexistent** profile name started normally.
- Not determined: why. Not measured: any other attach mechanism.
- Cleanup: both containers removed; the profile was unloaded (`apparmor_parser -R`) and its file deleted.

### Q-19: pass

As `cybersentinel`, `cybersentinel-creator` and `cybersentinel-reaper`, `cat /proc/<dockerd pid>/uid_map` succeeded:
`0 999 1`, `1 200000 65536` (gid_map `0 983 1`, `1 200000 65536`). `/etc/subuid` is `0644`. `readlink /proc/<pid>/ns/user`
was refused. `/proc` is mounted without `hidepid` (`rw,nosuid,nodev,noexec,relatime`). Caveat: a `hidepid` mount would
change this. The map reported through the container (`cat /proc/self/uid_map`) matched.

### §7 IPv6 and DNS egress

Dummy loopback addresses `203.0.113.10/32` and `fd00:cafe::10/128` with a local HTTP listener each (removed afterwards).
- Default bridge, no rule: IPv4 reached; IPv6 "Network is unreachable" (the default bridge has no IPv6).
- IPv6-enabled network (`--ipv6 --subnet fd00:dead:beef::/64`): the container got an address but no default route
  (`ip -6 route` showed only the connected `/64` and link-local); the IPv6 target was unreachable. IPv4 still reached.
- Container DNS: `nameserver 10.0.2.3` (the daemon's forwarder), which resolved a local name (`wp0s-lab`).
- With `table inet cs_spike2 { chain out { type filter hook output priority 0; policy accept; meta skuid 999 counter drop } }`:
  IPv4 from the default bridge and from the IPv6 network **timed out**; container DNS **timed out**; `docker version`
  through the Unix socket **still worked**; a `--network none` container **still ran**; counters 19 packets dropped; the
  spike account's own request to the listener still succeeded. The test of an `--internal` network in this step was
  invalid (the network had been removed earlier); the earlier run already showed it unreachable.
- Not tested: image pulls under the rule (would reach an external registry; expected to fail by design).

### Data-root quota: facts only

The data-root is on `/` (ext4, `/dev/mapper/ubuntu--vg-ubuntu--lv`, `rw,relatime`), no `prjquota` option; `xfs_quota` is
installed but the filesystem is not xfs. The image store is the containerd snapshotter (`overlayfs`). Enabling project
quotas would change the host filesystem and was **not** done, so a quota-based disk limit is **unmeasured**.

### F-2 full-reboot persistence: pass

Before: boot id `99414696-bad3-4a05-85fa-b2c89c1e8e71`. Rebooted with `systemd-run --on-active=5 systemctl reboot`. The
tunnel returned on its own with boot id `d5bbf01b-eddc-41d8-91d5-2964cde75412`. Without any login as the runtime account:
rootless `rootlesskit` and `dockerd` were running as `cybersentinel-runtime` (linger); both `ExecStartPost` lines had
exited 0; `/run/user/999` had `cybersentinel-creator:--x` and `cybersentinel-forwarder:--x`; `docker.sock` had `rw-` for
both; the creator and forwarder connected (server 29.10.2); `cybersentinel` was refused. Images persisted and no containers
remained. The **rootful** root `dockerd` also started at boot on this VM.

## State left on the VM (not cleaned)

- Accounts `cybersentinel`, `cybersentinel-creator`, `cybersentinel-forwarder`, `cybersentinel-reaper`.
- `cybersentinel-runtime` with its running rootless daemon, the ACL drop-in, `daemon.json`
  (`live-restore: true`), images `hello-world`, `busybox`, `python:3-slim`, linger.
- `~claude-spike/asrt.sh`, `~claude-spike/f3run.sh`, ACLs on `/run/user/999`, `/home/cybersentinel-runtime/.config/docker/daemon.json` (`live-restore: true`, left from the Q-20 test).
- The spike key line in `~claude-spike/.ssh/authorized_keys`.

Removed: all test containers, the volume, the `csint` network, the `cs_spike` nft table, the 203.0.113.10
loopback address, the listeners, `/var/lib/cs-spike`, and the probe and validator files in `/tmp`.
