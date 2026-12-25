# WP-0S Host Spike Runbook (Option B feasibility)

**Status:** draft, written 2026-12-25. **Nothing in this document has been run.** Every command is a
*candidate*; adjust to your distribution and record what actually happened.

**Purpose.** Real execution (running Shannon, ARTEX and similar tools against an authorized target)
is blocked on one question: can the isolation model of ADR-020 and the reaper design (§15, Option B)
actually be built on a real Linux host? This spike answers it with evidence. It produces a written
qualification report and **no product code**. Its source of truth is `docs/REAPER_ENGINEERING_DESIGN.md`
§15 (concerns F-1 to F-4) and `docs/SYSTEM_MODE_ROADMAP.md` (WP-0S).

**Who runs it.** You, on a **disposable** host. It needs root, creates system accounts, installs
packages and starts a container daemon. I cannot and will not do that from the development session.

## 0. Ground rules

1. **Use a disposable VM** (a snapshot you can discard), not your development machine. Your dev machine
   already runs a rootful Docker daemon, which this spike must not touch or depend on.
2. **No workarounds.** If a step fails, record the failure and stop that item. Do **not** add a shared
   group, a shared UID, world-readable permissions, `docker` group membership, or a "temporary"
   fallback to make it pass. The design forbids all of them (§15.10). A failure amends the ADRs and
   comes back to a decision, which is a valid outcome of the spike.
3. **Local targets only.** The spike needs no external network target. Do not point anything at a
   system you do not own.
4. **Record everything.** For each item write: the exact command, the full output (trim secrets),
   pass or fail, and the kernel, distro and Docker versions. Use the template in §9.
5. **Do not paste secrets** (keys, tokens) into the report.

## 1. Host facts to record first

```bash
uname -r; cat /etc/os-release | head -4
id; systemd --version | head -1
stat -fc %T /sys/fs/cgroup            # expect: cgroup2fs
cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null
sysctl kernel.apparmor_restrict_unprivileged_userns 2>/dev/null
sudo aa-status 2>/dev/null | head -5
getfacl --version | head -1           # POSIX ACL tools present
```

Record each value. `kernel.apparmor_restrict_unprivileged_userns=1` is the most likely blocker for F-1.

## 2. F-1: rootless daemon under a dedicated lingering account

Goal: a rootless Docker daemon runs as `cybersentinel-runtime`, with its own `subuid`/`subgid` range,
cgroup v2 limits, working networking and AppArmor.

```bash
# account: no login shell, no docker/sudo/adm/lxd groups
sudo useradd --system --create-home --shell /usr/sbin/nologin cybersentinel-runtime
# disjoint subordinate ranges for this account only
sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 cybersentinel-runtime
grep cybersentinel-runtime /etc/subuid /etc/subgid
command -v newuidmap newgidmap       # both must exist
sudo loginctl enable-linger cybersentinel-runtime
```

Install the rootless prerequisites with your package manager (`docker-ce-rootless-extras`, `uidmap`,
`dbus-user-session`, a network helper such as `slirp4netns` or `pasta`, and `fuse-overlayfs` if
native overlay is unavailable), then install and start the daemon **as that account** (for example with
`sudo -u cybersentinel-runtime` plus a login-style environment so `XDG_RUNTIME_DIR` is set):

```bash
dockerd-rootless-setuptool.sh install
systemctl --user enable --now docker
docker info --format '{{.SecurityOptions}} {{.CgroupVersion}} {{.Rootless}}'
docker run --rm --network none hello-world     # pulls once; needs network access
```

Record: does the daemon start; is `rootless` true; is cgroup v2 limit delegation working
(`cat /sys/fs/cgroup/user.slice/user-<UID>.slice/user@<UID>.service/cgroup.controllers` should list
`cpu memory pids`); does AppArmor block rootlesskit and what profile change (if any) was needed.
Verify the daemon runs as `cybersentinel-runtime` and **not** as your user:
`ps -o user,pid,cmd -C dockerd`.

**Pass:** daemon runs, a container with `--cpus`, `--memory`, `--pids-limit` and `--network none` starts
and the limits are visible in `docker inspect`. **Fail:** anything needing rootful daemon, privileged
mode, or a group shared with the backend.

## 3. F-2 and Q-14: socket access for two other accounts, without groups

Goal: `cybersentinel-creator` (the broker) and `cybersentinel-forwarder` (the cleanup forwarder) can
connect to the daemon socket through **POSIX ACLs set by the daemon owner**, and the grant survives a
daemon restart. The backend account `cybersentinel` must **not** be able to connect.

```bash
for u in cybersentinel cybersentinel-creator cybersentinel-forwarder cybersentinel-reaper; do
  sudo useradd --system --shell /usr/sbin/nologin "$u" 2>/dev/null || true
done
# socket lives in the runtime account's XDG_RUNTIME_DIR (mode 0700 by logind). Record its path:
sudo ls -ld /run/user/$(id -u cybersentinel-runtime) /run/user/$(id -u cybersentinel-runtime)/docker.sock
```

Try an ACL grant on the socket **and a traverse-only ACL on its parent directory**:

```bash
RT=$(id -u cybersentinel-runtime)
sudo setfacl -m u:cybersentinel-creator:--x /run/user/$RT
sudo setfacl -m u:cybersentinel-creator:rw  /run/user/$RT/docker.sock
sudo -u cybersentinel-creator env DOCKER_HOST=unix:///run/user/$RT/docker.sock docker version
sudo -u cybersentinel env DOCKER_HOST=unix:///run/user/$RT/docker.sock docker version   # must FAIL
```

Then restart the daemon (`systemctl --user restart docker` as the runtime account) and re-run both
commands. Record whether the ACL **persists** (the daemon recreates the socket node) and what mechanism
re-applies it (an `ExecStartPost` in the daemon's unit, owned by the daemon owner, is the candidate).
Also record whether `/run/user/<UID>` being `0700` can be traversed by an ACL at all.

**Pass:** creator and forwarder connect, the backend account is refused, and the grant is re-established
after a restart without any human step. **Fail:** requires a group, `chmod o+x`, or the backend gaining access.

## 4. F-3, Q-15 and Q-19: per-execution Unix socket across four accounts

Goal: a container (user `65532`, mapped to a subordinate UID) can `connect()` to a Unix socket created by
the **backend**, inside a directory owned by the **reaper**, bind-mounted by the **daemon**.

Set up (as root, on the disposable host):

```bash
sudo install -d -o cybersentinel-reaper -m 0700 /var/lib/cs-spike/runtime
sudo install -d -o cybersentinel-reaper -m 0700 /var/lib/cs-spike/runtime/exec1
sudo setfacl -m u:cybersentinel:rwx /var/lib/cs-spike/runtime/exec1   # backend works only inside exec1
```

Then, as `cybersentinel`, create a listening socket inside `exec1` (a tiny `python3 -c` with
`socket.AF_UNIX` is enough) and, through the daemon (via the creator account), run a container that
bind-mounts `exec1` and tries to connect as UID 65532:

```bash
docker run --rm --user 65532:65532 --network none --read-only \
  --mount type=bind,src=/var/lib/cs-spike/runtime/exec1,dst=/run/cs \
  python:3-slim python3 -c "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/run/cs/agent.sock'); print('connected')"
```

Record: does the daemon owner's account even have permission to bind-mount a directory owned by another
account; which ACL or mapped-ID entry (if any) is needed for the container's host-side UID to traverse
and connect (read the mapped UID from `/proc/<container pid>/uid_map`); and whether a **read-only**
mount still permits `connect()`. This is the open Q-15/Q-19 question. The design records that a
`nsenter`-based chown is **not** available to a different account, so note what replaces it.

**Pass:** connection succeeds with the narrowest ACLs you can find, and you can list every ACL entry
that was needed. **Fail:** works only with `o+rwx`, a shared group, or the container running as root.

## 5. F-4 and Q-16: extracting output from subordinate-UID files

Goal: the broker can copy a tool's output out of a container whose files belong to subordinate UIDs
the backend cannot read, **safely and bounded**.

Run a container that writes a few files, a symlink, a hard link, a FIFO and a very large file into an
output directory, then try extraction by the broker account (`docker cp`, or reading the volume path as
the runtime account and copying with a size limit):

```bash
docker run --name out1 --user 65532:65532 --network none -v out1vol:/out python:3-slim python3 - <<'EOF'
import os
open('/out/ok.json','w').write('{}')
os.symlink('/etc/passwd','/out/link')
os.mkfifo('/out/fifo')
EOF
```

Record: which file types the extraction mechanism can refuse (symlinks, FIFOs, devices, hard links),
whether a size and file-count limit can be enforced during the copy, and who owns the extracted files
afterwards. **Pass:** regular files extracted under a hard bound; links and special files refused.
**Fail:** extraction needs the backend to read subordinate-UID files directly, or follows symlinks.

## 6. Q-20: daemon restart and live-restore

Start a long-running container, restart the daemon with and without `live-restore`, and record whether
the container survives, whether labels persist, and whether `docker ps` and `docker inspect` still
report the same container IDs afterwards (the reaper relies on stable full 64-hex IDs).

## 7. Resource and network facts the later controls depend on

Record, for later work (not pass/fail):
- Can an **internal** Docker network (`docker network create --internal`) be created by the runtime
  account, and does a container on it reach nothing outside the host?
- Can egress be limited to a single allowed destination from **outside** the container (nftables or
  iptables rules owned by root or a separate account)? Record which rule mechanism works with a rootless
  daemon, since restricted egress is a hard requirement for any tool that must reach a target.
- Disk, memory and PID limits visible in `docker inspect` for a rootless container.

## 8. Cleanup

Remove the five accounts, `/var/lib/cs-spike`, the runtime account's data-root and the ACLs, or discard
the VM snapshot. Do not carry the spike configuration onto your development machine.

## 9. Report template

For each of F-1, F-2, F-3, F-4, Q-20 and §7, fill in:

| Field | Value |
|---|---|
| Item | e.g. F-2 |
| Result | pass / fail / partial |
| Commands run | exact |
| Evidence | trimmed output, versions |
| Mechanism that worked | e.g. `ExecStartPost` ACL re-apply |
| Workaround rejected | anything the ground rules forbid |
| Needs ADR amendment | yes / no, what |

## 10. What I need back, and what happens next

Send me the filled-in report (or a pasted summary). With it I will:

1. Amend the ADRs where a result changed an assumption.
2. Build the **real** creation broker, daemon client and reaper transport against the facts you found,
   replacing the fakes used so far.
3. Build restricted egress from whichever mechanism §7 shows works.
4. Write the first real adapter manifest (pinned image digest) and a disposable, deliberately
   vulnerable local target container for the first end-to-end test.
5. Only then flip the matching controls in the controls manifest, one at a time, each with its tests,
   and remove the fake scanner in the same change that makes the real path the only one.

**Still undecided and needed from you, independent of the spike:** where the Ed25519 signing keys live
and who can read them (ADR-019 key custody), and which tool to qualify first. The docs name ARTEX,
PentAGI and Shannon as candidates, but only Shannon has an adapter in the code today, and ARTEX has no
repository URL or inspection on record.
