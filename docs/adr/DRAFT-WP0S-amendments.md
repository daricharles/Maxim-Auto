# DRAFT: ADR amendments from the WP-0S host spike

**Status:** APPLIED as documentation-only amendments on 2026-12-25 (uncommitted): ADR-014 Amendment 3, ADR-017, ADR-018 and
ADR-020 §18. This file is the review record. It is superseded by those amendments if they differ. No code, migration or
control flag has been changed. Each amendment names the ADR text it would change and gives proposed wording, so you can accept,
edit or reject it one at a time.
**Evidence:** `docs/HOST_SPIKE_REPORT.md` (commit `8fd18c5`), one disposable VM: Ubuntu 26.04.1, kernel
7.0.0-48-generic, Docker 29.10.2, rootlesskit 3.4.0+dev, slirp4netns 1.3.3.
**Scope limit:** one host, one kernel, one Docker version. ADR-018 §3.4 says a qualification is per
(kernel, AppArmor, Docker/containerd/runc, profile version). These results qualify nothing beyond that tuple.

Each amendment is tagged **[Measured]** (seen in this run), **[Inferred]** (follows from what was seen),
or **[Open]** (not measured; needs a further step).

Summary of what the spike did to the design:

| # | Topic | Effect on the design |
|---|---|---|
| 1 | Container AppArmor | **Blocking on this host** under ADR-018's fail-closed rule, until a profile attach is measured |
| 2 | Mapped-UID ACL model | Feasible, but `rt_dir_v1` is missing two subjects |
| 3 | Output volume preparation | New provisioning step; no feasibility change |
| 4 | Extraction policy | Feasible; sets the broker's copy rules |
| 5 | Disk limits | `--storage-opt size` unusable; a different mechanism is needed |
| 6 | Restart semantics | Containers never survive; unit needs a restart override |
| 7 | Egress | Existing design holds; one trade-off to decide |

---

## Amendment 1: container AppArmor (ADR-018 §1, §3, §3A; ADR-014 item 6)

**Finding [Measured].** A container started on the rootless daemon with the broker-style options
(`--cap-drop ALL --security-opt no-new-privileges --read-only --network none --user 65532:65532`) reported
security options `name=seccomp,profile=builtin name=rootless name=cgroupns`. No AppArmor profile was
listed. `kernel.apparmor_restrict_unprivileged_userns` is `1` on this host, and the `rootlesskit` profile
was already loaded; rootless setup succeeded without changing any profile.

**Consequence under existing text.** ADR-018 §1 treats "profile not reported" as unconfined and refuses
execution. So on this host, with no further change, **S2 (assessment containers) fails closed**. This
matches what ADR-018's Context predicted ("does not by itself confine a container"); it was previously
unmeasured and now is.

**Attach measurement [Measured, follow-up run].** A root-owned profile `cs-spike-test` (enforce, with one
`deny` rule) was loaded with `apparmor_parser -r` and showed as `cs-spike-test (enforce)` in
`/sys/kernel/security/apparmor/profiles`. A rootless container was started with
`--security-opt apparmor=cs-spike-test`:

| Observation | Result |
|---|---|
| `docker run` | accepted, no error |
| `docker inspect` `AppArmorProfile` | empty (`[]`); `HostConfig.SecurityOpt` shows `[apparmor=cs-spike-test]` |
| `/proc/1/attr/current` and `/proc/self/attr/current` inside | `runc (unconfined)` |
| Canary write that the profile denies | **succeeded** (exit 0); same write in an unconfined control also succeeded |
| `apparmor="DENIED"` record for the profile | none |
| Control with the stock `docker-default` | same: `AppArmorProfile=[]`, `runc (unconfined)` |
| Control with a **nonexistent** profile name | container starts normally |

So the rootless daemon accepts and **silently ignores** the `apparmor=` option. No profile attaches, and
Docker does not report the failure. I did not determine why (the daemon's AppArmor detection under rootless,
the OCI runtime, or the userns restriction are all candidates; I have no evidence for any of them).

**S1 (daemon processes) [Measured].** `rootlesskit` and `slirp4netns` run under profiles of the same names, but
in `(unconfined)` mode; `dockerd` and `containerd` inherit `rootlesskit (unconfined)`. These are the stock
Ubuntu profiles that exist to permit user namespaces, and they confine nothing. So S1 is unconfined as well.

**What this means for the design.** ADR-018 §3.2's pre-start inspection (`AppArmorProfile` must equal the
approved name) would catch this and deny, exactly as designed. So the fail-closed gate works. What fails is
the assumption behind ADR-018 §2 that the rootless daemon can be told to apply a profile. On this
daemon/kernel/Docker combination it cannot.

**Not measured [Open], and the only paths I can name.** Whether any other mechanism attaches a profile to a
rootless container's processes (for example an in-container `aa_change_onexec` through the entrypoint, or a
different OCI runtime configuration). I have not tested these, I am not recommending them, and any of them
changes where confinement is enforced, so each would need its own ADR-018 revision and canary.

**Proposed amendment.**
- ADR-018 §3A: add a "Measured on the WP-0S host" column to the surface table and record S2 as
  `unconfined by default; attach not yet measured`.
- ADR-018 §10 (qualification): record the measurement above as the WP-0S result: **the `apparmor=` option is
  silently ignored by the rootless daemon on this host; S1, S2 and S3 are all unconfined.** Any later attempt
  to find an attach mechanism repeats the §3.3 canary with its control and audit record.
- ADR-018 §4: add a row "Rootless daemon cannot attach an approved profile": `confinement_unavailable`,
  real execution **unsupported on this host**. No downgrade to seccomp-only. AGENTS.md already says a tool
  that cannot run safely in the available isolation model is marked unsupported.
- Q-AA-6 (unconfined S1): keep the default "not acceptable" until S1 is measured as above.

**Decision needed from you.** The negative result is now measured, so `real` is **unsupported on this host**
under ADR-018 as written. Options: (a) accept that and treat finding an attach mechanism as a research item
that must pass the §3.3 canary before anything is built on it (my recommendation); (b) change ADR-018 to
accept a different confinement for S2 on rootless hosts. I'd rather not offer "seccomp plus dropped
capabilities is enough": ADR-018's fail-closed rule exists to rule that out, and weakening it is your call,
not an implementation detail. **Consequence for the product:** until (a) yields a mechanism or you choose
(b), no real tool can run on a rootless daemon, and the fake scanner cannot be removed.

---

## Amendment 2: the mapped-UID ACL model (ADR-020 §7.8.1 to §7.8.3; ADR-017 Q-14, Q-15, Q-19; design §15)

**Finding [Measured].** Feasible with ACLs only, no group, no `o+x`, no root container, no `nsenter`. The
runbook's two ACLs were insufficient; the full minimum is six entries, each set by the owner of the object:

| # | Object | Entry | Set by |
|---|---|---|---|
| 1 | `runtime/` (reaper, 0700) | `backend:--x` | root at setup |
| 2 | `runtime/` | **`daemon_owner:--x`** | root at setup |
| 3 | `exec1/` | `backend:rwx` | root at setup (the delegated grant) |
| 4 | `exec1/` | **`daemon_owner:--x`** | root at setup |
| 5 | `exec1/` | `container_mapped_id:--x` | reaper (owner) |
| 6 | `agent.sock` | `container_mapped_id:rw` | backend (owner) |

Also measured: socket connect works with a **read-only** bind mount; a container with a different mapped UID
was refused; the container cannot list the directory without `r`.

**Gap in the current text.** ADR-020 §7.8.3 `rt_dir_v1` lists subjects `owner`, `backend`,
`container_mapped_id` and says "group: none; other: none". The daemon owner (`cybersentinel-runtime`) is not a
subject, but the daemon has to `stat` the bind-mount source or the mount fails (`invalid mount config ... stat
...: permission denied`). So as written, `rt_dir_v1` cannot be satisfied: the closed table would deny the
very ACL that makes the mount work.

**Proposed amendment.**
- ADR-020 §7.8.3: add subject `daemon_owner` to the closed subject set. `rt_dir_v1` becomes: owner full;
  `backend` rwx within the execution directory only; `daemon_owner` traverse only; `container_mapped_id`
  traverse only (now qualified as required, not conditional); group none; other none.
- The same entry applies to the `runtime/` parent, which today has no profile. Add `rt_root_v1`: owner full,
  `backend` traverse only, `daemon_owner` traverse only. Without it the backend cannot reach its own
  execution directory.
- `rt_socket_v1` is confirmed unchanged (owner rw, `container_mapped_id` connect only).
- §7.8.1: replace "which party can read the id map ... is open" with the measured fact that the mapped UID is
  `subuid_base + container_uid - 1` for this daemon (200000 + 65532 - 1 = 265531), plus the rule that it must still be
  **read from the daemon's actual map, never computed from `/etc/subuid` alone** (ADR-014 item 4).
- §7.8.4: unchanged. The independent verifier still requires observed == declared, and `daemon_owner` is
  now part of declared.

**Not measured [Open].**
- Whether a non-owner can read the daemon's live id map (`/proc/<rootlesskit pid>/uid_map`) without
  privileges. I only read it with sudo. This is Q-19 and it decides which party can obtain the mapped UID.
- ACL persistence across a **full VM reboot**. The directory and socket ACLs re-applied after a daemon
  restart and after SIGKILL via `ExecStartPost`; a reboot recreates `/run/user/999`, and I did not observe it.
- Behavior with more than one execution at once (same mapped UID, separate directories).

**Decision needed.** None for acceptance. Please confirm adding `daemon_owner` as a closed subject; it adds
one more account to every directory policy and so widens the table's trust surface by exactly that account.

---

## Amendment 3: output staging preparation (ADR-020 §7.8.2 "Output staging"; ADR-017 Q-16)

**Finding [Measured].** A fresh named volume's root is owned by container-root. A container running as
65532 got `PermissionError` writing to it. An init container (`--cap-drop ALL --cap-add CHOWN`, `chown
65532:65532 /out`) fixed it.

**Caveat.** I tested a named volume. ADR-020's "output staging" may be a broker-resolved path rather than a
named volume, in which case the ownership problem takes a different form. [Inferred]

**Proposed amendment.** Add a provisioning step "prepare output staging" to the broker's slot sequence: owned
by the broker, run as a bounded init container with exactly `CAP_CHOWN`, no network, no mounts other than the
staging target, removed immediately, and recorded as its own intent per ADR-020 §7.4. The init container's
capability set is a **named, closed exception**: the policy-fixed security options for tool containers still
forbid every capability.

**Decision needed.** Whether you accept a second, short-lived container class with `CAP_CHOWN`, or prefer
broker-side preparation by another mechanism I haven't measured. I'd accept the init container, because the
alternative needs a way for the broker to write subordinate-UID ownership that I showed it cannot do directly.

---

## Amendment 4: extraction policy (ADR-017 Q-16; ADR-020 §7.8.2)

**Finding [Measured].** `docker cp <id>:/out -` as the creator account yields a tar stream whose headers carry
entry types and sizes. A streaming validator refused the symlink, FIFO, hard link and an oversized file
without reading their data, and enforced byte and file-count caps on the stream. The backend cannot read the
volume files directly. `docker cp -L` follows symlinks inside the container's own filesystem (it returned the
container's `/etc/passwd`).

**Proposed amendment.** Fix the broker's `collect_output` rules in ADR-017:
1. Source is exactly the declared output root; never a caller-supplied path.
2. Never pass `-L`.
3. Accept only regular files and directories; refuse symlinks, hard links, devices, FIFOs, sockets.
4. Enforce per-file, total-byte and file-count caps on the stream, aborting at the first breach.
5. Reject names that are absolute, contain `..`, or escape the root, before writing anything.
6. Extracted files are written by the broker into a location it owns, then handed on; the container's in-tar
   UID (65532) is discarded.

**Cost to record.** Refusing hard links also refuses the second name of a hard-linked pair: tar stores one
name as the file and the other as a link. A tool that hard-links its own output loses one name. The adapter
manifest should declare "no hard links" as an output rule, and a violation is a recorded parser error, not a
silent drop.

**Not measured [Open].** Directory-entry caps, deep-path limits, name encoding edge cases, and the timing of
a stream that stalls rather than ends. Add them to the broker's tests, not to this amendment.

**Decision needed.** None.

---

## Amendment 5: disk limits (ADR-014 / ADR-017 resource limits; AGENTS.md "disk")

**Finding [Measured].** `--storage-opt size=64m` was accepted **silently and not enforced**: a container wrote
200 MB. The graph driver is `overlayfs`. A size-bounded `--tmpfs` **was** enforced (`dd` stopped at 8 MB).

**Why this matters.** AGENTS.md requires a disk limit. Any ADR text that lists a per-container disk limit
via `--storage-opt` would claim a limit the host does not provide, and the failure is silent.

**Proposed amendment.**
- State that `--storage-opt size` is **not** a usable control on this daemon and must not appear in policy.
- Disk bound for tool containers: root filesystem read-only (already required), plus size-bounded `tmpfs`
  mounts for every writable path, plus the **output staging** limit enforced at extraction (Amendment 4).
- Writable volume size is **not** bounded by Docker here. Either avoid writable volumes for tools (stage
  through tmpfs and extract before the tmpfs vanishes) or add a host quota on the daemon's data-root. The
  second option is **unmeasured**.
- Record the limit as "measured enforced" or "not enforced" per mechanism in the attestation, so a silent
  non-limit cannot be reported as a limit.

**Decision needed.** Whether tools may write only to tmpfs (simple, bounded by RAM, which conflicts with large
outputs) or whether I should measure a data-root quota next.

---

## Amendment 6: restart semantics (ADR-017 §"daemon down" row and Q-20; ADR-014 `Restart=always`)

**Finding [Measured].**
- A restart of the user service kills containers (`Exited (137)`) with or without `live-restore`. With
  `live-restore: true` and a whole-service restart the exit was `255`. IDs (full 64-hex) and labels were
  unchanged.
- `SIGTERM` to `dockerd` alone ended the service with status 0, so the generated unit
  (`Restart=on-failure`) did **not** restart it. Repeated restarts then hit `start-limit-hit`.
- During the failed window, a container process was alive while Docker reported its container `Exited`.
  [Measured once, uncharacterized.]

**Gap in the current text.** ADR-017 states containers "die with [the daemon] unless live-restore (Q-20)".
Measured: they die either way, so `live-restore` is not a mitigation here. ADR-014 specifies `Restart=always`;
the unit the official setup tool generates uses `Restart=on-failure`, so ADR-014's requirement is **not met
by default**.

**Proposed amendment.**
- ADR-017: resolve Q-20 as "containers do not survive a daemon restart; `live-restore` is not relied on and
  not enabled by the installer". (It is currently enabled on the VM only because I tested it.)
- ADR-014: require a drop-in on the daemon unit that sets `Restart=always`, a restart delay, and
  `StartLimitIntervalSec=0`, owned by the runtime account, alongside the ACL drop-in.
- ADR-017 reaper rule: **`Exited` from the daemon is a claim, not proof.** Cleanup verification must also
  confirm no process remains in the execution's cgroup. This follows from the uncharacterized observation,
  so I would phrase it as a rule and flag that the underlying cause is unexplained.
- Recovery on daemon return: reconcile every registered intent against `docker ps -a` by full ID; none may be
  assumed running.

**Decision needed.** None for acceptance. Optional follow-up: characterize the orphaned process (its cgroup,
parent, and lifetime), since the reaper rule depends on it.

---

## Amendment 7: egress, and the per-daemon vs per-execution trade-off (ADR-020 §7.3; ADR-017 network)

### What the spike showed [Measured]

1. `docker network create --internal` works for the runtime account. A container on it had no default route
   and reached nothing, including a listener on a host-local address. This **qualifies** the "[Docker
   semantics, to be qualified]" note in ADR-020 §7.3 for this host.
2. The **default rootless bridge reaches host-local addresses.** A container reached an HTTP listener bound
   to an address on the VM's loopback. So a container on the default bridge can reach services on the host's
   own addresses (management interfaces, local control services), which AGENTS.md says must be denied.
3. A host-side `nft` rule in the output hook matching `meta skuid <runtime UID>` worked from outside the
   container: allowed port reachable, denied port timed out, container could not alter it, other accounts
   unaffected. The match is **per daemon**, because slirp4netns runs as the runtime account and all
   containers share it.
4. slirp4netns uses `10.0.2.0/24` inside the daemon, which collided with this VM's own NIC range and made a
   naive reachability test meaningless.

### How this relates to the existing design [Inferred]

ADR-020 §7.3 does **not** put the scanner on a routable network. The scanner is on `none` or a `--internal`
network, and reaches the target only through a backend-hosted proxy on a bind-mounted Unix socket. It
explicitly rejects "the scanner on a bridge with a host firewall allowlist (needs host netfilter control,
unavailable to a rootless account, and puts enforcement beside the tool)". The spike supports that
rejection: per-container allowlisting by host firewall is not possible, because the rootless daemon gives
the firewall only one identity to match. Under the existing design the per-daemon limit **does not apply to
tool traffic**, since no tool container has an outbound route at all.

### The trade-off, stated plainly

| Option | What it gives | What it costs |
|---|---|---|
| **A. Keep ADR-020 §7.3 (recommended).** Scanner on `none`/`--internal`; proxy in the backend; add a root-owned `nft` rule **denying all runtime-account egress during assessment** as a backstop | Enforcement is outside the tool; per-execution scope lives in the proxy, where it can be exact; the per-daemon rule is fine because it is deny-all, so sharing is harmless | Tools that cannot speak through an HTTP(S) proxy shim are unsupported (the existing "unsupported rather than weaken" rule). The runtime account also pulls images, so the rule must be **absent or relaxed in the build phase**, which means a root-owned component switches it between phases |
| **B. Per-execution `nft` allowlists keyed by `meta skuid`.** Container on a routable network, host firewall allows only the pinned target | Tools that need raw sockets or non-HTTP protocols work | Rootless gives one UID for all containers, so rules are per daemon: **concurrent executions would share each other's allowances.** Serialize executions (one at a time), or run **one daemon account per execution** (a much larger design change: per-execution lingering accounts, subuid ranges, sockets). Also needs a root-owned component to edit rules, and puts enforcement beside the tool, which §7.3 rejected |
| **C. A host-level policy per container** (cgroup or netns based matching) | Would give per-container identity | **Not measured** and I have no evidence it works under rootless; do not choose it on this evidence |

### Proposed amendment (assuming A)
- ADR-020 §7.3: record `--internal` as qualified on this host; add the **hard rule that the broker never
  creates a container on the default bridge or any non-`none`/non-`--internal` network**, verified by
  inspecting `HostConfig.NetworkMode` before start, as with AppArmor in ADR-018 §3.2.
- Add an ADR-020 "build vs assessment phase" statement: the runtime account's egress is allowed only in the
  build phase and denied in assessment, enforced by a root-owned `nft` table (matching `meta skuid`) that the
  backend and tools cannot edit. The phase switch itself needs an owner and an audit record; it is a new
  privileged component the ADRs do not yet name.
- Reserve a note that `10.0.2.0/24` is the default slirp range and must be configured to a range that does
  not overlap the host (`--slirp4netns` / `--cidr` setting). **Not measured** whether the installer can set it.

### Not measured [Open]
IPv6 egress; DNS egress and the 10.0.2.3 resolver; whether the deny rule also breaks the daemon's own pulls
(it would, by design); the phase-switch component; concurrent executions under any option.

**Decision recorded: Option A** (user, 2026-12-25). Keep ADR-020 §7.3; never use the default bridge; add the
root-owned deny-all backstop for the runtime account; document the two consequences below in the ADR.
1. **Proxy limitation.** A tool that cannot reach its target through the HTTP(S) proxy shim (raw sockets,
   non-HTTP protocols, tools that ignore proxy settings) is **unsupported**, not accommodated by loosening the
   network. The adapter manifest declares its transport, and an adapter that needs more is refused at
   registration.
2. **Scoped build/assessment phase switch.** The backstop is deny-all during assessment and relaxed only for
   the build phase (image pulls), by a root-owned component with its own audit record. It may change only the
   runtime account's rule in its own `nft` table, take its phase from the broker's signed request, and refuse a
   switch while any assessment container is registered. It has no authority over scope, targets or
   policy. This component is new and not yet specified; it needs its own section and key custody (ADR-019).
Option B stays rejected for this ADR. Reopening it would need its own review.

---

## Items this draft does not change

- No ADR is edited. These are proposals.
- No control flag in the controls manifest moves. Per AGENTS.md they stay `False`; `real` stays denied.
- Existing code is not changed. Amendments 2, 3 and 4 will likely touch where the entry permission profiles,
  the output-staging slot and the extraction rules are encoded (the broker policy and the real-launch
  builder). I have not yet checked exactly where, and will do so only after you accept them.

## Still untested on the VM (left as-is for re-verification)

1. F-2 grant persistence across a **full reboot**.
2. IPv6 egress and DNS egress (§7).
3. ~~Container AppArmor attach (Amendment 1)~~: measured, negative (see above).
4. Unprivileged read of the daemon's id map (Amendment 2, Q-19).
5. A host quota on the daemon's data-root (Amendment 5).
