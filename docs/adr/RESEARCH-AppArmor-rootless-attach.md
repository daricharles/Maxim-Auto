# RESEARCH PLAN: attaching AppArmor to rootless containers (ADR-018 path (a))

**Status:** PLAN, 2026-12-26. Documentation only. **Nothing here has been run.** No code, migration, control flag,
`MockExecutionAdapter` or host is touched. `real` stays denied.
**Owner decisions recorded (2026-12-26):** (1) one new disposable VM session with a new throwaway key is approved; (2) the cap is
**two sessions**, Phase 0 (read-only) and Phase 1 (single-container probe), more only if a concrete pass requires a follow-up and you
approve it; (3) Phase 0 root-level namespace reads are approved on `wp0s-lab` only, strictly read-only, with the key deleted and the
account removed right after; (4) S1 stays a **separate blocker**, and ADR-018 is not weakened; (5) reading the moby 29.10.2 tag is
optional note-taking and does not block anything.
**Session accounting:** Phase 0 **done** on 2026-12-26 (session 1 of 2; results in §8). Phase 1 is a **second** session and starts only after you approve it, with a fresh key, because the
Phase 0 key and account are removed first. Phase 1 loads a test profile and starts test containers; Phase 0 changes nothing.
**Written for:** the owner, to decide which experiments to authorize and what result would end the research.
**Governs:** ADR-018 (fail closed; owner decision of 2026-12-25: no seccomp-only fallback). **Evidence base:**
`docs/HOST_SPIKE_REPORT.md` (one VM: Ubuntu 26.04.1, kernel 7.0.0-48-generic, Docker 29.10.2, rootlesskit 3.4.0+dev, runc 1.5.3).

Labels: **[Measured]** seen on the VM; **[Sourced]** quoted from a primary source read for this plan; **[Inferred]** follows from
the above; **[Unverified]** a hypothesis with no evidence yet. Sources are listed at the end, with their limits.

## 1. What we know

**[Measured]** On the rootless daemon: `apparmor=<name>` is accepted; `AppArmorProfile` stays empty; the container reports
`runc (unconfined)`; a write the profile denies succeeds; no `DENIED` record; the stock `docker-default` behaves the same; a
**nonexistent** profile name starts normally; `docker info` SecurityOptions are `seccomp, rootless, cgroupns` with **no
`name=apparmor`**. The daemon processes carry `rootlesskit` / `slirp4netns` profiles in `(unconfined)` mode.

**Therefore [Inferred]:** the rootless daemon decided AppArmor was unavailable, so it never put a profile into the container
spec. It was not rejected downstream, because runc *does* error on an unknown name (below).

## 2. Root-cause candidates

| # | Candidate | Evidence | Status | Test that settles it |
|---|---|---|---|---|
| RC-1 | Docker treats AppArmor as **unsupported under rootless by design** | **[Sourced]** The Docker rootless troubleshooting page's "Known limitations" lists, verbatim: "Following features are not supported: AppArmor, Checkpoint, Overlay network, Exposing SCTP ports". **[Sourced]** `WithApparmor` (moby `daemon/oci_linux.go`) sets `Process.ApparmorProfile` only `if appArmorSupported()`; with it false it returns nil and sets nothing. **[Measured]** profile ignored | **Most likely** | Read the 29.10.2 tag's definition of `appArmorSupported()` (not found yet; see "Limits" at the end); then RC-2 |
| RC-2 | The daemon's detection fails **inside its own namespace** | **[Sourced]** `sysinfo.apparmorSupported()` returns true only if `/sys/kernel/security/apparmor` exists **and** `/sys/kernel/security/apparmor/profiles` can be **read**; `fillSecurityOptions` adds `name=apparmor,...` only if that is true. **[Measured]** that entry is absent. So the read (or the stat) fails for the daemon | **Confirmed in effect by Phase 0** (the read fails, `EACCES`) | From the daemon's own namespaces, read-only: does the path exist, and does reading `profiles` fail, and with which errno (see §5, Phase 0) |
| RC-2a | ...because the kernel denies policy viewing to tasks in a **non-initial user namespace** | **[Measured, Phase 0]** the policy list cannot be read from the daemon's user and mount namespaces: `Permission denied` | **Supported** (see §8 for its limit) | Done |
| RC-2b | ...because securityfs is **not visible** in the daemon's mount namespace (rootlesskit sets up its own `/sys`) | **[Measured, Phase 0]** securityfs **is** mounted at `/sys/kernel/security` in the daemon's mount namespace | **Ruled out** | Done |
| RC-3 | runc ignores the profile | **[Sourced]** runc `applyProfile` writes `exec NAME` to the proc attr file; unknown profile gives `profile not loaded`. **[Measured]** a nonexistent name started fine, so runc never saw a name | **Ruled out** as the cause of the silent ignore | n/a |
| RC-4 | The **kernel** would refuse the transition from inside a user namespace even if the spec carried the profile | **[Measured]** container processes are labelled `runc (unconfined)`; Ubuntu restricts unprivileged userns (`apparmor_restrict_unprivileged_userns=1`); **[Sourced]** a known `NO_NEW_PRIVS` interaction can make an otherwise permitted onexec transition fail with a kernel WARN (Launchpad bug 1838627). The containers run with `no-new-privileges`, which is mandatory | **Ruled out by Phase 1** (§9): the kernel permits the exec-time transition from inside a rootless container under `no-new-privileges` with all capabilities dropped; no WARN logged | Done |
| RC-5 | Docker 29's containerd image store changes spec generation | Same `WithApparmor` path is used; no evidence | Unlikely | none planned |
| RC-6 | The profile failed to load or is malformed | **[Measured]** it loaded `(enforce)`; the stock profile behaved identically | **Ruled out** | n/a |

**What this means.** RC-1 plus RC-2 say the daemon will not hand a profile to runc. RC-3 says runc would try, and RC-4 asks
whether the kernel would let it. Only RC-4 decides whether *any* mechanism can work, and it can be tested without changing the
daemon, so it comes first.

## 3. Candidate mechanisms

Boundary vocabulary from ADR-018 §3A: **S1** rootless daemon and helpers, **S2** assessment containers, **S3** build and probe
containers, **S4** egress and sidecars.

### C-P (prerequisite probe, not a product mechanism): can a rootless container's process change onexec to a loaded profile?
A stock container (no daemon change) writes `exec <profile>` to its own `/proc/self/attr/apparmor/exec`, then execs a binary,
under `no-new-privileges`, `--cap-drop ALL`, user 65532, on the measured kernel. **Unknown name** must give `ENOENT` (the kernel
understood the request); **a loaded profile** must change `/proc/self/attr/current` after exec. This is the kernel operation
runc itself performs, so C-2 and C-3 both depend on it. Changes nothing in S1 to S4.

### C-1: make Docker's own detection succeed (fix RC-2)
Make `/sys/kernel/security/apparmor/profiles` readable in the daemon's namespace so `apparmorSupported()` is true, then use
`--security-opt apparmor=` as ADR-018 §3.2 already assumes.
- **Fit:** closest to ADR-018 as written (`AppArmorProfile` shows in `docker inspect`).
- **Problems:** Docker documents AppArmor as unsupported under rootless, so this fights the documented support level and likely
  needs a patched or specially launched daemon (an unmaintained fork, against AGENTS.md dependency policy) or namespace
  manipulation. If RC-2a is the cause, the kernel itself blocks it and no configuration helps. The daemon would probably also
  try to install `docker-default` at startup, which an unprivileged userns cannot do **[Unverified: `installDefaultAppArmorProfile`
  was not read]**.
- **Boundary:** S2, S3 attach by Docker option; S1 unchanged.
- **Phase 0 update:** the read fails with `EACCES` from the daemon's own namespaces, so Docker's check cannot be made true by
  configuration. It would need a change to what the kernel allows or a patched daemon; neither is acceptable here.
- **Rank:** lowest likelihood of a supportable result; effectively superseded by C-2, which bypasses the check without patching Docker.

### C-2: custom OCI runtime wrapper that injects the profile
Docker lets the daemon register an extra OCI runtime (`runtimes` in `daemon.json`). A small **root-owned** wrapper at a fixed path
would, before delegating to `runc`, set `process.apparmorProfile` in the bundle's `config.json` from a broker-set OCI annotation,
and **refuse to start** if the annotation is missing, unknown or not on the approved list. runc then applies it through the same
onexec write as C-P. Docker is not patched.
- **Fit:** keeps rootless Docker and the broker's closed policy; the broker names the profile, the wrapper enforces it.
- **Cost:** a new root-owned component in the runtime account's container-creation path (small, but part of the trusted base);
  `docker inspect` will not show `AppArmorProfile`, so ADR-018 §3.2's equality check must be replaced by (a) the annotation the
  broker set (visible in inspect) and (b) the canary (§3.3). Who can edit `daemon.json` (the runtime account) must be reviewed.
- **Boundary:** S2, S3 attach at container init, the same moment as the designed option. S1 unchanged.
- **Depends on:** C-P passing.

### C-3: in-container entrypoint shim performs the transition
A small reviewed static shim, mounted read-only by the broker, writes `exec <profile>` and then `exec`s the tool. No daemon
change.
- **Fit:** no change to Docker or the runtime account's configuration.
- **Cost:** everything before the shim's `exec` (runc init, the shim) runs **unconfined**; the shim and its mount enter the
  trusted base; the shim must fail closed (non-zero exit before the tool starts) and must be verified in every approved image's
  launch path; verification is by the canary, not by `docker inspect`.
- **Boundary:** S2, S3 confined from the tool's first instruction, not from container init.
- **Depends on:** C-P passing.

### C-4: replace the engine (rootless Podman, containerd with nerdctl, others)
**[Unverified]** whether any of them applies AppArmor under rootless. Replacing rootless Docker is a change to ADR-014, the
creation broker, the forwarder and the reaper. **Not recommended** unless C-P shows the kernel allows the operation and the engine
is the only obstacle.

### C-5: pivot mechanisms that are not AppArmor (**needs an ADR-018 revision and your decision; not weakening only if verified**)
These apply only if C-P fails (the kernel refuses) or C-2 and C-3 fail their canary. None is "seccomp-only".
- **Landlock** applied by a shim (file and TCP-connect restriction, unprivileged, no root policy). Needs its own canary, and a
  new principle in ADR-018 ("a verified mandatory confinement", not "AppArmor").
- **gVisor** (`runsc`, rootless) as a registered Docker runtime: a user-space kernel boundary. Large behavior change; feasibility
  on this host unmeasured.
- **MicroVM** (Kata, Firecracker): needs hardware virtualization; the spike VM is VirtualBox and I did not check nested
  virtualization.
I list them so a stop in §6 has somewhere to go; I do not recommend choosing any now.

### S1 (the daemon itself), tracked separately
ADR-018 Q-AA-6 defaults to **unconfined S1 is not acceptable for system mode**, and S1 is measured unconfined. So S2/S3 attach
alone **does not** unblock `real`. Two sketches, both **[Unverified]**:
- **S1-a:** run the daemon as a *system* unit with `User=cybersentinel-runtime` and systemd's `AppArmorProfile=`, instead of a
  lingering user unit. Contradicts ADR-014's "lingering user service" and the measured F-1/F-2 design, so it needs an ADR-014 change.
- **S1-b:** replace the distribution's `rootlesskit` profile (`unconfined` flag) with a root-owned enforcing profile. Children
  inherit it, so the profile must permit everything the daemon and containers need, and a container's base confinement would
  become the daemon's. High authoring cost and risk.

## 4. The canary every candidate must pass (ADR-018 §3.3)

Common fixtures, all root-owned: enforcing profile `cs-canary-v1` with one deny rule on a path under a canary directory; a
control profile `cs-canary-control-v1` that is **identical except that rule**; both identical to the tool profile's other rules.
Containers use the production settings: `--cap-drop ALL`, `no-new-privileges`, read-only root, user 65532, `--network none`, a
writable tmpfs at the canary directory, a per-run **canary token** in the file name.

| # | §3.3 requirement | Test | Pass | Fail |
|---|---|---|---|---|
| 1 | Attachment | Read `/proc/self/attr/current` in the canary process **and** in the entrypoint process (same exec path as the tool) | Exactly `cs-canary-v1 (enforce)` in both | Anything else, including `runc (unconfined)` |
| 2 | Mode | Same read | `enforce` | `complain`, `unconfined` |
| 3 | Control | Run the identical write under `cs-canary-control-v1` in an otherwise identical container | The write **succeeds** | Fails, or cannot be run (inconclusive = fail) |
| 4 | Denial evidence | The write under `cs-canary-v1` | Fails with `EACCES` **and** the root-owned collector finds `apparmor="DENIED" profile="cs-canary-v1"` with the operation, path and token, within a bounded wait | Fails with no record, or a record under another profile |
| 5 | Negative count | Count records for the token | Exactly the expected number | Extra or missing |

Mechanism-specific tests, all required:

| Test | C-P | C-1 | C-2 | C-3 | Pass |
|---|---|---|---|---|---|
| Unknown profile name **fails the start** (fail closed) | `ENOENT` on the write | container does not start | container does not start | shim exits non-zero before the tool | never runs unconfined |
| Missing or unapproved selector | n/a | n/a | wrapper refuses | shim refuses | refused |
| Escape attempts: write `exec unconfined`, `changeprofile`, `change_hat`, exec another binary, `ptrace`, `mount`, read `/sys/kernel/security/apparmor` | all denied and audited | same | same | same | every attempt denied, child stays confined |
| Persistence | n/a | after daemon restart and reboot | same | same | same result after each |
| Profile integrity (§3.1) | n/a | loaded policy matches the manifest | same | same | match |
| Kernel log | no WARN (the `NO_NEW_PRIVS` bug) | same | same | same | clean |
| Regression | n/a | production profile still allows the declared socket `connect()` and output writes (F-3, F-4) | same | same | all earlier spike results still hold |
| Rejected shortcuts | none of: rootful daemon, `--privileged`, extra capabilities, group or world access, the Docker socket in the container, disabling `no-new-privileges`, `apparmor_restrict_unprivileged_userns=0` | | | | any use = stop (§6) |

**Not tested by this plan:** the tool profile's real rule set (it needs the first real adapter), and S1 beyond what §3 lists.

## 5. Order of work

**Phase 0: read-only diagnosis (settles RC-1 and RC-2; no containers, no change).** On the VM, as root and from the daemon's
namespaces: `ls`, `stat` and `cat` of `/sys/kernel/security/apparmor` and `.../profiles`, recording the **errno**;
`/sys/module/apparmor/parameters/enabled`; the mount table of the daemon's mount namespace; the daemon's environment for a variable
named `container`. Plus, document-only and now possible: read the **29.10.2 tag** of moby for `appArmorSupported()` and
`installDefaultAppArmorProfile`.

**Phase 0 exact commands (all read-only; `DP` is the rootless `dockerd` pid, `RK` the `rootlesskit` pid, both owned by
`cybersentinel-runtime`; the pids are found with `pgrep -u cybersentinel-runtime -x dockerd` and `-x rootlesskit`, and confirmed with
`readlink /proc/$DP/exe` before use):**

| # | Purpose | Command (run with `sudo`) |
|---|---|---|
| 0.1 | Kernel and AppArmor facts | `cat /sys/module/apparmor/parameters/{enabled,audit,mode,hash_policy,paranoid_load,lock_policy}`; `sysctl kernel.apparmor_restrict_unprivileged_userns kernel.apparmor_restrict_unprivileged_unconfined`; `aa-status --enabled; echo $?` |
| 0.2 | Is `apparmor_parser` where Docker looks | `ls -l /sbin/apparmor_parser /usr/sbin/apparmor_parser` |
| 0.3 | Daemon's mount namespace: is securityfs there (RC-2b) | `grep -E "securityfs\| /sys " /proc/$DP/mountinfo` and the same for `/proc/$RK/mountinfo`, and the host's `/proc/1/mountinfo` for comparison |
| 0.4 | Daemon's namespaces, credentials, label | `readlink /proc/$DP/ns/{user,mnt,net,pid}` against `/proc/1/ns/...`; `grep -E "^(Uid\|Gid\|CapEff\|NoNewPrivs\|Seccomp)" /proc/$DP/status`; `cat /proc/$DP/attr/current` |
| 0.5 | Does a task in the daemon's user and mount namespace see and read the policy list (RC-2, RC-2a, the decisive read) | `nsenter -t $DP -U -m -- ls -ld /sys/kernel/security/apparmor`; `nsenter -t $DP -U -m -- head -n 3 /sys/kernel/security/apparmor/profiles`; **record the errno**; same with `-t $RK` |
| 0.6 | Does the `container` environment variable exist for the daemon | `tr "\0" "\n" < /proc/$DP/environ \| grep -c "^container="` (prints a count only, never the environment) |
| 0.7 | Daemon's own view of AppArmor | `docker info --format "{{.SecurityOptions}}"` through the creator account's socket access |

No command writes a file, loads a profile, starts or stops anything, or touches the network. Output is kept only in my session and
summarized in this file, with nothing secret to redact (the environment is never printed).

**Limit of 0.5 [Inferred]:** `nsenter -U -m` reproduces the daemon's user namespace, mount namespace and effective uid (namespace root,
host uid 999). It does **not** reproduce the daemon's AppArmor label (`rootlesskit (unconfined)`) because `nsenter` runs under the
caller's label. Both are unconfined, so I expect the same result, but an `EACCES` here would still be only strong evidence for RC-2a,
not proof about the daemon's own read.

**Phase 1: the kernel probe C-P (decides everything).** One stock container per variant: unknown name, loaded name, the
write-then-exec change of `attr/current`, under the production restrictions. Then the §4 canary using that mechanism.

**Phase 2: build the chosen mechanism's canary (C-2 first, C-3 as the alternative)**, only if Phase 1 passes.

**Phase 3: S1.** Measure whether any S1 candidate gives an enforcing, attestable boundary for the daemon processes.

Each phase ends with a written result in this file and a stop-or-continue decision by you. Rollback: remove the test profiles and
containers, as in the spike.

## 6. Stop and pivot conditions

**Stop the AppArmor path** and return to you with the result if **any** holds:
1. **C-P fails** (the kernel refuses the transition, or the result is inconclusive under `no-new-privileges`). C-1, C-2 and C-3
   all rely on the same kernel operation, so all three are dead on this tuple.
2. A mechanism works only by a **rejected shortcut** (last row of §4), or needs `CAP_MAC_ADMIN`/`CAP_SYS_ADMIN` outside the
   container's user namespace for the daemon owner, or changes a host-wide sysctl.
3. A mechanism passes attachment but **fails parts 3 to 5** of the canary, or its escape attempts succeed.
4. S2/S3 pass but **S1 stays unconfined** with no measured route (Q-AA-6 default: not acceptable).
5. The **two-session cap** is reached (Phase 0 and Phase 1). A further session needs a concrete pass that requires it, and your approval.

**On a stop, the outcomes are:** (a) `real` stays unsupported on this host class and the product continues as an honestly
labelled **simulation and training tool**, with the existing simulation path unchanged and nothing claimed about real scanning;
(b) you choose a C-5 pivot, which starts a revision of ADR-018 and its own canary design; (c) you name a different host class
(for example a dedicated VM per run) as a new ADR. I will not choose among these for you, and I will not weaken ADR-018.

## 7. Recommendation

1. **First, once you re-enable a VM session: Phase 0 then Phase 1.** Phase 0 is read-only and explains the silent ignore. Phase 1
   is a single container per variant and decides whether *any* mechanism can work, with no daemon change and no new
   root-owned component.
2. **If Phase 1 passes, build C-2 (the runtime wrapper) first**, with C-3 as the alternative. C-2 keeps rootless Docker, keeps the
   broker's closed policy, and confines from container init. Its price is one small root-owned component, which needs its own spec
   and ADR-019 key and custody review.
3. **Do not start with C-1.** It fights a documented limitation and probably needs a patched daemon.
4. **Expect S1 to need its own decision.** Even a clean S2/S3 result does not unblock `real` while S1 is unconfined.
5. **Approved (2026-12-26):** a new VM session and key for Phase 0; a **two-session cap**; Phase 0's read-only root commands on the
   VM only. **Still to approve separately:** the Phase 1 session and its fresh key.

## 8. Phase 0 results (2026-12-26, session 1 of 2)

Run on `wp0s-lab` over SSH with a throwaway key and the `claude-spike` account, **read-only**: no file written, no profile loaded, no
container started or stopped, no network use. Same VM and boot as the spike (boot id `d5bbf01b-eddc-41d8-91d5-2964cde75412`). The
rootless `dockerd` was pid 1304 and `rootlesskit` pid 1249, both confirmed by their `exe` links. One command (0.6) was rerun after my
redirect ran outside `sudo`; only the rerun is counted.

| # | Result |
|---|---|
| 0.1 | `apparmor/parameters`: `enabled=Y`, `mode=enforce`, `audit=normal`, `hash_policy=Y`, `paranoid_load=Y`, `lock_policy=N`. `kernel.apparmor_restrict_unprivileged_userns=1` and `kernel.apparmor_restrict_unprivileged_unconfined=1`. `aa-status --enabled` exit 0 |
| 0.2 | `apparmor_parser` exists at both `/sbin/apparmor_parser` and `/usr/sbin/apparmor_parser` |
| 0.3 | securityfs **is mounted** at `/sys/kernel/security` in the daemon's mount namespace (and in the host's and in `rootlesskit`'s) |
| 0.4 | `dockerd` runs in its **own** user namespace (`user:[4026532312]`) and mount namespace; `rootlesskit` (1249) and pid 1 share the **initial** namespaces. `dockerd`: uid/gid 999/983, `CapEff 000001ffffffffff`, `NoNewPrivs 0`, `Seccomp 0`, label `rootlesskit (unconfined)`. `uid_map`: `0 999 1`, `1 200000 65536` |
| 0.5 | From `dockerd`'s user and mount namespaces (as namespace root): `/sys/kernel/security/apparmor` exists (owner shown as `nobody:nogroup`), but `head /sys/kernel/security/apparmor/profiles` fails with **`Permission denied`**. The same read from the host namespace as root succeeds. The `nsenter` on pid 1249 failed (`Invalid argument`): that process is in the initial namespaces, so the attempt says nothing |
| 0.6 | No variable named `container=` in `dockerd`'s environment (count 0) |
| 0.7 | `docker info` SecurityOptions: `seccomp (builtin), rootless, cgroupns`; no `name=apparmor` |

**Conclusions.**
1. **RC-2b is ruled out:** securityfs is visible in the daemon's mount namespace. **The `container` variable hypothesis is ruled out.**
2. **RC-2a is supported:** inside the daemon's user namespace, even with full capabilities there, the kernel refuses to let the
   task read the policy list. That is exactly the read Docker's `sysinfo.apparmorSupported()` performs, so it returns false,
   `name=apparmor` is not reported, and `WithApparmor` sets no profile. This matches every spike observation. It is the
   **kernel's** policy-viewing restriction for non-initial user namespaces, not a Docker setting.
3. Therefore a configuration change to Docker cannot restore AppArmor support, and **C-1 is effectively dead**. The remaining
   question is RC-4 (whether the kernel lets a process in that namespace *change onexec* to a loaded profile), which Phase 1 tests.
4. **S1 is confirmed unconfined again:** the daemon runs under `rootlesskit (unconfined)` with no `NoNewPrivs` and no seccomp.
   S1 remains a **separate blocker** (Q-AA-6); nothing here weakens ADR-018.

**Limits of these results.**
- `nsenter -U -m` reproduces the daemon's user namespace, mount namespace and effective uid, but **not its AppArmor label**
  (`nsenter` runs under the caller's label, which is also unconfined). The `Permission denied` is strong evidence, not proof, of what
  the daemon's own read gets; the missing `name=apparmor` in `docker info` is the independent confirmation.
- I did not determine **which** kernel check denies the read (for example a missing policy-view privilege in the initial namespace).
  Only the errno is known. This is not needed to decide the next step, so I did not take extra, unapproved reads to find out.
- One host, one kernel (7.0.0-48-generic), one AppArmor configuration. Nothing here applies to another tuple.

**What changes in the plan.** C-1 is dropped as a candidate. C-2 (runtime wrapper) and C-3 (shim) stand, and both still depend on
Phase 1. The Phase 1 pass/fail criteria in §4 are unchanged. The recommendation in §7 stands, with one correction: item 3 ("do not
start with C-1") is now a measured conclusion, not a preference.

**Cleanup.** The throwaway private key, its public key, my SSH helper script, `known_hosts` and my local output copy were deleted from
the scratchpad after this section was written. Nothing was written on the VM by this session. **For you:** remove `claude-spike` and
`/etc/sudoers.d/claude-spike`.

**Next, needing your approval:** Phase 1 (session 2 of 2) with a **fresh** key and account.

## 9. Phase 1 results (2026-12-26, session 2 of 2)

Run on `wp0s-lab` (same VM and boot id as §8) with a fresh throwaway key and the `claude-spike` account. Test containers ran as the
creator account through the daemon socket with the production restrictions (`--user 65532:65532 --cap-drop ALL --security-opt
no-new-privileges --read-only --network none`, writable `tmpfs` at `/canary`). Three throwaway profiles were loaded and later
unloaded. Nothing in the daemon, ACLs, accounts, sysctls or code was changed.

| # | Result |
|---|---|
| 1.1 | **C-P, unknown name.** Both `/proc/self/attr/apparmor/exec` and `/proc/self/attr/exec` exist in the container. Writing `exec cs-does-not-exist` returns `ENOENT`; the kernel logs `DENIED operation="change_onexec" info="label not found"`. The label stays `runc (unconfined)`. `NoNewPrivs=1`, `CapEff=0` |
| 1.2 | **Attach and mode.** After an in-container `exec <profile>` write and an exec, the label reads `cs-canary-v1 (enforce)` in the process and in its child |
| 1.3 | **Control.** `cs-canary-control-v1`, identical except for the one deny rule, lets the same write succeed |
| 1.4 | **Denial.** Under `cs-canary-v1` the write fails with `Permission denied` |
| 1.5 | **Evidence and count.** One audit record per token: `apparmor="DENIED" operation="mknod" profile="cs-canary-v1" name="/canary/deny/<token>" requested_mask="c" denied_mask="c"`. Two canary runs gave exactly 1 each (predicted 1); the control gave 0. No kernel WARNING or BUG lines |
| 1.6 | **Escapes blocked.** Writing `exec unconfined` and `changeprofile cs-canary-control-v1` both fail with an I/O error and leave the label unchanged; the kernel logs `DENIED change_onexec target="unconfined"` and `DENIED change_profile` |
| 1.7 | **Fail-closed.** A nonexistent profile gives `errno=2` on the write; the script exits 3 and the tool step never runs |
| 1.8 | **Host attestation.** `docker inspect` shows an **empty** `AppArmorProfile` and only `no-new-privileges` in `SecurityOpt`. Every host account tried (root, creator, backend, reaper, claude-spike) could read `/proc/<pid>/attr/current` of the container init and saw `cs-canary-v1 (enforce)` |
| 1.9 | **Stop path.** `docker kill` could not stop a container confined by `cs-canary-v1`: the kernel logged `DENIED operation="signal" requested_mask="receive" signal=kill peer="rootlesskit"` (the daemon's label) |
| 1.10 | **Signal rules.** With `signal (receive) peer=rootlesskit,` added, kill and stop returned 0 and the containers ended `Exited (137)`, but three further denials appeared with `comm="runc"` and `peer="runc"`. Adding `signal (receive) peer=runc,` as well and rerunning (two new containers, one killed by the forwarder account, one stopped by the creator account) gave **0** signal denials and 0 kernel WARN/BUG lines in the window. The `docker stop -t 10` run took the full 10 s before SIGKILL, because the test script ignored SIGTERM; that is a property of the fixture, not a finding |

**What this settles.**

- **C-P passed**, so the §6 stop-1 condition did **not** trigger. The kernel allows the transition from inside a rootless
  container with all capabilities dropped and `no-new-privileges` set. RC-4 is ruled out.
- **C-3 (in-container shim) passed a full §3.3 canary in prototype form** (attachment, mode, control, denial evidence, negative
  count). It is **not** a product mechanism yet: the shim, its integrity, and its place in the image were not built.
- **C-2 (runtime wrapper) is untested.** It relies on the same kernel operation, so it is plausible, but nothing here proves it.
- **S1 (the daemon itself) is unchanged and still unconfined.** It remains a separate blocker; ADR-018 is not weakened.

**New requirements for ADR-018 (documentation only; not yet applied to it).**

1. **Verification cannot use `docker inspect`.** For these mechanisms the profile is not recorded by Docker. The §3.2 equality check
   must be replaced by a host-side read of `/proc/<pid>/attr/current` plus the canary.
2. **Tool-profile deny rules must be `audit deny`.** A plain `deny` is quiet by default and produces no record, so the §8 denial
   collector sees nothing. (My first fixture made this mistake and was corrected.)
3. **Every confining profile must allow signal receipt from the daemon and runc peers** (`peer=rootlesskit` and `peer=runc` in this
   setup), or kill and stop fail and the emergency-stop guarantee breaks. The exact peer labels are host-specific and must be
   canaried, not assumed.
4. **Confinement must be enforced before the tool starts and must fail closed** (1.7), with the label confirmed by the canary and by
   the host-side read.

**Not tested in Phase 1.** Persistence across a daemon restart or reboot; profile integrity per §3.1; regression of the F-3 socket
connect and F-4 output writes under a real tool profile; the C-2 wrapper; any S1 candidate; concurrent executions; and the
`apparmor_restrict_unprivileged_userns` sysctl at other values (left at 1). Whether the first three `runc`-peer denials in 1.10 were
needed for the stop is also unproven: kill and stop returned 0 while they were logged, so the profile rule is recommended, not shown
to be minimal.

**Cleanup.** All three profiles were unloaded and their files removed; the test containers and marker files were removed. Verified
against the pre-session baseline: no `cs-` profiles in the kernel list, none in `/etc/apparmor.d`, no containers, networks `bridge`,
`host` and `none`, images `python:3-slim`, `busybox` and `hello-world` still present, same boot id. The throwaway key and helper files
were deleted from the scratchpad after this section was written. **For you:** remove `claude-spike` and `/etc/sudoers.d/claude-spike`.
Both approved sessions are now used; a further session needs a concrete pass that requires it and your approval.

**Next.** Phase 2 (C-2 wrapper) was approved and run; see §10.

## 10. Phase 2 results (2026-12-26, session 3, approved by the owner as an exception to the 2-session cap)

Run on `wp0s-lab` (same boot id) with a fresh throwaway key and `claude-spike`. **Scope limit: the rootless daemon was not
reconfigured.** Registering a runtime needs a `daemon.json` change and a daemon restart, which the standing rules forbid, so I tested
the wrapper **at the runc level**: `runc` was started from `nsenter` into the daemon's user and mount namespaces as the namespace root
(the same place dockerd's runc runs), through the prototype wrapper, with a hand-built OCI bundle that mirrors the production
restrictions (no capabilities, `noNewPrivs`, read-only root, own pid/net/ipc/uts/mount namespaces, 1 MiB tmpfs at `/canary`, uid
65532, no user namespace of its own, as Docker does). The Docker-to-runtime path is therefore **not** proven (see "Not tested").

**The prototype wrapper** (`cs-runc`, root-owned, 755, a small Python script run with `-I`) did one thing for `create`/`run`: read
`annotations["io.cybersentinel.apparmor-profile"]` from the bundle's `config.json`; refuse (exit 125) unless it matches
`^cs-[a-z0-9][a-z0-9-]{0,62}$`; set `process.apparmorProfile` to it, overwriting whatever was there; write the spec atomically; exec
the real `/usr/bin/runc`. Other subcommands pass through untouched.

| # | Result |
|---|---|
| 2.0 | **Baseline without the wrapper:** runc 1.5.3 via the same path gives `runc (unconfined)` and the deny write is **allowed**: the runc-level setup reproduces Docker's behaviour |
| 2.1 | **Attach, mode, denial:** with the annotation set, the container's own init is `cs-canary-v1 (enforce)` from its first instruction (no shim, no re-exec); the allowed write works, the denied write fails with `Permission denied` |
| 2.2 | **Control:** `cs-canary-control-v1` lets the same write succeed |
| 2.3 | **Evidence and count:** exactly one `apparmor="DENIED" operation="mknod" profile="cs-canary-v1" name="/canary/deny/<token>"` record per confined run (two runs, 1 each); 0 for the control; 0 kernel WARN/BUG lines |
| 2.4 | **Fail-closed, annotation:** no annotation, a malformed one (`../unconfined`), and a pre-set `process.apparmorProfile=unconfined` with no annotation were all refused by the wrapper with exit 125 before runc ran |
| 2.5 | **Fail-closed, unknown name:** `cs-does-not-exist` makes runc fail at create (`unable to apply apparmor profile ... no such file or directory`, exit 1); no process of the tool ran |
| 2.6 | **Host attestation:** a detached container's init (`sleep`, found through `runc state`) read `cs-canary-v1 (enforce)` from `/proc/<pid>/attr/current` as root, the creator, the backend account and `claude-spike`. The spec holds the name; Docker's own field would not (Phase 1, 1.8) |
| 2.7 | **Stop path:** with `peer=rootlesskit` and `peer=runc` signal-receive rules in the profile, `runc kill` returned 0, the container reached `stopped`, and no signal denial was logged |
| 2.8 | **Docker side, read-only:** the client and server (API 1.57) accept `--annotation`, and `docker inspect` shows it in `HostConfig.Annotations` (with `AppArmorProfile` empty and runtime `runc`); a `--runtime` name that is not registered is rejected (`unknown or invalid runtime name`), which fails closed |

**New finding: audit records can be lost to the kernel's ratelimit.** My first run of the wrapper cases produced the correct behaviour
but **no** `DENIED` records for the canary. Ten `apparmor="DENIED"` records from an unrelated `who` profile (a login-time process of my
own SSH session) arrived in the same second and used up the burst (`kernel.printk_ratelimit=5`, `burst=10`). Rerunning with a 7 s gap
gave the expected single record per run. So **ADR-018 §3.3 part 4 and the §8 denial collector must not treat "no record" as "no
denial"**: the canary must be retried after a quiet interval, the collector must say it may be lossy, and enforcement must never
depend on the log. The decision to allow or deny is the kernel's and was correct in every run.

**What this settles.**

- **C-2 works at the runc level.** The wrapper's single operation is sufficient: with a validated annotation, runc applies the
  profile to the container init directly, and everything in the §3.3 canary passes. No in-container shim is needed, so C-3 is **not
  required** if the registration step below works.
- **The two fail-closed paths are both real.** Missing or malformed input is refused by the wrapper; an unloaded profile is refused
  by runc. The wrapper cannot itself check that the profile is loaded (the daemon's namespace cannot read the policy list, RC-2a), so
  that check is runc's, and it was shown to work.

**Not tested (and why).**

1. **Registering `cs-runc` with the rootless daemon** (`runtimes` in its `daemon.json`, plus a restart that applies the ACL
   drop-in). Needs a daemon change, so it needs your explicit approval. Everything above says it should work; none of it proves it.
2. **That containerd's shim invokes the wrapper with the arguments I assumed** (the wrapper only handles `create`/`run` and
   `--bundle`; the shim's real `create` call may differ) and that Docker passes the annotation into the bundle's `config.json`.
3. **Who owns the wrapper and its directory in production** (root-owned and not writable by the daemon user is a requirement; here
   it lived in a root-owned `/tmp` directory and was exercised only through `sudo`).
4. **The signal rules against the daemon's real label** (`rootlesskit`): the stop here was sent by runc, not by dockerd.
5. Persistence across daemon restart or reboot; profile integrity per §3.1; the F-3/F-4 paths under a real tool profile; concurrency;
   build containers (S3) and sidecars (S4); and S1 (the daemon itself, still unconfined and still a separate blocker).

**Cleanup.** Both profiles unloaded and their files removed, `/tmp/cs-p2` (wrapper, bundles, runc state, rootfs export) removed, the
two probe containers removed. Verified: no `cs-` profiles in the kernel list or `/etc/apparmor.d`, no containers, networks `bridge`,
`host`, `none`, images `busybox`, `hello-world`, `python` still present, `daemon.json` still `{"live-restore": true}`, no stray `runc`
processes, same boot id. The private key and helper files were deleted from the scratchpad after this section was written. **For you:**
remove `claude-spike` and `/etc/sudoers.d/claude-spike`.

**Next.** Phase 3 (Docker registration) was approved and run; see §11.

## 11. Phase 3 results (2026-12-26, session 4, approved by the owner)

Run on `wp0s-lab` (same boot id) with a fresh throwaway key and `claude-spike`. Approved changes, all reverted: one temporary edit of
the rootless daemon's `daemon.json` adding `"runtimes": {"cs-runc": {"path": "/usr/local/lib/cs-p3/cs-runc"}}`, and two daemon
restarts. The wrapper was the Phase 2 script (root-owned, 755, in a root-owned 755 directory) with `--rootless` added to its list of
global options that take a value. Containers ran as the creator account with the production restrictions (`--user 65532:65532
--cap-drop ALL --security-opt no-new-privileges --read-only --network none`, 1 MiB tmpfs at `/canary`) and
`--runtime cs-runc --annotation io.cybersentinel.apparmor-profile=<name>`.

| # | Result |
|---|---|
| 3.1 | **Registration.** After the restart `docker info` listed `cs-runc` with the wrapper's path, default runtime still `runc`, and the socket ACL set (creator, forwarder) was re-applied by the existing drop-in |
| 3.2 | **Canary through Docker.** `cs-canary-v1`: label `cs-canary-v1 (enforce)`, allowed write OK, denied write `Permission denied`; `cs-canary-control-v1`: both writes succeed. Two canary runs (7 s apart) left exactly one `DENIED mknod` record each; the control and a plain-`runc` container left 0. No kernel WARN/BUG lines |
| 3.3 | **Existing path unaffected.** A container on the default `runc` runtime in the same session ran `runc (unconfined)` as before, so registering the runtime changes nothing for containers that do not select it |
| 3.4 | **Fail-closed: no annotation, malformed annotation (`../unconfined`), annotation `unconfined`.** All three were refused by the wrapper; `docker run` returned an error and **no container ran** (none left behind). The error text is opaque (`unable to retrieve OCI runtime error ... log.json`) because the wrapper does not write runc's JSON log file; the reason is on the wrapper's stderr only |
| 3.5 | **Fail-closed: unknown name.** `cs-does-not-exist` failed at create with runc's `unable to apply apparmor profile ... no such file or directory`; no tool process ran |
| 3.6 | **Host attestation.** For three running containers the init's `/proc/<pid>/attr/current` read `cs-canary-v1 (enforce)` as root, the creator account and the backend account. `docker inspect` showed `AppArmorProfile` empty and `HostConfig.Runtime=cs-runc`, so the **runtime plus the host-side read**, not Docker's profile field, is the evidence |
| 3.7 | **Stop against the real daemon label.** `docker kill` through the forwarder account (exit 0), `docker stop -t 4` through the creator account on a container that ignores SIGTERM (exit 0, 4 s, then SIGKILL) and on one that honours it (exit 0): all three ended `Exited (137)`, with **0** signal denials and 0 kernel WARN/BUG lines. This covers the `rootlesskit` peer for real, which Phase 2 could not |
| 3.8 | **Persistence.** The restore restart (the second daemon restart in this session) is not a persistence test of a running confined container: there were none (containers die on daemon restart, Q-16) |

**What this settles.**

- **C-2 is proven end to end** on this host: registration, annotation pass-through, `process.apparmorProfile` injection, the
  §3.3 canary, the stop path, and fail-closed on every malformed or missing input.
- **The shim invoked the wrapper with arguments it handled.** The assumption in §10 "Not tested" item 2 held for this runc, Docker and
  containerd combination; it should be pinned by a canary at every deployment, not assumed.
- **S1 is unchanged.** The daemon is still unconfined, still a separate blocker, and ADR-018 has not been weakened.

**Requirements this adds for ADR-018 and ADR-020 (documentation only; not yet applied).**

1. A registered, root-owned **runtime wrapper** is the attach mechanism (C-2); no in-container shim (C-3) is needed. Its directory and
   file must be root-owned and not writable by the daemon user, and the wrapper must be part of the runtime's integrity set (§3.1).
2. The creation broker must set the `io.cybersentinel.apparmor-profile` annotation and **only** use `--runtime cs-runc` for
   assessment, build and sidecar containers; a container created without it must be detected as unconfined by the canary.
3. Verification is **annotation plus runtime plus host-side `/proc/<pid>/attr/current` plus the canary**, retried after a quiet
   interval to survive the audit ratelimit (§10).
4. The wrapper should write a JSON error to runc's `--log` path when it refuses, so the broker and the UI get a reason instead of an
   opaque shim error. (Not done in the prototype.)

**Not tested.** A confined container across a daemon restart (none can survive one, Q-16), a host reboot with the runtime
registered, profile integrity per §3.1, the F-3 socket connect and F-4 output writes under a real tool profile, concurrency, build
containers (S3) and sidecars (S4), a different runc/containerd/Docker version, and S1.

**Cleanup.** `daemon.json` restored from a root-held copy: its sha256 equals the one taken before the edit
(`9b03171a...6b4`) and the content is again `{"live-restore": true}`; the daemon was restarted, is active, and shows only the
`runc` runtimes with the ACL set re-applied. Both profiles were unloaded and removed, `/usr/local/lib/cs-p3`, the backup directory and
my `/tmp` scripts were removed, and the test containers were removed. Verified: no `cs-` profiles in the kernel list or
`/etc/apparmor.d`, no containers, networks `bridge`, `host`, `none`, images `busybox`, `hello-world`, `python`, same boot id, no
wrapper processes. The private key and helper files were deleted after this section was written. **For you:** remove `claude-spike`
and `/etc/sudoers.d/claude-spike`.

**Next, needing your decision (not started).** Whether to apply §9 to §11 to ADR-018 and ADR-020 (documentation only), and how to
proceed on S1.

## Sources, and their limits

Sources were read through a delegated web-fetch step, so I quote only what it returned; I did not re-read them myself.
- Docker rootless troubleshooting, "Known limitations": https://docs.docker.com/engine/security/rootless/troubleshoot/
- moby `daemon/oci_linux.go` (`WithApparmor`), `pkg/sysinfo/sysinfo_linux.go` (`apparmorSupported`), `daemon/info.go`
  (`fillSecurityOptions`), via `raw.githubusercontent.com/moby/moby/master/...`
- runc `libcontainer/apparmor/apparmor_linux.go` (`applyProfile`, `isEnabled`), via `raw.githubusercontent.com/opencontainers/runc/main/...`
- Ubuntu: https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007 and
  https://discourse.ubuntu.com/t/spec-unprivileged-user-namespace-restrictions-via-apparmor-in-ubuntu-23-10/37626
- `NO_NEW_PRIVS` onexec WARN: https://answers.launchpad.net/bugs/1838627 ; `aa_change_profile(2)`:
  https://manpages.ubuntu.com/manpages/resolute/man2/aa_change_profile.2.html

**Limits.** The moby and runc code was read from `master`/`main` on 2026-12-26, **not the 29.10.2 or runc 1.5.3 tags**; behavior may
differ. The definition of Docker's `appArmorSupported()` (used by `WithApparmor`) and `installDefaultAppArmorProfile` were **not
found**, and I have not confirmed that `appArmorSupported()` and `sysinfo.apparmorSupported()` are the same check; I infer it from
the measured `docker info` output. One search summary claimed more than the Docker page it cited, so I relied only on the page
text the fetch step quoted.
