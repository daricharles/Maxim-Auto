# DRAFT: S1 (rootless daemon) confinement, comparison memo

**Status:** Draft for owner review. **Documentation only.** Nothing here is implemented. §1 to §9 were written before any test; **§10 records the
Stage 1 session (2026-12-26)** and supersedes the predictions in §3 and §7 where they differ. `real` stays denied; every required-control flag stays `False`.

**Related:** ADR-018 (§3A, Q-AA-6, last amendment), ADR-014 (decision 2, amendments), ADR-017, ADR-020 §19,
`docs/adr/RESEARCH-AppArmor-rootless-attach.md` §3 (S1-a, S1-b) and §8 to §11.

**Evidence tags.** **[Measured]** = observed on `wp0s-lab` (Ubuntu 26.04.1, kernel 7.0.0-48-generic, Docker 29.10.2, runc 1.5.3,
rootlesskit 3.4.0+dev, `apparmor_restrict_unprivileged_userns=1`). **[Recorded]** = stated in a project ADR. **[Unverified]** = from
my general knowledge of systemd or AppArmor, not checked against this host or re-fetched against documentation in this session. Treat every
**[Unverified]** line as a hypothesis the test in §7 would settle, not as a fact.

---

## 1. The question

S2 and S3 (assessment and build containers) now have a proven attach mechanism (ADR-018 amendment, `cs-runc`). **S1 is not covered by it.**
S1 is the rootless `dockerd`, containerd, runc invocations, `rootlesskit`, `newuidmap`/`newgidmap`, slirp4netns and helpers, all running
as `cybersentinel-runtime` (uid 999). ADR-018 Q-AA-6 defaults to "an unconfined S1 is **not acceptable** for system mode", and the
last amendment says `real` stays unsupported until S1 has an accepted, measured answer.

This memo compares three ways to answer it and says whether any is worth a VM session. It does not decide Q-AA-6; that is the owner's.

## 2. What is measured about S1 today

- **[Measured]** `dockerd` and containerd run as label `rootlesskit (unconfined)`; `rootlesskit` and `slirp4netns` run under the
  distribution's userns-permitting profiles in `unconfined` mode, which confine nothing.
- **[Measured]** `dockerd` runs in its own user namespace (uid_map `0 999 1`, `1 200000 65536`) with `CapEff` full inside it, `NoNewPrivs 0`, `Seccomp 0`.
- **[Measured]** Inside that namespace the policy list is unreadable (`Permission denied`), which is why Docker cannot attach profiles (research §8). An S1 profile
  does not change that; `cs-runc` already works around it for S2/S3.
- **[Measured]** An unconfined process can change its exec label to a loaded profile, and a confined container cannot leave it (research §9, §10).
- **[Recorded]** ADR-014 decision 2: the rootless daemon runs as the account's systemd **user** service with linger, "because Docker does not
  support rootless `dockerd` as a system unit". The measured design (F-1, F-2, the ACL drop-in, `Restart=always`) is built on that.

## 3. What an enforcing S1 profile would have to allow (derived requirements)

Any S1 profile, by any mechanism, must permit at least the following or the daemon, `cs-runc`, the stop path or the canary breaks. These come from
the measurements; the AppArmor semantics behind some are **[Unverified]**.

1. **User namespaces.** With `apparmor_restrict_unprivileged_userns=1`, a confined process may create an unprivileged userns only if its profile
   carries a `userns,` permission. **[Unverified]** (Ubuntu behaviour as I understand it; the sysctl value is **[Measured]**.)
2. **Capabilities inside the namespace.** The daemon uses a broad capability set inside its userns (`CapEff` full, **[Measured]**). A profile
   that denies them breaks the daemon; one that allows them removes most of the value of capability mediation.
3. **Exec transitions.** A confined parent decides the transition for every program it executes (dockerd, containerd, the shims, runc, `cs-runc`,
   rootlesskit, slirp4netns). To keep the whole process tree confined the profile uses an inheriting rule (`ix`) for them; a `Px` rule would hand
   the child to its own attachment profile (today `unconfined`). **[Unverified]**
4. **`change_profile` to the tool profiles.** runc writes `exec <profile>` to the proc attribute file; under a confined runc that needs
   `change_profile -> cs-...`. Without it the S2/S3 mechanism fails closed (every launch refused) once S1 is confined. **[Unverified]**
5. **Signals.** The daemon and runc must be able to **send** signals to the confined containers (`signal (send) peer=cs-...`); the tool profiles
   already allow receipt from `rootlesskit` and `runc` peers (**[Measured]**, §9 to §11). The labels change if S1 is confined, so **the tool profiles' peer
   labels change too** and the stop canary must be re-run.
6. **Mounts, pivot_root, the data-root, the runtime directory, the ACL'd socket, `/proc` and `/sys` as Docker uses them.** This is the bulk of
   the authoring work. Nothing was learned about it in the spike beyond "it runs unconfined".
7. **Network.** slirp4netns, the proxy sockets and the broker/reaper sockets. The nftables backstop (ADR-020 §18.1) is outside AppArmor.

**What an S1 profile can add that DAC does not (honest bound).** uid 999 already owns only its own files, plus the ACL'd socket and what
ADR-014/017 grant. A realistic S1 profile mostly (a) denies reads and writes of host paths outside the daemon's data-root and runtime
directory, (b) denies mounts of non-approved host paths (bind-mount of `/home`, `/etc`), (c) restricts ptrace and signals to its own tree, and (d)
bounds network families. Those are real and cheap to canary (§7). It will **not** make a runc or kernel escape harmless: a full-capability
process inside the userns remains powerful, and an allow-everything-needed profile is broad by necessity. This is hardening of a contained
daemon, not a second isolation boundary.

## 4. The three candidates

### S1-a: run the daemon as a **system** unit with `User=cybersentinel-runtime` and `AppArmorProfile=`

- **Mechanism:** systemd applies the profile on exec of the service. Needs systemd built with AppArmor support (the distribution's is, **[Unverified]**).
- **Against ADR-014:** it **reverses decision 2** (lingering user service) and invalidates the measured F-1/F-2 arrangement: socket path under
  `/run/user/999`, the ACL drop-in (applied by a user unit's `ExecStartPost`), the user manager's cgroup delegation, linger, and the
  reboot and restart evidence collected for them. Everything measured would need re-measuring.
- **Blocker:** ADR-014 records that Docker does not support rootless `dockerd` as a system unit. Whether the unsupported part is a hard failure or only
  an environment-setup problem (`XDG_RUNTIME_DIR`, cgroup delegation, PAM-less login) is **[Unverified]**; I would not assume the workaround exists.
- **Cost/risk:** high (re-architecture plus the profile authoring in §3). **Verdict: not recommended** unless the owner wants the system-unit design for other reasons.

### S1-a′ (new, proposed here): keep the user unit and apply the profile to its `ExecStart`

- **Mechanism:** leave ADR-014's lingering user service as is; add a drop-in that starts the daemon through the same exec transition `cs-runc` already
  proved: either systemd's `AppArmorProfile=` on the **user** unit, or an `aa-exec -p <profile> -- ...` wrapper in `ExecStart`. Both rely on the
  kernel allowing an unconfined process to change its exec label to a loaded profile, which **[Measured]** works for an unprivileged container
  process with no capabilities (research §9). Whether the user manager accepts `AppArmorProfile=`, and whether `aa-exec` is installed, is **[Unverified]**.
- **Against ADR-014:** **no contradiction.** It adds a drop-in alongside the existing ACL drop-in (same class as the Phase 3 `daemon.json` edit:
  small, root-installed, revertible); the user-service design, the socket, the ACLs and linger are unchanged. ADR-014 would only gain an amendment
  recording the drop-in and its integrity entry.
- **Cost/risk:** moderate. The mechanism is cheap to test; the profile authoring in §3 is where the cost sits (see §7 for splitting the two).
- **Risks:** a profile that is too narrow breaks the daemon (fails closed: nothing runs, which is the safe direction); a profile that is too broad
  gives little. A restart kills running containers (Q-16, **[Measured]**), so the test must not run beside real work.

### S1-b: replace the distribution's `rootlesskit` profile with a root-owned **enforcing** one

- **Mechanism:** the `rootlesskit` profile is attached by path, so the daemon inherits it; enforcing it confines `dockerd` and containerd as children.
- **Against ADR-014:** no contradiction in service design.
- **Problems:** (1) the profile is **package-managed**; replacing or editing it is a host-package conflict, and an upgrade can overwrite it
  (**[Unverified]**; a local override include may exist, not checked). (2) `rootlesskit` and `slirp4netns` are separate profiles, so confining the
  tree needs the inheritance in §3 point 3 either way. (3) It confines **every** rootlesskit user on the host, not only this account.
  (4) It changes the profile label that the tool profiles name as a peer (§3 point 5).
- **Verdict:** S1-a′ gives the same result with a profile this project owns. **Not recommended** over S1-a′.

### S1-c: a dedicated VM or a different host class

Two readings; both change the **argument**, not S1's label:

- **c1, the runtime lives in a disposable VM (or microVM) per deployment or per execution.** A daemon compromise is contained by the VM boundary instead of an AppArmor profile.
  S1 inside the VM may still be unconfined. This does not satisfy Q-AA-6 as written ("S1 confined"); it replaces the control. That is an **owner decision
  and an ADR-018 revision** (the pivot ADR-018's amendment already says needs one: "does not weaken only if verified"), not something I can treat as equivalent.
- **c2, a host class where rootful Docker with its native AppArmor attach is acceptable.** ADR-014 rejected rootful Docker because the daemon's reach is
  equivalent to root on a shared workstation; inside a VM that rationale changes, which is exactly the c1 argument again.
- **Product fit.** CyberSentinelAI is a local-first desktop app (AGENTS.md); requiring a VM per workstation is heavy and changes the install story. It fits a
  server or "system mode" deployment better than the local MVP.
- **Cost/risk:** the largest build and the largest documentation change (ADR-014, ADR-017, ADR-018, ADR-020 and the host-spike work all assume one host).
  Its security argument is strongest, because it bounds the *consequence* of a runc or kernel escape, which an S1 profile does not.
- **Verdict:** a legitimate long-term option, **not a thing to test on `wp0s-lab`**: the lab is already a VM, so a session there would measure nothing about c1.

## 5. Comparison

| | S1-a (system unit) | **S1-a′ (profile on the user unit)** | S1-b (enforce distro `rootlesskit`) | S1-c (VM / host class) |
|---|---|---|---|---|
| Contradicts ADR-014? | Yes (decision 2) | **No** | No | Reframes it (ADR-014, 017, 018, 020) |
| Satisfies Q-AA-6 as written | If the profile works | **If the profile works** | If the profile works | **No**: replaces the control; needs owner decision |
| Reuses measured design (F-1/F-2, ACLs, linger) | No, re-measure | **Yes** | Yes | Partly |
| Reuses the mechanism already proven | No | **Yes (exec label transition)** | No | n/a |
| Owns its profile | Yes | **Yes** | No (package-managed) | n/a |
| Blast radius of the profile | One account | **One account** | Every rootlesskit user | n/a |
| Bounds a runc/kernel escape | Weakly | Weakly | Weakly | **Strongest** |
| Main risk | Docker may not run as a system unit | Profile authoring cost; user-manager support unverified | Package conflicts, host-wide effect | Product and install weight |
| Verifiable on `wp0s-lab` | Yes, expensive | **Yes, cheap first stage** | Yes | **No** |

## 6. Trade-offs against ADR-014 and Q-AA-6, in plain words

- **ADR-014** is a measured design. Only S1-a′ and S1-b leave it intact, and S1-a′ does so with a profile the project owns.
- **Q-AA-6** asks whether unconfined S1 is acceptable. Three honest answers exist, and the memo does not choose among them:
  1. **Not acceptable** (current default): `real` stays blocked until S1 is confined. Then S1-a′ is the only candidate worth the cost.
  2. **Acceptable with a stated compensating control** (for example c1): an explicit owner decision plus an ADR-018 revision that names the
     control and how it is verified. This is not a silent weakening only if both are written down and approved.
  3. **Acceptable as is:** not recommended. It would remove the only control between a daemon compromise and the host account's files.
- An S1 profile will be **broad** (§3). If the owner chooses answer 1, the profile's honest description is "bounds a compromised daemon's file,
  mount, ptrace and network reach", not "contains it". The ADR should say so in those words so that nobody later reads S1 confinement as isolation.

## 7. Recommendation

1. **No VM session for S1-a, S1-b or S1-c.** S1-a reverses ADR-014 for an unverified premise, S1-b has a host-wide blast radius, and S1-c cannot be measured on a VM.
2. **S1-a′ is the only path worth a bounded test on `wp0s-lab`**, and only if the owner's answer to Q-AA-6 is "not acceptable" (answer 1 above).
   If the owner prefers answer 2, the next step is a design memo on c1, not a session.
3. **Split the test so the cheap part answers the open question first.**
   - **Stage 1: mechanism only (one short session).** Install a minimal root-owned profile whose only effect is an `audit deny` on one canary path, plus the
     allowances in §3 broad enough that the daemon runs (the daemon-start check is the test). Apply it through a drop-in on the existing user unit
     (`AppArmorProfile=` first, `aa-exec` if the user manager refuses it). Pass criteria: `/proc/<pid>/attr/current` of `dockerd`, containerd, `rootlesskit` and runc reads
     `<profile> (enforce)`; the daemon starts and the ACL set returns; a `cs-runc` S2 canary still passes (so §3 point 4 holds); `docker kill`/`stop` still work (§3 point 5);
     a S1-side canary shows a denied operation by the daemon's own tree with one audit record (for example a bind-mount of a host path the profile denies, which
     is refused by runc under the S1 profile) and a control that succeeds. Revert fully afterward (drop-in and profile removed, daemon restarted, baseline verified).
   - **Stage 2: profile authoring (only if Stage 1 passes and the owner wants S1 as a hard gate).** Learn the real allow set in complain mode on the
     spike workload, convert to enforce, re-run Stage 1's pass criteria and the F-3/F-4 paths. This is where the effort is, and where a second look at the "honest bound" in §3 is warranted before investing.
4. **What Stage 1 would not prove:** that a *useful* S1 profile exists (Stage 2), behaviour across reboot or other versions, S3/S4 under S1, and anything about escapes.
5. **Session cost.** The cap was two sessions and was extended to four by owner approval; Stage 1 is a fifth session and needs explicit approval, a fresh throwaway
   key, and the same rules (local target, revert, `claude-spike` cleanup).

## 8. Decisions this memo needs from the owner (none taken here)

1. **Q-AA-6:** is an unconfined S1 acceptable for system mode, acceptable only with a named compensating control, or not acceptable?
2. If "not acceptable": approve **Stage 1 of S1-a′** as a fifth, bounded session?
3. If a compensating control is preferred: is c1 (VM boundary) the direction, so a separate design memo is written instead?
4. Should a system-unit design (S1-a) be reconsidered **for reasons beyond AppArmor**? If not, it stays rejected.

## 9. Limits of this memo

- Docs only; no host was touched. Every **[Unverified]** line above is a hypothesis about systemd or AppArmor behaviour that I did not re-check against current
  documentation in this session.
- One host, one tuple. A different kernel, AppArmor, systemd or Docker may behave differently.
- The "honest bound" in §3 is my judgement of what the profile can add, not a measurement.
- Nothing here is an S1 result, and ADR-018 is not weakened by anything written here.

---

## 10. Stage 1 results (2026-12-26, session 5 of the research series, approved by the owner)

Run on `wp0s-lab` (same boot id as every earlier session) with a fresh throwaway key and `claude-spike`, mechanism only, fully reverted.
Approved changes: a drop-in `20-s1.conf` (`[Service] AppArmorProfile=cs-s1-canary-v1`) on the lingering **user** unit `docker.service`,
four temporary profiles, the Phase 3 runtime registration of the `cs-runc` wrapper in `daemon.json`, and several daemon restarts. Test
containers ran as the creator account with the production restrictions. **The profile was a deliberately broad fixture** (all of the
rules in §3 plus `/** rwlkmix`, `/ r`, and audited denies on one test path); it is not an authored S1 profile and proves nothing about
one.

| # | Result |
|---|---|
| 10.1 | **The user manager accepts `AppArmorProfile=`.** `systemctl --user show docker` reported it; no `aa-exec` wrapper was needed. `aa-exec` exists on the host but was not used. ADR-014's user-service design is untouched: the drop-in sat beside `10-acl.conf` |
| 10.2 | **First start failed, and the failure was my fixture.** `slirp4netns` was denied `open` on `/`: the rule `/** ...` does not match the root directory itself. After adding `/ r,` the daemon started and the ACL set (creator and forwarder) was re-applied by the existing drop-in |
| 10.3 | **The daemon tree is confined, but the label is a stack, not `(enforce)`.** `dockerd`, containerd and `rootlesskit` read `cs-s1-canary-v1//&rootlesskit (mixed)`, and `slirp4netns` reads `cs-s1-canary-v1//&slirp4netns (mixed)`. The kernel logged `change_profile unprivileged unconfined converted to stacking`: a transition from `unconfined` is stacked with the binary's own attached profile (the distribution's unconfined-flag `rootlesskit`). The S1 profile does enforce (10.2 and 10.5), but **a check for the exact string `<profile> (enforce)` cannot pass for S1** |
| 10.4 | **S1-side canary, first design: failed to catch anything (my error).** File denies on a host path produced no record when the path was bind-mounted, because the bind mount is mediated by a **mount** rule, not by file reads. Adding an `audit deny mount options=(bind,rbind) <path> -> /**,` rule fixed it |
| 10.5 | **S1-side canary, second design: passed.** With the mount deny, `docker run -v /srv/cs-s1-denied:/d` failed at `error mounting ... permission denied` (exit 126) and the kernel logged one `apparmor="DENIED" operation="mount" profile="cs-s1-canary-v1"` record; the control path mounted and read normally. The denial came from **runc running under the S1 profile** |
| 10.6 | **S2 under a confined S1: FAILED.** With `cs-runc` and an S2 profile, both the canary and the control failed with `exec /bin/sh: operation not permitted`. The kernel logged `apparmor="DENIED" operation="exec" info="no new privs" target="cs-canary-v1"` (and once per stacked component, including `runc`). Matching the tool profile's denies to the S1 profile's did **not** change this, so my first hypothesis (a rules-subset test) was wrong |
| 10.7 | **Inference (not separately proven): a confined process cannot change to a different confined profile under `no-new-privileges`.** NNP is mandatory for these containers (ADR-018) and runc sets it before the exec that applies the profile. When the pre-exec label contained only unconfined components (every earlier session), the transition passed. The next result is consistent with this: removing S1 confinement from `runc` removed the failure |
| 10.8 | **Remedy tested once: `/usr/bin/runc Ux,` in the S1 profile.** The S2 canary then passed through Docker: label `cs-canary-v1//&unconfined (enforce)`, denied write `Permission denied`, one `mknod` audit record, the control (`cs-canary-control-v1//&unconfined (enforce)`) allowed the write, no kernel WARN/BUG lines. `docker kill` (forwarder account) and `docker stop -t 4` (creator account, on a container ignoring SIGTERM) both worked with no signal denials |
| 10.9 | **But the S1 mount canary stopped working.** With `runc` exec'd `Ux`, the same denied bind mount **succeeded**, because the process doing the mount is no longer under the S1 profile. A second attempt through a `dockerd`-side bind volume of the denied path also succeeded and left no record. **With the carve-out, this session demonstrated no S1-side denial at all** |
| 10.10 | **Signals.** Because `signal,` was allowed in the S1 profile and the stacked label still contains `rootlesskit`, the tool profiles' existing `peer=rootlesskit` rule matched and no signal denial occurred. A narrower S1 profile, or one without the `rootlesskit` component, would change the peer label (§3 point 5) |

**Against the approved Stage 1 criteria.**

| Criterion | Result |
|---|---|
| Daemon tree reads `(enforce)` | **Not as written:** `(mixed)` stacks (10.3). Enforcement itself was shown (10.2, 10.5) |
| `cs-runc` S2 canary still passes | **Only with the `runc` carve-out** (10.6, 10.8) |
| `docker kill` and `stop` work | Passed, with the carve-out (10.8) |
| An S1-side denial leaves one audit record | **Passed without the carve-out** (10.5); **not demonstrated with it** (10.9) |
| Full revert | Done; see below |

**What this settles.**

- **The mechanism exists** (10.1 to 10.3, 10.5): a lingering user unit can be confined by a root-owned profile through the same transition the S2/S3
  mechanism uses, with no change to ADR-014.
- **It conflicts with S2/S3 under `no-new-privileges`** (10.6, 10.7). The two requirements that each worked alone **cannot be met together with
  the prototype designs**: a confined S1 that includes `runc`, and containers that change to a tool profile at exec under NNP.
- **The carve-out that reconciles them removes the control that was demonstrated** (10.8, 10.9). It leaves `dockerd`, containerd, the shims,
  `rootlesskit` and `slirp4netns` confined and `runc` outside the S1 profile, but this session did **not** show any denial that the remaining
  confined parts would produce. So the carve-out version is **unmeasured as an S1 control**, not a pass.
- **Stage 1 therefore does not give an accepted S1 result.** Q-AA-6 stays "not acceptable" (owner decision), `real` stays denied, and
  ADR-018 is not weakened.

**Verification string.** If this path is pursued, ADR-018's check must accept the **stacked** forms recorded here (`<tool>//&unconfined (enforce)`
for S2, `<s1>//&rootlesskit (mixed)` for S1) as exact, host-measured strings per host, or avoid the stack. A check that accepts "any string containing
`(enforce)`" would be too weak and is not proposed.

**Options that follow (for the owner; none started).**

1. **Stage 2 on the carve-out design:** author a real S1 profile with `runc` carved out, and find a daemon-side denial that holds without runc (for example the
   daemon's own writes outside its data root). Question to answer first: *what does a confined `dockerd` and containerd, with an unconfined runc, still bound?*
   (The honest bound in §3 gets smaller, because runc performs the mounts and the container setup.)
2. **S1-c (VM boundary).** The owner deferred it unless Stage 1 fails. Stage 1 did not cleanly pass, so it is now a live option and the reason for it is recorded here: the
   NNP interaction means a confined S1 and the S2/S3 attach mechanism need a carve-out that weakens what S1 confinement was meant to show.
3. **Look for a way around the NNP check** that does not weaken NNP, for example making the S1 profile and the tool profile the *same stack members*, or applying the
   tool profile before the NNP prctl. Unmeasured and, for the second, outside what runc exposes; I would not assume it exists.

**Not tested.** A real S1 profile; the daemon's own denials with the carve-out; build containers and sidecars; reboot; persistence of the drop-in across daemon
restarts (the revert restarted the daemon, but no confined container was kept across it); any other kernel, AppArmor, systemd or Docker version.

**Cleanup.** `20-s1.conf` removed, `daemon.json` restored (sha256 `9b03171a...6b4`, the original), and `10-acl.conf` and `docker.service` match their
original hashes. The daemon was restarted and is active; `dockerd`, containerd and `rootlesskit` read `rootlesskit (unconfined)` and `slirp4netns`
reads `slirp4netns (unconfined)` again; the socket ACLs are back; the runtime list is `runc` only. All four profiles were unloaded and removed, the
wrapper directory, the `/srv` fixture directories, the backup directory and my `/tmp` scripts were removed, and the test containers and volumes
were removed. Verified: no `cs-` profiles in the kernel list or `/etc/apparmor.d`, no containers or volumes, networks `bridge`, `host`, `none`,
images `busybox`, `hello-world` and `python` present, same boot id. The private key and helper files were deleted after this section was written.
**For you:** remove `claude-spike` and `/etc/sudoers.d/claude-spike`.
