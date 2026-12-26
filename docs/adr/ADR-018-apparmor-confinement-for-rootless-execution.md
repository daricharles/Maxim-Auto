# ADR-018: AppArmor Confinement for Rootless Execution

**Status:** Proposed (design only; nothing in this ADR is implemented or configured; revised 2026-12-21 after review, WP-0)
**Date:** 2026-12-21
**Related:** ADR-014, ADR-017; AGENTS.md "Environment and Container Security"
**Amended 2026-12-26** (attach mechanism selected: see the amendment of that title; S1 remains an unresolved blocker)
**Amended 2026-12-26 (S1-c)** (Q-AA-6 resolved as a compensating control, not as S1 confinement: see the last amendment)

## Context

Rootless Docker isolates the daemon and containers from real root, but it **does not by itself
confine a container with AppArmor**. Observations from the repository:

- `docs/ARCHITECTURE.md` §7.9 already lists "AppArmor is not enforced on rootless containers" as
  an open gate.
- The `docker run` arguments in the execution runtime set `--cap-drop=ALL`,
  `--security-opt no-new-privileges`, `--read-only`, `--ipc=private`, `--network none`, a
  non-root user and resource limits. They set **no** `apparmor=` and no explicit seccomp option.
- `backend/app/services/environment_manager/docker_builder.py` (~line 209) reports, for any
  rootless daemon, "Host Docker daemon runs in rootless mode with seccomp/AppArmor." That
  statement is derived only from the string `rootless` in `docker info` and is **not evidence of
  AppArmor**. It must be corrected (see "Required correction" below).

Whether Docker applies its default `docker-default` profile under rootless depends on host
specifics (AppArmor enabled in the kernel and loaded profile present, Docker's detection,
Ubuntu's `kernel.apparmor_restrict_unprivileged_userns`, who loads the profile) and **has not
been measured on this host or any target host**. This ADR therefore assumes nothing and requires
positive verification.

## Decision

### 1. Principle: fail closed

No execution, no tool build, and no health probe of imported code runs unless AppArmor
confinement for that container is **verified** to be in force with a CyberSentinel-approved
profile. "Rootless", "default", "probably applied" and "profile not reported" are all treated as
**unconfined**. There is no environment variable, setting or operator flag that downgrades this
for system mode. (`development_tcp` developer workflows keep the existing explicit
`allow_unconfined_dev` style exception, shown as a blocking-grade warning in the UI and refused
in `system_unix`.)

### 2. Profiles and ownership

- Profiles are **approved templates stored in the repository** (`execution/policies/apparmor/`,
  versioned), not generated at runtime from tool metadata and not authored by the LLM, the
  tool, or the user.
  - `cybersentinel-tool-vN`: assessment containers (read-only root, no mount, no ptrace of
    others, no raw network sockets, no access to `/proc/sys`, `/sys`, host paths, denied
    `userns_create`-style operations as the AppArmor ABI supports).
  - `cybersentinel-build-vN`: constrained build/probe containers (build-time needs differ:
    write to build context, network per policy).
- Installation and loading is performed by root via a package/installer step and
  `apparmor_parser`, files owned `root:root 0644` under `/etc/apparmor.d/`. The `cybersentinel`
  and `cybersentinel-reaper` accounts cannot modify, replace, or unload them.
- The backend selects a profile **by name from a closed registry** compiled from the template
  manifest. A tool profile, adapter, or LLM output cannot name a profile.
- Profiles are versioned by name suffix and carry a manifest hash (`sha256` of the source) that
  the attestation unit compares to the loaded policy.

### 3. Enforcement verification: what each check proves

Verification is layered; no layer is sufficient alone, and each claim below is limited to what the
check can actually establish.

**3.1 Host attestation (root oneshot, at boot and on demand)**
`cybersentinel-apparmor-attest.service` runs as root and writes a root-owned, world-readable
status file with timestamp and boot id. It establishes **only**:

1. The profile **source files** installed under `/etc/apparmor.d/` hash (`sha256`) to the values in
   the packaged, versioned manifest.
2. The **expected profile name** appears in the kernel's loaded-profile list
   (`/sys/kernel/security/apparmor/profiles`).
3. That entry is reported in **enforce** mode (not `complain`, not `unconfined`).

It does **not** prove that the policy loaded in the kernel is byte-for-byte the installed source:
a source hash matching the manifest shows the *file* is the approved one, not that the kernel
holds a compilation of it. (Where the AppArmor tooling can report a loaded-policy hash or the
parser's compiled output can be compared, that is recorded as an additional signal, and it is
described as such; it is not assumed to exist.) The attestation also does not prove anything about a
running container. Absent, stale (older than the current boot), unparseable, `complain` or
`unconfined` status is **not attested**.

**3.2 Pre-start container check**
The **creation broker** (ADR-017 §2A; the backend no longer has Docker access) runs the create with
`--security-opt apparmor=<approved profile>`, **inspects** the container, and requires `HostConfig.SecurityOpt` and `AppArmorProfile` to equal exactly the approved
name, before `docker start`. A mismatch removes the container (by full ID, owned by the ADR-017
intent) and fails the execution before any tool code ran. This proves what the daemon was **asked**
to do, not what the kernel enforces.

> **Superseded for rootless hosts of the measured class (Amendment 2026-12-26):** the `AppArmorProfile`/`SecurityOpt` equality check
> cannot work there, because Docker never records the profile. The check becomes the four-part verification in that amendment.

**3.3 In-container canary: required evidence**
A write that fails with `EACCES` is **not** evidence of AppArmor enforcement: ordinary Unix
permissions, a read-only filesystem, a missing capability or `no-new-privileges` produce the same
error. The canary therefore establishes **all** of the following, and any gap is a failure:

1. **Attachment:** `/proc/self/attr/current` reports exactly the expected profile name and
   `(enforce)`. This is read by the canary process itself, and again for the entrypoint process
   (profiles transition at exec; the canary is run through the same exec path as the tool).
2. **Mode:** the reported mode is `enforce`, never `complain` or `unconfined`.
3. **Control (the operation is otherwise permitted):** the same operation is first shown to
   **succeed** in an identical container started under a canary-only *permissive-by-AppArmor*
   test profile that differs from the real one only by the test rule, or, where that is impractical,
   it is shown that Unix mode bits, ownership, mount flags and capabilities would allow it (e.g.
   a path writable by the container UID on a writable mount that the profile, and only the
   profile, denies). Without this control the result is inconclusive and treated as failure.
4. **Denial evidence:** the operation fails **and** a corresponding AppArmor audit record
   (`apparmor="DENIED"`, `profile=<expected>`, the tested operation and path) is found by the
   root-owned denial collector (§8) within a bounded wait. Identification is by profile name and
   canary token, never by message text alone.
5. **Negative count:** exactly the expected number of denials for the canary token; extra or
   missing records fail the canary.

> **Amendment 2026-12-26:** on rootless hosts of the measured class, part 4's absence of a record is not proof of absence of a denial
> (the audit log is ratelimited); see the last amendment for the retry rule.

The tool command is not released (entrypoint gated) until all five hold. Any failure stops the
execution, records `confinement_unverified`, and is a block, not a warning.

**3.4 Qualification, not a runtime proof**
"Positive and negative enforcement tests pass" (§10) is a **qualification** result established once
per (kernel, AppArmor, Docker/containerd/runc, profile version) on the disposable host. At runtime
the checks in 3.1 to 3.3 are *gates*, not a proof of kernel policy contents.

### 3A. Separate security surfaces and separate qualification results

Each surface is qualified and reported **separately**. A pass on one is never evidence for another.

| Surface | What is confined | Qualification record |
|---|---|---|
| S1 Rootless daemon and supporting processes | `dockerd`, containerd, runc invocations, `rootlesskit`, `newuidmap`/`newgidmap`, slirp/pasta, the forwarder and any helper in the service account's user namespace | AppArmor state of **each** process (`/proc/<pid>/attr/current`), the host's rootless/user-namespace restriction policy (Q-AA-2), any profile for rootlesskit, and the explicit result "not confined" where that is the case |
| S2 Assessment containers | tool containers | profile `cybersentinel-tool-vN`, canary evidence of §3.3 |
| S3 Build/probe containers | `cs-env-probe-*`, build steps | profile `cybersentinel-build-vN`, canary, and the BuildKit result of §7 |
| S4 Egress and other sidecars | egress proxy, temporal sidecar | its own named profile and its own canary |

The attestation file and the execution record carry one result **per surface**. A daemon (S1) that is
unconfined does not block S2 by itself, but is reported prominently and recorded as a risk; whether
an unconfined S1 is acceptable for system mode is a **WP-0/WP-7 decision (Q-AA-6)**, defaulting to
**not acceptable** until the disposable-host measurement says what is achievable.

### 4. Unavailable or `unconfined`

| Condition | Result |
|---|---|
| AppArmor disabled or not mounted | `confinement_unavailable`; all executions and builds refused; UI states "AppArmor unavailable". |
| Profile not loaded / not enforce | Refused. |
| `docker inspect` shows `unconfined` or empty profile | Container removed, execution refused. |
| Canary evidence incomplete (§3.3 items 1 to 5) | Refused; treated as a possible profile defect, flagged for review. A bare `EACCES` is never accepted. |
| Attestation stale or older than boot | Refused until re-attested. |

A tool that cannot run under the profile is **unsupported** (AGENTS.md: "mark it unsupported
rather than weakening the host's security"). There is no per-tool relaxation by the user.

### 5. Compatibility to be proven on a disposable host (not assumed)

Q-AA-1. How rootless Docker (containerd/runc as a child of `dockerd-rootless.sh` inside the
service account's user namespace) applies `apparmor=<name>`; whether runc running unprivileged
can call `aa_change_onexec` under an unprivileged user namespace on the target kernel.
Q-AA-2. Whether `kernel.apparmor_restrict_unprivileged_userns` (Ubuntu 24.04+) forces a
profile for the rootless daemon itself (`rootlesskit`/`newuidmap` profiles) and whether
that profile exists and is enforcing; this concerns the **daemon**, a separate surface from
container confinement, and must be covered separately.
Q-AA-3. Whether profiles attach by the path of the executable inside the container (they do for
path-based profiles) and what the container's attach point is for our images.
Q-AA-4. Interaction of the `no-new-privileges` flag with `aa_change_onexec` transitions.
Q-AA-5. BuildKit worker confinement. Container `--security-opt` is **not** assumed to apply to it. Whether the worker's own AppArmor setting, or building inside a constrained container, is feasible is open per supported build path; each path is tested (§7), assigned to WP-7.
Q-AA-6. Whether an unconfined or partially confined rootless daemon (surface S1) is acceptable for system mode. Default: no. WP-0 records the default; WP-7 provides the measurement.
  > **Resolved 2026-12-26 by the S1-c amendment:** acceptable only inside a verified VM boundary (c1a) or, for lab use, an operator-attested disposable host (c0); otherwise not acceptable.

Each is a test in the disposable-host work package; none is resolved here.

### 6. Interaction with other controls (defence in depth, none substitutes)

- **seccomp:** Docker's default seccomp profile is applied unless disabled; we additionally
  record it in the attestation and refuse `seccomp=unconfined`. A tighter custom seccomp
  profile may follow but is out of scope.
- **Capabilities:** `--cap-drop=ALL` stays; AppArmor `deny capability` rules redundantly deny.
- **Read-only rootfs and tmpfs:** unchanged; profile denies writes outside the tmpfs/work
  directory.
- **Namespaces:** the container's own namespaces are unchanged (private IPC, no host PID/net);
  the profile denies mount and `userns` creation where supported.
- **User namespace of the daemon:** rootless puts container "root" in a subordinate-ID
  mapping; AppArmor confines what that process can do to the **daemon's** user namespace
  resources too. Neither replaces the other.

### 7. Imported tools, their build processes, and the BuildKit gate

Coverage is required at three points: (1) **build/probe** containers use `cybersentinel-build-vN`
(S3), (2) **assessment** containers use `cybersentinel-tool-vN` (S2), (3) **sidecars** use their own
named profile (S4). The repository analyzer never executes untrusted code on the host.

**Do not assume that container `--security-opt` confines BuildKit.** `docker build` executes
`RUN` steps in BuildKit workers whose confinement is configured on the worker (or not at all);
`--security-opt` on the client or on a normal container says nothing about it. Each supported build
path is therefore **tested individually** (roadmap WP-7): the classic builder, BuildKit with the
daemon-embedded worker, and any supported "build inside a confined container" arrangement. For
each, the qualification must show the step process's profile (`/proc/<pid>/attr/current` from
inside a `RUN`), enforcement of the canary evidence in §3.3, and the process-level ownership of
the worker. **If build confinement cannot be demonstrated for a path, that path is refused in
system mode**; builds of imported tools are refused entirely if no path qualifies. Building does not
get an exception because it "only builds".

### 8. Logging and denial diagnostics

- AppArmor denials arrive as `audit`/`kern` messages (`apparmor="DENIED"`) readable by root
  and `adm`/journal groups. The service account has neither. A root-owned collector (part of
  the attestation unit) copies **only** denial records whose `profile=` is one of ours into
  `/var/log/cybersentinel/apparmor-denials.jsonl` (readable by the backend, rotated), with
  redaction of path arguments beyond a prefix allow-list.
- The backend correlates by container ID / PID namespace start time and adds a bounded summary
  to the execution's audit trail. Denials never silently alter results, and a denial on the
  canary path is a defect signal, not a finding about the target.
- Operators diagnose with `aa-status` and the denial log; profile edits are never done on the
  live host by editing in place.

### 9. Profile updates and versioning

- A change creates `...-v(N+1)`. The attestation manifest lists accepted versions; the
  backend's closed registry lists the active version. Running executions keep the profile
  version they started with and record it in the report's environment metadata.
- Rollout: install new profile (enforce) → attest → deploy backend that selects it → retire
  old after no execution references it. Rollback is selecting the previous accepted version.
- Profiles are tested before approval with the actual rootless runtime (below); changes need
  the positive and negative test sets to pass.

### 10. Testing against the real runtime

Required on a disposable Linux host/VM running the target kernel, the rootless daemon under the
dedicated `cybersentinel-runtime` account (ADR-014 Amendment 2) and the real runc, never on the developer's primary rootful Docker. Results are recorded
**per surface** (S1 to S4, §3A):

1. Positive: tool container starts, full canary evidence (§3.3 items 1 to 5) passes, mock scanner completes (S2); the same for the probe/build container (S3) and each sidecar (S4).
2. Negative: profile absent, in complain mode, `unconfined` requested, stale attestation, profile name mismatch in inspect: each refused.
3. **Denial-evidence tests:** for each deny test (ptrace, mount, `/proc/sys` write, host path read, raw socket, userns creation) show the **control** (the operation is otherwise permitted) and the **AppArmor audit record naming the expected profile and operation**. A test that only observes `EACCES` is a failed test.
4. **Daemon surface (S1):** record the AppArmor state of each daemon/helper process and the user-namespace restriction policy; the result may legitimately be "not confined".
5. **Build confinement per supported build path** (§7), including the profile of the process running a `RUN` step.
6. Denial logging path reaches the audit trail without secrets.
7. Drift: the installed source hash differs from the manifest (detected); the kernel-loaded profile missing or in complain mode (detected). The attestation's documented limits (§3.1) are asserted by a test that confirms it does not claim byte-identity of the kernel policy.

Unit tests (mocked `docker inspect`, attestation file parsing) can be written without Docker and
run through `scripts/run_tests.sh` with `CYBERSENTINEL_TEST_NO_DOCKER=1`.

## Required correction (recorded, not performed)

`docker_builder.py` (~line 209) must stop asserting "seccomp/AppArmor" for rootless. Required
wording and behaviour when the correction is implemented: report only the facts observed
(`rootless` in security options; AppArmor/seccomp status taken from `docker info` and the
ADR-018 attestation), and report `AppArmor: not verified` unless the attestation proves
otherwise. The `ROOTLESS_DOCKER` isolation mode must not be treated as a confinement guarantee
by callers. No application code was changed by this ADR.

## Consequences

- System-mode executions depend on a root-installed policy set the project must package and
  version, and on a host where AppArmor is available; hosts without it are unsupported.
- Extra start-up latency (create, inspect, canary) per execution.
- Profile maintenance burden; profiles must track image layouts.
- Build confinement may be the hardest part; the fallback is to refuse system-mode builds.

## Alternatives rejected

- **Assume rootless implies confinement.** Unproven and contradicted by the open gate.
- **Generate profiles per tool at runtime (or by LLM).** Policy authority must be fixed
  and reviewed, not tool-derived.
- **Let the `cybersentinel` account load profiles.** Loading needs `CAP_MAC_ADMIN`; delegating
  it would defeat the purpose.
- **Warn-only mode.** Violates fail-closed.
- **SELinux or other LSM.** Not the platform target; may be a future ADR.

## Amendment (2026-12-21, consistency only)

Following the Q-12 decision (separate daemon-owner account and creation broker, ADR-014 Amendment 2 and
ADR-017 §2A): the create-inspect-canary gate of §3.2 and §3.3 is performed by the **creation broker**, which
refuses to start (and tells the reaper to clean up) when any check fails; the broker does **not** remove
objects, removal remains the reaper's. Surface S1 (the rootless daemon and its helpers) now belongs to the
`cybersentinel-runtime` account and is qualified separately. Nothing else in this ADR changes.

## Amendment (2026-12-25, WP-0S results; documentation only)

Evidence: `docs/HOST_SPIKE_REPORT.md` and `docs/adr/DRAFT-WP0S-amendments.md` (Amendment 1). One disposable VM:
Ubuntu 26.04.1, kernel 7.0.0-48-generic, Docker 29.10.2 (containerd image store), rootlesskit 3.4.0+dev,
`kernel.apparmor_restrict_unprivileged_userns=1`. Per §3.4, this qualifies nothing beyond that tuple.

**Measured: the rootless daemon silently ignores `--security-opt apparmor=`.**
- A root-owned profile (`enforce`, with a deny rule) loaded with `apparmor_parser -r` and appeared as
  `(enforce)` in `/sys/kernel/security/apparmor/profiles`.
- A rootless container started with `apparmor=<that profile>`: `docker run` accepted it with no error;
  `docker inspect` `AppArmorProfile` was empty; `/proc/1/attr/current` and `/proc/self/attr/current` inside
  reported `runc (unconfined)`; the write the profile denies **succeeded** (and also succeeded in an unconfined
  control); no `apparmor="DENIED"` record existed for the profile.
- The stock `docker-default` profile behaved identically. A **nonexistent** profile name also started
  normally. The daemon never attaches a profile and never reports that it did not.
- Surface S1: `rootlesskit` and `slirp4netns` run under profiles of the same names in `(unconfined)` mode;
  `dockerd` and `containerd` inherit `rootlesskit (unconfined)`. These are the distribution's userns-permitting
  profiles and confine nothing.

**Consequences under the existing text.**
- §3.2's pre-start inspection (`AppArmorProfile` must equal the approved name) **works as designed**: it would
  deny every execution on this host. The fail-closed gate is validated. The assumption behind §2, that the
  daemon can be told to apply an approved profile, is **not** met on this host.
- §3A: S1, S2 and S3 are recorded as **unconfined (measured)** on this host. Q-AA-6 keeps its default:
  an unconfined S1 is **not acceptable** for system mode.
- §4: add the row "rootless daemon cannot attach an approved profile": `confinement_unavailable`; all executions
  and builds refused. There is no downgrade path.

**Decision (owner, 2026-12-25): path (a).** ADR-018 stays fail closed. Seccomp, dropped capabilities,
no-new-privileges and a non-root user are **not** substitutes and must not be offered as a fallback. Finding a
mechanism that attaches an approved profile to a rootless container is a **research item**. **No real-execution
build may rely on container confinement until a candidate mechanism passes the §3.3 canary** (attachment, mode,
control, denial evidence, negative count) on the disposable host. Until then `real` is unsupported on a rootless
daemon of this class.

**Research candidates, not measured, not recommended.** Any other mechanism that attaches a profile to the
container's processes (for example an in-container `aa_change_onexec` through a reviewed entrypoint, or a
different runtime configuration). Each would move where confinement is enforced and needs its own revision of
this ADR and its own canary before it is trusted. The execution controls manifest is unchanged: every
required-control flag stays `False`.

## Amendment (2026-12-26, attach mechanism selected; documentation only)

Evidence: `docs/adr/RESEARCH-AppArmor-rootless-attach.md` §8 to §11 (Phases 0 to 3, four VM sessions on one host: Ubuntu 26.04.1,
kernel 7.0.0-48-generic, Docker 29.10.2 with API 1.57, runc 1.5.3, rootlesskit 3.4.0+dev, `kernel.apparmor_restrict_unprivileged_userns=1`).
As §3.4 says, this qualifies that tuple and nothing else. Nothing is implemented; every required-control flag stays `False`; `real` stays denied.

**Root cause (measured).** Inside the rootless daemon's user and mount namespaces, reading `/sys/kernel/security/apparmor/profiles`
fails with `Permission denied`. Docker's detection therefore reports AppArmor as unsupported and never hands a profile to runc. runc
itself works: an unknown profile name fails with a clear error. The kernel permits the exec-time transition from inside a rootless
container with all capabilities dropped and `no-new-privileges` set.

**Decision: attach mechanism C-2 (selected for S2 and S3).** A registered OCI runtime wrapper, `cs-runc`, applies the approved profile.
The in-container shim (C-3) is **not needed** and is not adopted.

1. **Wrapper behaviour.** For `create` and `run` it reads the bundle's `config.json`, requires the annotation
   `io.cybersentinel.apparmor-profile`, requires its value to match `^cs-[a-z0-9][a-z0-9-]{0,62}$` (the final naming of the closed
   registry replaces the prototype prefix; the wrapper accepts only names in a root-owned list), **overwrites**
   `process.apparmorProfile` with it (anything already set is discarded), writes the spec atomically, and executes the real runc. Every
   other subcommand passes through untouched. A missing or malformed annotation is **refused** (exit 125) before runc runs. An unloaded
   profile is refused by runc itself, because the wrapper cannot read the policy list from the daemon's namespace.
2. **Refusals are reported.** On refusal the wrapper must also write a JSON error to runc's `--log` file (runc's own format), so the broker
   gets a reason instead of the opaque `unable to retrieve OCI runtime error` the prototype produced. Required before the wrapper is accepted.
3. **Integrity (adds to §3.1).** The wrapper and its directory are `root:root`, not writable by the daemon user or any service account; the wrapper's
   `sha256`, its path in the daemon's `runtimes` entry, the closed profile-name list and the `daemon.json` runtime entry are part of the
   attested set. A change to any of them is **not attested** and blocks execution. Registering the runtime is a host-installation
   step by root; the backend, broker and reaper never edit `daemon.json`.
4. **Broker obligations (ADR-017 §2A).** The creation broker sets the annotation from the closed registry and uses `--runtime cs-runc`
   for **assessment (S2), build/probe (S3) and sidecar (S4)** containers. A creation without both is refused by the broker's own
   validation and is a canary failure if it reaches a container. The annotation value is never taken from a tool, adapter, image label or LLM.
5. **Existing containers are unaffected** by registering the runtime; a container that does not select it still runs unconfined, which is
   why point 4 and the canary are mandatory.

**Verification replaces §3.2's equality check.** On this class of host `docker inspect` shows `AppArmorProfile` empty and no profile in
`SecurityOpt` even for a correctly confined container. The pre-start and run-time check is now **all of**:

1. **Runtime:** `HostConfig.Runtime` equals `cs-runc`.
2. **Annotation:** `HostConfig.Annotations` carries exactly the approved name.
3. **Host-side label:** after start, the broker reads `/proc/<init pid>/attr/current` and requires exactly `<profile> (enforce)`. (The file was readable
   by every host account tried, including the backend and reaper accounts, so no extra privilege is needed.)
4. **The §3.3 canary,** unchanged in its five parts.

A mismatch at any step removes nothing itself (the reaper removes, per ADR-017) and refuses the execution before the tool runs.
A passing host-side read does not replace the canary, and the canary does not replace the read.

**Audit ratelimiting (adds to §3.3 part 4 and §8).** The kernel ratelimits `audit` records (`kernel.printk_ratelimit`, burst 10 on the
test host); in testing an unrelated burst removed the canary's own record while the kernel correctly denied the write. Therefore:
- "No record" is **not** "no denial". If the single expected record is missing, the canary waits a quiet interval (greater than the
  ratelimit window; 7 s was sufficient on the test host) and **re-runs the canary with a new token**, up to a bounded number of attempts,
  then fails.
- The collector (§8) must state that it is lossy. Enforcement never depends on the log; the denial itself is the kernel's decision.

**Tool-profile requirements (adds to §2).**
- Rules whose denial must be observable are written **`audit deny`**. A plain `deny` is quiet by default and produces no record, so the
  canary cannot be shown and the collector sees nothing.
- A confining profile must **allow signal receipt from the daemon and runc peers**: `signal (receive) peer=rootlesskit,` and
  `signal (receive) peer=runc,` on the test host. Without them `docker kill`, `docker stop` and the reaper's removal fail, and emergency stop breaks.
  The exact peer labels are host-specific: the qualification **canaries kill and stop through the real daemon, the forwarder account and the
  creator account on each host**, and does not assume the labels. Whether both rules are strictly needed is unproven; both are required until shown otherwise.
- The three `runc`-peer denials seen with only the `rootlesskit` rule show the rules are needed in combination for the stop path as tested.

**S1 remains an unresolved blocker.** The rootless daemon, containerd, rootlesskit and the helpers are **still unconfined** on the
measured host, and this amendment does not change that. Q-AA-6 keeps its default: an unconfined S1 is **not acceptable** for system mode.
Candidate S1 mechanisms (S1-a and S1-b in the research plan) are unmeasured. C-2 confines **tools and builds**, not the daemon. Until S1 has an
accepted, measured answer **`real` remains unsupported**, the qualification of any first real tool stays on hold, and nothing in this
amendment may be cited as an S1 result. ADR-018 is not weakened.

**Not tested (so not claimed).** A reboot with the runtime registered; profile integrity per §3.1; the output-write and socket paths
under a real tool profile; concurrent executions; build containers (S3) and sidecars (S4) under the wrapper; other Docker, containerd or
runc versions; and S1.

## Amendment (2026-12-26, S1-c: compensating control for Q-AA-6; documentation only)

Evidence and review record: `docs/adr/DRAFT-S1-daemon-confinement.md` (§10, Stage 1), `docs/adr/DRAFT-S1c-vm-boundary.md`,
`docs/adr/DRAFT-S1c-ADR-revision-notes.md`. Nothing here is implemented. No VM technology was installed or tried on any host: every statement
about a hypervisor below is an **unverified design hypothesis**, and the checks of 4 are **required** before any of it may be relied on. No required-control
flag changes; `real` stays denied; `MockExecutionAdapter` stays.

**Why.** Stage 1 of the S1 research showed that a confined rootless daemon and the `cs-runc` attach mechanism cannot both be kept under
`no-new-privileges` without exec'ing `runc` unconfined, and that carve-out removed the only S1 denial that had been demonstrated. No accepted, measured S1
confinement exists. The Stage 1 profile and the `runc Ux` carve-out are **shelved research**, not a mechanism.

**Owner decisions (2026-12-26).** Q-AA-6 is resolved as a **compensating control** through a VM boundary (S1-c); an explicit revision of this ADR is required and
fail-closed defaults are not weakened; the lab-only shape c0 is acceptable only as an operator-attested profile with its limit stated here; Linux-only `real` is
acceptable and macOS and Windows are unsupported for `real`; the hypervisor spike is deferred and may be scoped later only on a host with real virtualization
support.

### 1. Resolution of Q-AA-6

An **unconfined S1 is acceptable for system mode only inside** one of:

- **c1a (or c1b): a verified VM boundary** (4), or
- **c0: an operator-attested disposable host, for lab use only** (5).

In every other configuration an unconfined S1 remains **not acceptable**, `real` is unsupported, and `confinement_unavailable` applies (§4 of the Decision).
**S1 itself stays unconfined and is recorded as such** in the qualification record and the attestation file. This amendment does not claim S1 is confined.
S2 and S3 attach (`cs-runc`, the four-part verification, audited denies, signal rules) **stands unchanged** and is required inside the guest, or on the attested
host in the c0 case.

### 2. Fail-closed is not weakened

This amendment adds a second requirement and removes none. An absent, stale, unparseable, mismatching or unverifiable boundary attestation is **not attested**
and `real` is refused. There is **no downgrade** from c1a to c0, from c0 to no boundary, or from either to a seccomp-only or capability-only substitute. A failure
of any check stops the execution before tool code runs and records `confinement_unverified`; it is a block, not a warning. A policy-evaluation failure defaults
to deny.

### 3. New surface S0 and a host-boundary class

Surface **S0, the VM boundary**, is added to §3A: the hypervisor process, its dedicated unprivileged account, its virtual devices and channel, its host-side
network device and firewall rules, and its disk overlay. Its qualification record is the checks in 4, the AppArmor state of the VMM process under the ordinary
§3.3 canary, and an explicit statement of what is **not** claimed (a hypervisor or host-kernel escape).

The attestation file and every execution record carry a **host-boundary class**:

| Class | Meaning | `real` allowed? |
|---|---|---|
| `vm_boundary_verified` | c1a or c1b: every check in 4 passes for this execution | Yes, if every other control passes |
| `operator_attested_lab` | c0: the record in 5 is valid; the boundary is **not verified by software** | Only for an engagement carrying the **lab flag** (5), and every report and the UI show the class |
| `none` (default) | no boundary | **No** |

An unknown value, or a class that cannot be recomputed at the fence, is `none`.

### 4. c1a verification (the S1 control)

All checks are **host-side**, performed by the creation broker and re-verified at the fence and by the reaper where noted. A compromised guest can lie about
itself, so **no guest-side result is evidence of host safety**. Each item is an unverified design until a spike runs it.

1. **Configuration attestation.** The VMM configuration is built from a fixed template, hashed, and the hash is a frozen, signed field of the final launch
   specification. The host re-reads the running VMM's configuration and requires equality. The template contains **no** shared host directory, **no**
   host-device passthrough, **no** host-network bridge, exactly one approved virtual network device attached to a host-owned device, and exactly the approved guest
   channel. Any extra device fails closed.
2. **Guest image.** Its digest equals the pinned digest before boot. Each execution starts from a fresh overlay (c1b) or a verified revert (c1a).
3. **Isolation canaries** (replacing "denial evidence" and "negative count" for S1). Before any tool code, the host has the guest agent attempt: host loopback,
   host management addresses, the cloud-metadata address, other VMs and an unapproved destination. Each must fail **and** the host-side firewall counters for the
   VM's device show exactly the expected drops. Counters are used rather than audit records because the kernel audit log is ratelimited and lost a canary record
   in testing (research plan §10).
4. **Resource canaries.** Memory, CPU and disk limits are VMM properties; the host observes them hold.
5. **Kill canary.** Destroying the VM leaves no VMM process, device, overlay or firewall chain for the execution, verified by the reaper.
6. **Channel canary.** The guest agent can invoke only approved verbs; malformed and oversized messages are refused.
7. **S0 confinement.** The VMM process runs under a root-owned AppArmor profile and a dedicated account, qualified by the §3.3 canary on the host.
8. **Guest-side S2/S3 canaries still run** before tool start and are recorded, but are never used as evidence of host safety.

**Residual risk, recorded:** a hypervisor or host-kernel escape is **not** excluded. The hypervisor, its helpers and the host kernel must be kept patched, and the
qualification record names their versions.

### 5. c0: the operator-attested lab/runner profile, and its limit

**The limit:** *software running inside a host cannot verify that the host is a VM boundary or that it holds no real data. Class `operator_attested_lab` records an
operator's assertion. It is not a verified control and does not satisfy the checks in 4.*

- A root-owned, read-only **host-class record** under `/etc/cybersentinel/` is written by an operator-run step with an audit event. It contains the assertion text
  ("this host is disposable, holds no real data, and has no route to production or management networks"), the operator identity, the date, an **expiry of at most
  90 days**, and a **binding to the machine identity** so a copy on another host is invalid.
- It is checked at startup, at claim and at the fence. **Missing, expired, malformed or machine-mismatched means class `none`.**
- **Wording is fixed:** every report, audit record and UI element shows `host_boundary: operator_attested_lab (unverified)`. It is never rendered as "isolated",
  "verified" or "secure".
- **Lab flag (decided):** a c0 host may run **only engagements that carry an owner-set lab flag**. The flag is a field of the engagement, set by the engagement owner;
  it is not inferred and cannot be set by a tool, adapter or LLM. (The field does not exist yet; adding it needs a later migration, which this amendment does not
  make.)
- **Targets (decided):** which targets an engagement may touch stays entirely with the **engagement policy engine**. The lab flag gates the engagement, not the
  scope; the host class never changes a scope decision.
- **Every other control still applies:** S2/S3 attach and canaries, the egress backstop and proxy, the reaper, the broker, the keys and the `real` gating.

### 6. Platforms

`real` is **Linux-only**. On macOS and Windows `real` is **unsupported**: the readiness projection returns a non-ready result with the stable reason
`platform_unsupported`, the UI says so, and there is no fallback. Simulation is unaffected on every platform.

### 7. Not decided here

The hypervisor and whether c1a is long-lived or per-run (**the spike is deferred**; it may be scoped later only on a host with real KVM or equivalent virtualization
support, and a nested lab VM may not qualify); the guest image build and supply chain; TPM and measured boot; and the VMM account's `/dev/kvm` privilege. All are
unverified.

## Implementation status

Not implemented. No profile exists, no host configuration was touched, and application code
still uses no `apparmor=` option. See roadmap WP-6 and WP-7.
