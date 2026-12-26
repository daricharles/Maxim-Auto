# DRAFT: S1-c revision notes for ADR-018 and ADR-020

**Status:** Draft record. **Documentation only.** On 2026-12-26 the owner approved applying §1 and §2 as dated amendments; they were applied as such to ADR-018 and
ADR-020 (the amendments are authoritative where they differ from this draft). Decisions in §4 are recorded there.
No code, migration, control flag or `MockExecutionAdapter` change. **`real` stays denied** until the controls this text defines exist and are
qualified; every required-control flag stays `False`.

**Owner decisions this draft records (2026-12-26, on `DRAFT-S1c-vm-boundary.md` §8):**

1. **Q-AA-6:** a **compensating control via S1-c**; an explicit ADR-018 revision is required; fail-closed defaults are **not** weakened.
2. **c0** is acceptable **only** as an explicitly operator-attested lab/runner profile, with its limit stated in the ADR.
3. **c1a:** Linux-only `real` is acceptable; **macOS and Windows are unsupported** for `real`.
4. **Hypervisor spike:** not yet; scoping is deferred, and only on a host with real KVM/virtualization support.
5. This draft and `DRAFT-S1c-backlog-specs.md` are the follow-on documentation.

**Evidence tags.** **[Measured]** = observed on `wp0s-lab` in earlier sessions. **[Recorded]** = stated in a project ADR or memo.
**[Unverified]** = a design hypothesis about virtualization, nothing installed or tried. **[Proposed]** = text or a rule this draft suggests; the owner has
not decided it. Items marked **[Owner decision needed]** are listed again in §4.

---

## 1. Proposed ADR-018 revision: "Amendment (S1-c compensating control for Q-AA-6)"

*(Proposed to be appended after the 2026-12-26 attach-mechanism amendment. The existing text is not edited, apart from the one-line pointers in §1.7.)*

### 1.1 What is decided and what is not

- **Q-AA-6 is resolved as follows [Proposed wording of the owner's decision]:** an **unconfined S1 is acceptable for system mode only inside a verified
  VM boundary** (shape c1a), or, for a **lab/runner profile only**, inside an **operator-attested disposable host** (shape c0, §1.4). In every other
  configuration an unconfined S1 remains **not acceptable**, `real` is unsupported, and `confinement_unavailable` applies (§4 row of the original ADR).
- **S1 itself stays unconfined and is recorded as such** in the qualification record and the attestation file. Nothing in this amendment claims S1 is
  confined, and the Stage 1 profile and `runc Ux` carve-out (research memo) remain shelved research, not a mechanism.
- **S2 and S3 attach (`cs-runc`, the four-part verification, audited denies, signal rules) stands unchanged** and is still required inside the guest.
- **The fail-closed principle of §1 is not weakened.** This amendment adds a second requirement; it removes none. Specifically:
  - an absent, stale, unparseable, mismatching or unverifiable boundary attestation is **not attested**, and `real` is refused;
  - there is **no downgrade** from c1a to c0, from c0 to "no boundary", or from either to a seccomp-only or capability-only substitute;
  - a failure of any check below stops the execution before tool code runs and records `confinement_unverified`; it is a block, not a warning;
  - a policy-evaluation failure defaults to deny.

### 1.2 New surface S0 and a new host-class field

Add to §3A:

| Surface | What is confined or bounded | Qualification record |
|---|---|---|
| **S0 VM boundary** | The hypervisor process, its dedicated unprivileged account, its virtual devices and channel, its host-side network device and firewall rules, its disk overlay | The §1.3 checks and the host-side canaries; the AppArmor state of the VMM process under the ordinary §3.3 canary; the explicit result of what is **not** claimed (hypervisor escape) |

The attestation file and the execution record carry a **host-boundary class**, one of:

| Class | Meaning | `real` allowed? |
|---|---|---|
| `vm_boundary_verified` | c1a (or c1b): §1.3 checks all pass for this execution | Yes, if every other control passes |
| `operator_attested_lab` | c0: §1.4 record present and valid; **boundary not verified by software** | **Only** for engagements that carry the lab flag **[Owner decision needed]**, and every report and the UI show the class |
| `none` (default) | no boundary | **No** |

An unknown class value, or a class that cannot be recomputed at the fence, is `none`.

### 1.3 c1a verification (replaces S1 AppArmor confinement as the S1 control)

All checks are **host-side**, run by the creation broker and re-verified at the fence and the reaper where noted. A compromised guest is assumed able to
lie about itself, so **no guest-side result is evidence of host safety**. Each item is a design **[Unverified]** until a spike runs it.

1. **Configuration attestation.** The VMM configuration is built from a fixed template, hashed, and its hash is a frozen, signed field of the final launch
   specification. The host re-reads the running VMM's actual configuration and requires equality. The template contains **no** shared host directory, **no**
   host-device passthrough, **no** host-network bridge, exactly one approved virtual network device attached to a host-owned device, and exactly the
   approved guest channel. Any extra device fails closed.
2. **Guest image.** The image digest equals the pinned digest before boot; each execution starts from a fresh overlay (c1b) or a verified revert (c1a).
3. **Isolation canaries (replace "denial evidence" and "negative count" for S1).** Before any tool code, the host has the guest agent attempt: host
   loopback, host management addresses, the cloud-metadata address, other VMs, and an unapproved destination. Each must fail **and** the host-side firewall
   counters for the VM's device must show exactly the expected drops. Counters are used instead of kernel audit records because the audit log is
   ratelimited and lost a canary record in testing **[Measured]**.
4. **Resource canaries.** Guest memory, CPU and disk limits are VMM properties; the host observes them hold.
5. **Kill canary.** Destroying the VM leaves no VMM process, device, overlay or firewall chain for the execution, verified by the reaper.
6. **Channel canary.** The guest agent can invoke only approved verbs; malformed or oversized messages are refused.
7. **S0 confinement.** The VMM process runs under a root-owned AppArmor profile and a dedicated account, qualified by the existing §3.3 canary on the host
   (a normal host process; this is **[Unverified]** on a real target host).
8. **Guest-side S2/S3 canaries still run** before tool start and are recorded, but are never used as evidence of host safety.

Residual risk, to be written into the ADR: a hypervisor or host-kernel escape is **not** excluded. The hypervisor, its helpers and the host kernel must be
kept patched, and the qualification record names the versions.

### 1.4 c0: the operator-attested lab/runner profile, and its limit

**The limit, to be stated in the ADR in these words:** *software running inside a host cannot verify that the host is a VM boundary or that it holds no real
data. Class `operator_attested_lab` records an operator's assertion; it is not a verified control and does not satisfy the §1.3 checks.*

Proposed requirements **[Proposed; Owner decision needed on the lab flag and on expiry]**:

- A root-owned, read-only **host-class record** under `/etc/cybersentinel/`, written by an operator-run step with an audit event, containing: the assertion
  text ("this host is disposable, holds no real data, and has no route to production or management networks"), the operator identity, a date, an
  **expiry** (short; I suggest at most 90 days), and a hash of the machine identity so that copying the file to another host invalidates it.
- Checked at startup, at claim and at the fence. **Missing, expired, malformed, or machine-mismatched means class `none`.**
- Every report, the audit trail and the UI carry `host_boundary: operator_attested_lab (unverified)`. It is never rendered as "isolated" or "verified".
- Real executions on a c0 host use only engagements carrying a **lab flag** set by the engagement owner **[Owner decision needed]**, so that an attested
  lab host cannot be used for engagements the owner did not mean to run there. The engagement policy engine, not the host class, still decides scope.
- **Every other control still applies:** S2/S3 attach and canaries, egress backstop and proxy, reaper, broker, keys, and the unchanged `real` gating. c0
  removes nothing else.

### 1.5 Platforms

`real` is **Linux-only** [owner decision 3]. On macOS and Windows hosts `real` is **unsupported**: the readiness gate returns a non-ready result with a
documented reason, the UI says so, and no fallback exists. Simulation is unaffected on every platform.

### 1.6 What is explicitly not decided here

- **Hypervisor choice** and whether c1a uses a long-lived VM or c1b per-run VMs: deferred (owner decision 4); no spike is scoped.
- **Guest image build and supply chain**, TPM and measured boot, and the VMM account's `/dev/kvm` privilege: [Unverified], for the future spike and an ADR.
- Whether c0 may ever target anything other than lab/local targets: not decided here.

### 1.7 One-line pointers proposed for the existing ADR-018 text

- §3A (end of the S1 row): "*Compensating control via a VM boundary: see the S1-c amendment.*"
- Q-AA-6 (§ Open questions): "*Resolved by the S1-c amendment: acceptable only inside the verified boundary (c1a) or the operator-attested lab profile (c0).*"
- Header status: "*Amended 2026-12-26 (S1-c, proposed)*" only when and if the owner approves applying this draft.

---

## 2. Proposed ADR-020 notes: "§20 Amendment (S1-c runtime and controls)"

### 2.1 Controls manifest (§9)

Add one row; it is **`False`** and stays so until §1.3 exists and is qualified:

| Control | Requirement | Live fact |
|---|---|---|
| `C-VMBOUNDARY` | Host-boundary class is `vm_boundary_verified`, or `operator_attested_lab` for a lab-flagged engagement (ADR-018, S1-c amendment) | Boundary checks pass for this execution; for c0, the host-class record is valid and unexpired |

`C-ROOTLESS` and `C-APPARMOR` are unchanged. `C-APPARMOR` continues to cover **S2/S3 (and S4)** only; its text must say "S1 is covered by `C-VMBOUNDARY`".
Neither can be satisfied by the other.

### 2.2 `FinalLaunchSpec` and the broker (§6.5, §7.2)

New frozen, signed fields **[Proposed]**:

- `host_boundary_class` (closed enum above);
- for `vm_boundary_verified`: `vmm_config_digest`, `guest_image_digest`, `vm_instance_id`;
- for `operator_attested_lab`: the digest of the host-class record that was valid at the fence.

The fence recomputes the class and compares; the broker's independent validation rejects a spec that lacks the fields for its class, names an unknown class,
or whose class is not allowed for the engagement (lab flag). A mismatch is a launch denial with a stable reason code, never a downgrade.

### 2.3 Runtime (§7.1, §7.3, §7.6)

- A **new runtime implementation** for `real` under c1a sits behind the existing runtime boundary; `DockerCliRuntime`, the simulation path and the
  development modes are unchanged, and `real` stays unavailable there.
- **Egress (§18.1).** Option A stands for c0 (per-daemon deny-all by `meta skuid`, **[Measured]**). Under c1a the deny-all backstop is keyed to the **VM's
  host-owned network device** instead, which the guest cannot edit. The phase switch (build versus assessment) is specified so the matching key is a
  parameter, not a literal; see `DRAFT-S1c-backlog-specs.md` §B.
- **Stop (§6.7, Emergency stop).** Under c1a an execution can be stopped by destroying the VM; `stopping` is shown until the reaper confirms the VMM
  process, device, overlay and firewall chain are gone. The container-level stop remains the first step.
- **Reaper (§7.6, ADR-017).** Stays outside the guest. Its ledger gains VM resource classes and "cleanup verified" requires them absent.
- **Provisioning time (§6.6)** includes VM start and the §1.3 checks; exhausting it is a refusal.

### 2.4 Platform and readiness

The readiness projection gains one reason, `platform_unsupported`, for non-Linux hosts, alongside the existing reasons. It is a stable code and a block.

### 2.5 What does not change

Every flag stays `False`; the hold on qualifying a first real tool continues; the independent reaper, the creation broker integration, the phase-switch
component, the key tool and a real adapter are **still unbuilt**; `MockExecutionAdapter` stays; the engagement policy engine, authorization and scope
remain deterministic code and are untouched by any host-class value.

---

## 3. Consequential notes for other ADRs (not drafted here)

- **ADR-014:** a dedicated VMM account and its `/dev/kvm` access (c1a); service accounts move into the guest as a re-qualified copy of the measured design.
- **ADR-017:** the daemon-socket ACL model gains a host/guest channel at the edge; the reaper's evidence includes VM destruction.
- **ADR-019:** signing keys stay on the host and never enter a guest; `DRAFT-S1c-backlog-specs.md` §A and §C extend Part B.
- **`DRAFT-S1-daemon-confinement.md` and `DRAFT-S1c-vm-boundary.md`:** become the research record for this revision.

## 4. Decisions (owner, 2026-12-26)

1. **Apply §1 to ADR-018 and §2 to ADR-020 as dated amendments: yes** (done; existing text not rewritten, only additive pointers).
2. **Lab flag: yes.** A c0 host may run only engagements carrying an owner-set lab flag. The field does not exist yet and needs a later migration.
3. **c0 expiry: yes**, 90-day maximum with machine-identity binding.
4. **c0 targets:** scope stays with the engagement policy engine; the lab flag gates the engagement, not the scope.
5. **Wording: yes**, `operator_attested_lab (unverified)`, never "isolated" or "verified".

## 5. Limits

Docs only; no host was touched. §1.3 and the platform notes are untested hypotheses. The cost and effort of c1a are my judgement, not a work breakdown.
Nothing here is an S1 confinement result, and nothing weakens ADR-018's fail-closed defaults.

## 6. Names and domain confirmed (owner, 2026-12-26)

Confirmed for ADR-014 (accounts) and ADR-019 (key domains); to be folded into the ADRs when they are revised:

1. **`cybersentinel-reaper`**: the K3 holder, the reaper UID, and the forwarder socket's `SocketUser`.
2. **`cybersentinel-forwarder`**: a dedicated unprivileged account for the forwarder service. The re-grant of its socket ACL after a daemon restart is still to be verified on the host (Session A).
3. **`cybersentinel.key-rotation.v1\x00`**: the K3 rotation-statement domain, in the same `\x00`-terminated form as the signing layer. It sits beside the K3 domains: `cybersentinel.reaper-forwarder-authz.v1\x00`, `cybersentinel.reaper-intent-snapshot.v1\x00`, `cybersentinel.reaper-no-assessment.v1\x00`. The old K3 key signs the statement; `cybersentinel-keys promote` verifies it.

Implemented in code before this note (`backend/app/keytool/`); nothing was run on a host. The ADR-020 draft needs no other change.
