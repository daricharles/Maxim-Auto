# DRAFT: S1-c, a VM boundary as the compensating control for Q-AA-6

**Status:** Draft design memo for owner review. **Documentation only.** Nothing here is implemented, configured or measured. No VM session is
requested. `real` stays denied, every required-control flag stays `False`, and Q-AA-6 stays **"not acceptable"** until the owner decides otherwise
in a signed-off ADR-018 revision. This memo does not make that decision and is not an ADR-018 amendment.

**Related:** `DRAFT-S1-daemon-confinement.md` (§10 is why this memo exists), ADR-014, ADR-017, ADR-018 (Q-AA-6, last amendment), ADR-019 Part B,
ADR-020 (§7, §18, §19), `docs/adr/RESEARCH-AppArmor-rootless-attach.md`, AGENTS.md ("Environment and Container Security", "Stop and cancellation semantics").

**Evidence tags.** **[Measured]** = observed on `wp0s-lab` in the earlier sessions. **[Recorded]** = stated in a project document. **[Unverified]** = general
knowledge of hypervisors, QEMU, Firecracker or systemd that I have **not** checked on any host or against current documentation in this session. **No VM
technology was installed or tried on any host.** Every statement about virtualization below is a design hypothesis, not a result.

---

## 1. Why this is on the table

Stage 1 of S1-a′ ([S1 memo §10]) showed that a confined rootless daemon and the `cs-runc` attach mechanism **cannot both be kept** under
`no-new-privileges` without exec'ing `runc` unconfined, and that carve-out removes the one S1 denial that was demonstrated. The measured state is:

- S2/S3 attach works (ADR-018 amendment, §11 of the research plan).
- S1 confinement works as a mechanism but yields **no accepted, measured S1 control** with S2/S3 attach in place.
- Q-AA-6 ("is an unconfined S1 acceptable for system mode?") is "not acceptable" by owner decision.

S1-c changes the question from "can the daemon be confined by AppArmor?" to "can a compromised daemon (or runc, containerd, a tool escape) be
**contained** by a stronger boundary?". The owner deferred S1-c unless Stage 1 failed; this memo records what choosing it would involve.

## 2. What S1-c is (and is not)

S1-c is **not** a way to make S1 confined. S1 inside the guest may still be unconfined. It **replaces** the control: the consequence of S1 compromise is
bounded by a hardware-virtualization boundary and by host-side enforcement that the guest cannot touch. ADR-018's own amendment says a pivot like this
"does not weaken only if verified"; the verification this memo proposes is §6.

Three shapes, from cheapest to strongest:

| Shape | What it is | Boundary strength | Engineering cost | Fits local-first desktop? |
|---|---|---|---|---|
| **c0: operator-declared disposable host** | The whole Linux host (or a VM the operator runs) is disposable and holds no real data; the app runs on it as it does on `wp0s-lab`. No new code beyond a deployment profile and an operator attestation | Only as strong as the operator's claim; **software inside the host cannot prove it is a VM boundary** | Lowest | For a lab or runner machine, not a personal workstation |
| **c1a: one managed runtime VM per install** | The app starts and owns one long-lived VM (QEMU/KVM or similar **[Unverified]**) containing the rootless daemon, tool containers and the proxy; backend, DB, keys and the independent reaper stay on the host | Strong; one compromise reaches the whole guest, not the host | Medium-high | Yes on Linux with virtualization available; heavy elsewhere |
| **c1b: one disposable microVM per execution** | Fresh VM per run from a pinned image and overlay; destroyed at the end | Strongest; compromise is bounded to one run | Highest (VM lifecycle, image build, per-run provisioning) | Linux/KVM only **[Unverified]**; boot time not measured |

(gVisor-style user-space kernels and Landlock are the "C-5" family in the research plan: different boundaries, not VMs. They are out of scope here
and would each need their own ADR-018 revision.)

## 3. What it changes in each ADR (design level only)

**ADR-014 (service accounts and rootless runtime)**
- Decision 2's lingering user service **survives unchanged inside the guest**: the guest is the same Ubuntu-class Linux that F-1 to F-4 were measured on, so
  the account model, ACL drop-in, socket path, `Restart=always` and the `cs-runc` mechanism are reused as measured, but each must be **re-qualified in the
  guest** (a different kernel and image is a different tuple).
- A new host-side subject appears: a dedicated, unprivileged **VMM account** (separate from backend, reaper, creator, forwarder) that runs the hypervisor
  process. It needs access to `/dev/kvm` **[Unverified]**, which is a new privilege to document. A VMM bug lands in that account, not in `cybersentinel`.
- The rootful-Docker rejection (ADR-014 Context) rested on "the daemon is equivalent to root on the workstation". Inside a guest that rationale no longer
  applies, so rootful Docker with native AppArmor attach becomes *possible* in the guest. **This memo does not propose it**: it would discard the
  measured design for no gain the VM does not already give.

**ADR-017 (reaper, forwarder, creation broker)**
- The Docker-socket ACL model (six entries, ADR-017 amendment) is replaced at the host/guest edge by a **narrow, authenticated channel** (a vsock or
  similar **[Unverified]**) between host-side broker/forwarder and a guest agent. The guest agent is untrusted by the host.
- **Emergency stop becomes stronger**: stopping an execution can mean destroying the VM, with confirmation that the VMM process, its network device and
  its disk overlay are gone. That matches AGENTS.md ("terminate processes, stop containers, revoke network access; show `stopping` until confirmed") better
  than today's container-level stop.
- The reaper stays **outside** the guest. Its ledger gains VM identities; "cleanup verified" gains "VM destroyed and its host resources absent".
  Intent-before-creation (ADR-017 §4) applies to VM and overlay creation too.

**ADR-018 (AppArmor)**
- Q-AA-6 would become: "an unconfined S1 is acceptable **only inside the VM boundary of §6**", an owner decision and an explicit revision, not a silent change.
- A new surface **S0, the VMM and its host-side resources**, is added to §3A with its own qualification. Unlike the rootless daemon, a normal host process
  can be confined by an ordinary system unit with `AppArmorProfile=` (the S1-a mechanism that ADR-014 rejects for *Docker* does not apply to a VMM)
  **[Unverified]**; that is a host-side control, outside the guest's reach.
- S2/S3 attach (`cs-runc`) **stays**, as defence in depth inside the guest (it still bounds a tool against the guest daemon and other containers). The
  Stage 1 profile and the `runc Ux` carve-out are shelved; the NNP conflict does not arise because S1 stays unconfined.

**ADR-019 Part B (signing keys)**
- All signing keys (K1 to K4) stay on the **host**, never in the guest. Anything the guest says is evidence to be verified, not a signature to be trusted.
  The broker's receipts are signed host-side after the host has checked what it can. This is a constraint on the design, not an extra key.

**ADR-020 (launch authority)**
- A new control, `C-VMBOUNDARY`, joins `C-ROOTLESS`/`C-APPARMOR` in the controls manifest (§9). It is **False** until the §6 verification exists.
- `FinalLaunchSpec` gains frozen, signed fields: VMM configuration digest, guest image digest, VM instance id. The fence and the broker's independent
  validation reject a spec lacking them.
- **§18.1's egress backstop gets simpler and stronger:** the deny-all rule moves from "per daemon, by `skuid`" to "per VM network device on the host", a place
  the guest cannot edit. The build-phase and assessment-phase separation (AGENTS.md) becomes two VMs or a host-controlled switch on the VM's device,
  instead of a phase-switch component that must be specified (ADR-020 §18 still lists that spec as unwritten).
- Provisioning time (VM boot, image checks) counts against the authorized window (§6.6).
- The `real` runtime would be a **new runtime implementation** behind the existing runtime boundary (ADR-020 §7.1); the simulation path and
  `DockerCliRuntime` are unchanged.

## 4. What it does to the local-first desktop install story

The product today is a Tauri desktop app whose "system mode" is Linux/systemd-specific (ADR-014 to ADR-020). S1-c would add, per shape:

| Need | c0 | c1a | c1b |
|---|---|---|---|
| Hardware virtualization on the user's machine | Operator's problem | **Required**, enabled in firmware; not available inside most cloud VMs or nested setups **[Unverified]** | Same |
| New host software | None | A hypervisor and its helpers (the one chosen is an open decision) | Same, plus per-run provisioning |
| A guest image | None | One pinned image (hundreds of MB to a few GB, **not measured**), built or fetched, with digest pinning and its own supply-chain story | Same, plus a build/overlay pipeline |
| New privilege | None | `/dev/kvm` access for a dedicated VMM account **[Unverified]**; a bridge or tap device owned by root | Same |
| Memory and disk | None | A guest's worth of RAM and disk, always reserved or started on demand (**not measured**) | Per-run, released after |
| Cross-platform | Whatever the lab host is | Linux first; macOS and Windows would need different hypervisor stacks and are **out of scope** (mark `real` unsupported there) | Linux/KVM only **[Unverified]** |
| First-run experience | Documentation | An installer step, a long first start, and failure modes the user must understand | Same |

**Honest summary:** c1a/c1b make "real" a **Linux workstation or server feature with a prerequisite** (virtualization, a pinned guest image, a privileged
installer step). Everything else in the app (repository analysis, engagement and policy, reports, comparisons, simulation) is unaffected. This is consistent
with the stated rule that a tool which cannot run safely is marked unsupported, rather than weakening the host.

## 5. Staying simulation-only on single-host Linux without a VM (the comparison)

| | Simulation-only (no VM) | c0 (declared disposable host) | c1a (managed runtime VM) | c1b (per-execution microVM) |
|---|---|---|---|---|
| Can run real tests | **No** (`real` denied) | Yes, on a host the operator declares disposable | Yes, on workstations with virtualization | Yes, same, strongest |
| User goal ("run real world tests") | **Not met** | Met for lab/runner use | Met | Met |
| Security argument for Q-AA-6 | Not needed (nothing real runs) | **Operator assertion**, not verifiable by the software | Verified host-side boundary (§6) | Verified, per run |
| Keeps ADR-014 to ADR-020 as designed | Yes, entirely | Yes | Mostly; edge channel and S0 added | Same, plus lifecycle per run |
| New attack surface | None | None added | Hypervisor and guest channel | Same, per run |
| Engineering cost | Zero | Low | Medium-high | Highest |
| Install burden | None | Process, not software | Real | Real |
| Risk of the `MockExecutionAdapter` staying the only adapter | **Permanent** | Ends it for lab use | Ends it | Ends it |
| What is still unbuilt in every real path | n/a | Reaper, broker integration, phase switch/egress spec, key tool, tool adapter, all of ADR-020 M3 onward | Same plus VM layer | Same plus VM lifecycle |

Simulation-only is **safe and complete as a product of its own** (analysis, policy, reporting) and is the correct default until the owner approves
something else. It is also the only option that never delivers the owner's stated long-term goal. Neither is a security failure; they answer different goals.

**c0 deserves a plain warning.** It is the cheapest route to a first real test, and it puts the whole argument for Q-AA-6 on an operator's statement that
the host is disposable and holds no real data. The software can record the statement, restrict `real` to deployments that carry it, and refuse everywhere
else, but it cannot verify it. If c0 is ever approved, it must be written as an **operator-attested compensating control with that limit stated**, not as
a verified boundary.

## 6. What would replace the S1 AppArmor verification (for c1a and c1b)

The AppArmor canary proved "this process is confined and its denials are logged". For a VM boundary the evidence is different and mostly **host-side**,
because a compromised guest cannot be trusted to report on itself. Proposed checks, each [Unverified] until a spike runs them:

1. **VM configuration attestation (host-only).** The VMM command line or config is built by the broker from a fixed template, hashed, and frozen into
   `FinalLaunchSpec`. It must contain **no** shared host directory, **no** host-device passthrough, **no** host-network bridge, exactly the approved
   virtual NIC attached to a host-owned device, and exactly the approved channel to the guest agent. The host re-reads the running VMM's actual
   configuration and compares it to the frozen one. Any extra device fails closed.
2. **Guest image attestation.** The guest image digest equals the pinned one before boot; each run uses a **fresh overlay** (c1b) or a verified revert (c1a).
   Verified boot of the guest is not assumed to exist on a workstation **[Unverified]**; a digest check before boot is.
3. **Host-side isolation canaries** (replacing "denial evidence" and "negative count"). The host asks the guest agent to attempt, before any tool code runs:
   reaching host loopback, the host's management addresses, the cloud-metadata address, other VMs, and a non-approved destination. Expected result:
   every attempt fails, **and** the host-side `nft` per-device counters or log show exactly the expected drop count. Counters are not subject to the
   kernel's audit ratelimit that cost the AppArmor canary a record (research plan §10), so "no record" can be distinguished from "no attempt".
4. **Resource canaries (host-side).** Guest memory and CPU limits are properties of the VMM; guest disk is a fixed-size image; the canary fills it and the
   host sees the cap hold. This also removes the silently ignored `--storage-opt size` finding.
5. **Kill canary.** Destroying the VM leaves no VMM process, no network device, no overlay and no firewall chain for that execution, verified by the reaper,
   not by the guest.
6. **Channel canary.** The guest agent cannot invoke anything on the host except the approved verbs; oversized or malformed messages are refused; output
   extraction reuses the streaming validator measured in F-4, now on the host side of the channel.
7. **S0 confinement.** The VMM process itself runs under a root-owned AppArmor profile and the dedicated VMM account, qualified by the existing §3.3 canary on
   the host (normal mechanism, **[Unverified]** on this host).
8. **Guest-side canaries remain** (S2/S3 attach, from §11 of the research plan) as defence in depth and for correctness before tool start; they are **never**
   used as evidence of host safety, because after a guest compromise they prove nothing.

**What none of this proves.** That the hypervisor has no escape bug. A VM boundary reduces the odds and shrinks the attack surface compared with a shared
kernel; it is not absolute. The ADR must record that residual risk and require the hypervisor and host kernel to be kept patched, like any other component.

## 7. Recommendation

1. **Do not build anything or run any session yet.** Choose a direction first.
2. **If the owner wants real tests soon,** consider a **two-step plan**: (a) **c0 as an explicitly operator-attested lab profile**, with the limit in §5 written into
   the ADR, to let the remaining unbuilt pieces (reaper integration, broker, egress, the first adapter) be exercised on a disposable host; (b) **c1a** as the product
   direction for a real install. Skip c1b until c1a exists; per-run microVMs add the most engineering and nothing in this project needs them yet.
3. **If the owner would rather not accept an operator-attested step,** the choices are: go straight to c1a, or stay simulation-only until it exists.
4. **Before any c1 build,** one **spike** would be needed on a disposable host (with the same rules as the WP-0S sessions): can the chosen hypervisor run
   under a dedicated unprivileged account with `/dev/kvm`, with a tap device and host `nft` rules the guest cannot influence, and does the existing rootless
   design, `cs-runc` and the F-3/F-4 paths pass inside it? That is a new research item and needs the owner's approval for hosts, keys and session count. The
   disposable host must support virtualization; a nested lab VM may not **[Unverified]**.
5. Keep the Stage 1 profile and the carve-out as **shelved research**, not as a path.

## 8. Decisions this memo needs from the owner (none taken here)

1. Direction for Q-AA-6: stay "not acceptable" and remain simulation-only; or accept a compensating control, and which shape (c0, c1a, c1b).
2. If c0 is acceptable at all, **as an operator-attested lab profile only**, with the limit in §5 stated in the ADR?
3. If c1a: is Linux-only `real` acceptable, with macOS and Windows marked unsupported?
4. Approval to scope a **hypervisor spike** (a separate request with a host, a session count and a revert plan), or not yet.
5. Whether to start the follow-on documentation (an ADR-018 revision, a new ADR for the VM runtime, and amendments to ADR-014/017/020) **after** the direction is chosen.

## 9. Limits of this memo

- Docs only. No hypervisor was installed, started or measured on any host. All VM statements are **[Unverified]**.
- It evaluates one host class (Ubuntu 26.04.1, kernel 7.0.0-48-generic) from earlier measurements; other kernels or distributions are unmeasured.
- Cost comparisons are my judgement, not estimates from a work breakdown.
- Nothing here is an S1 result, and ADR-018 is not weakened by anything written here.
