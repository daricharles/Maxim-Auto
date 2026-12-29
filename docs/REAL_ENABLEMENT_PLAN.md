# Plan: `real` execution with `cs-http-probe`, strict path (week of 2026-12-28)

Owner goal: a working application that can run real tests. Owner deadline: end of this week
(Sat 2026-01-02 is the last build day; Sun 01-03 is buffer). This plan is the scope. Anything not
listed under "In scope" is out of this week. Decisions behind it: ADR-020 §23 and §24.

## Definition of done (all must hold, each is a test or a recorded host output)

1. A user can create an engagement, a target (IP or http URL on a private lab host they own),
   scope and exclusions, pick an LLM, press **Run**, and a **real** `cs-http-probe` run executes in
   the rootless, AppArmor-confined container through the creation broker, reaper and egress proxy.
2. The timer, live status, **Stop**, JSON report on the Desktop (tool, LLM, target, date) and the
   stats view all work for that run; **Rerun** with the same or different target and LLM works.
3. Cleanup is attested `verified` / `all_classes_clean`; the run shows it.
4. All 23 `REAL_REQUIRED_CONTROLS` flags are `True`, each in the change that lands its control, each
   named in `test_controls_manifest_flags.py` `EVIDENCE`. Full backend suite, `mypy app`, ruff and
   frontend checks pass.
5. One full production-flow rehearsal on `wp0s-lab` against a fixture the owner owns, outputs
   recorded in `deploy/lab/README.md`.

## In scope

| # | Work | Control(s) | Needs |
|---|---|---|---|
| 1 | `LlmBrokerLifecycle` + `llm.sock`/`llm.auth` entries, builder, broker policy, tests (ADR §24.2) | C-LLMBROKER | repo |
| 2 | AppArmor profile rules for the two entries, profile tests | C-APPARMOR | repo, then lab |
| 3 | Sidecar: option (b): no sidecar adapter can launch as `real`, proved by the denial path; control flips on that proof | C-SIDECAR | repo |
| 4 | HTTPS Model B: attestation table (**one migration**), evaluator at prelaunch and fence, API, UI form, report wording; HTTPS stays refused without it | C-HTTPS-SCOPE | repo |
| 5 | `real` creatable for `cs-http-probe` only (registry, creation path, ADR §23.2) | C-PLAN | repo |
| 6 | Flip each flag with its evidence, update the pinned controls hash in host configs, ship `accepted_classes` for `real` as the owner approves | all | owner approval at the flip. 2026-12-28: 22 of 23 flags flipped (ADR-020 §29); `C-LLMBROKER` flipped 2026-12-29 once the claude-proxy dispatcher was wired (ADR-020 §31), so 23 of 23 are `True`; shipped `accepted_classes` still held |
| 7 | UI/API: Run, timer, Stop, report, stats, Rerun for a real run | n/a | repo |
| 8 | Lab rehearsal of the full flow | C-REAPER, C-EGRESS, C-APPARMOR live facts | host key |

## Out of this week (stated, not dropped)

* **Nuclei** adapter and image (needs the official release download, checksum, `nuclei -h` flags,
  license, hashed templates and an image build; no pinning from memory). Starts after item 8 if time
  remains; otherwise next week. `nuclei.py` stays untouched until then.
* **HTTPS Model A** (TLS interception). Design amendment first; next week at the earliest.
* **Sidecar-requiring adapters** (Shannon): stay unsupported.

These cuts are about time, not about weakening anything: HTTPS to hostnames stays refused until
Model B is attested or Model A exists; no seccomp or AppArmor weakening; no docker socket mounts.

## Day plan

| Day | Build | Verify |
|---|---|---|
| Mon 12-28 | Plan, ADR §24 committed; item 1 lifecycle and builder entries | unit tests, mypy, ruff |
| Tue 12-29 | Items 1 (broker policy), 2 (profile), 3 | full suite |
| Wed 12-30 | Item 4 (migration, evaluator, API, UI) | migration tests, full suite |
| Thu 12-31 | Items 5 and 7 | full suite, frontend checks |
| Fri 01-01 | Lab session 1: profile load, entries, LLM/egress live facts (owner provisions a key) | recorded in README |
| Sat 01-02 | Item 6 flag flips (owner approval), item 8 rehearsal | full suite and rehearsal outputs |
| Sun 01-03 | Buffer, fixes, final report | |

## Rules while following it

* One item at a time; each ends with its tests passing before the next starts.
* No flag flips except in the change that lands its control; the owner approves the flip commit.
* A lab-host step that fails stops and is reported; no check is loosened to pass.
* If an item cannot meet its day, I say so that day, with the reason and the smallest cut.

## What I need from the owner, and when

* Fri 01-01: a fresh `claude-spike` key and the lab host reachable on `127.0.0.1:2222`.
* Sat 01-02: approval of the flag-flip commit and of the shipped `accepted_classes` for `real`.
* Anything blocked on a decision: I will ask once, with a recommended answer, and keep working on
  other items.

> 2026-12-29: the unconditional `real_launch_not_supported` was removed from the prelaunch and fence evaluators (ADR-020 §32). A valid `real` request is now denied only by the class gate (`execution_class_not_eligible`); Item 5 (adapter-aware eligibility) is next.

> 2026-12-29: class eligibility is adapter-aware (ADR-020 §33): `real` is class-eligible only for `("http-probe","1.0.0")` at creation, both evaluators and the launch permit. Finding: the fence's domain derivation of the final spec is simulation-shaped and raises for a `real` request (denied as `domain_evaluation_error`); a real-aware derivation is a separate change to decide before Item 6. Shipped `accepted_classes` still empty.

> 2026-12-29 (5b): the fence's domain derivation now handles a `real` request shape (ADR-020 §34): slots validated by kind with named reasons, timeout derived from the remaining time as `derive_real_final_spec` does, simulation branch untouched. A valid `real` probe request now passes the domain fence; it is still denied by the reaper (`class_not_accepted`, shipped `accepted_classes` empty) and no production `launch` path exists (Item 6). Not exercised: whether the database triggers and fence recorder accept a stored `real` fence decision of this shape.

> 2026-12-29 (Item 6): the production `launch` path (route, gateway, hand-off, pipeline, supervisor, attester) already existed; it is now verified host-free (ADR-020 §35). One real gap was fixed: Emergency Stop now ends a real run's egress proxy and model access before the reaper latch (`RealPathRevoker`, `ControlPlane(real_paths=...)`). The `real` fence decision of the §34 shape persists against the triggers without a migration. A queued `real` probe run still ends `failed` at the reaper (`class_not_accepted`, shipped `accepted_classes` empty), with everything torn down; Item 7 (Session O) and Item 8 (owner gate review) remain.

> 2026-12-29 (Item 8): Session O finding 1 is addressed in the repo (ADR-020 §36): the backend learns the rootless daemon identity from the broker as a signed, nonce-bound, 10 s record, pinned to the configured daemon id and fingerprint; `claim_real` and `ContainerRuntimeFactory.binding` use it and never the backend's own socket for `real`. Not yet run on a host. Still blocking: finding 2 (`system_unix` mode and the desktop control session for a real `app.serve` run), the reaper's empty `accepted_classes`, the other fence layers.

