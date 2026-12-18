# ADR-012: Separate Source-Code Target Model Under the Engagement Framework

**Status:** Accepted  
**Date:** 2026-12-18  

## Context

CyberSentinelAI's existing `TargetModel` (`backend/app/domain/engagements.py`) and policy engine (`target_canonicalizer.py`, `scope_matcher.py`, `address_policy.py`, `dns_validator.py`) are purpose-built for **network targets** (`hostname`, `ip`, `cidr`, `url`), where scope evaluation relies on RFC 3986 canonicalization, IP/CIDR classification, DNS resolution, IP pinning, and egress allowlisting.

As CyberSentinelAI expands to support static code analysis and AI-assisted source-code security assessments against **local directories** and **target Git repositories**, forcing filesystem paths and Git commits into the network `TargetType` enum would conflate incompatible validation rules, weaken DNS/IP invariants, and blur the distinction between *tool repositories* and *target source repositories*.

## Decision

Retain the shared **Engagement** and **Authorization** framework, but introduce a **distinct source-assessment target model** separate from network targets:

1. **Shared Engagement & Authorization Umbrella:** Every source-code target belongs to a persisted `Engagement` and requires valid, non-revoked authorization coverage before any assessment or execution can be created.
2. **Distinct Source Target Types:**
   - `local_directory`: Local filesystem workspace path on the host.
   - `git_repository`: Target source repository URL and pinned commit identity (explicitly distinct from tool repositories managed by the Tool Library).
3. **Source-Specific Validation & Policy Engine:**
   - **Canonical Path Validation:** Resolve canonical real paths for local directories; reject relative paths, path traversal (`..`), symlink escapes outside the authorized root, and sensitive host locations (e.g., `/`, home root, `~/.ssh`, Docker socket, browser profiles, CyberSentinelAI's own data/config directories).
   - **Repository Commit Identity:** Validate target Git URLs against SSRF/loopback/private-network rules and pin to an exact commit SHA.
   - **Read-Only Access by Default:** Mount source targets strictly read-only into isolated tool containers; any tool outputs must be written to a separate ephemeral output directory.
   - **Source-Specific Exclusions & Policy Snapshots:** Support path/glob exclusions and capture canonical source-target policy snapshots at Checkpoint A, Checkpoint B, and prelaunch without invoking network DNS resolution for local-directory targets.
4. **Network Policy Engine Preserved Intact:** Existing network-target canonicalization, special-purpose IP classification, RFC 1918 opt-in, DNS validation, and IP pinning remain untouched and authoritative for network targets (`hostname`, `ip`, `cidr`, `url`, and future API metadata extensions).

## Alternatives Considered

- **Add `local_directory` and `git_repository` Directly to `TargetType`:** Rejected because it would pollute network canonicalizers, DNS validators, and SQLite network-target constraints with branching filesystem/Git special cases and increase regression risk in the audited Phase 3B policy engine.
- **Create a Completely Separate Non-Engagement SAST Mode:** Rejected because source-code assessments still require explicit engagement authorization, audit trails, policy snapshots, findings normalization, and unified reporting.

## Consequences

- **Positive:** Zero regression risk to the audited network-target policy and DNS engine; clean separation between *tool repositories* (Tool Library) and *target repositories* (Source Targets); explicit filesystem and read-only mount security invariants.
- **Negative:** Requires parallel source-target persistence tables, policy evaluator branch, and UI target-type selector tabs within the Engagement Detail workspace.
