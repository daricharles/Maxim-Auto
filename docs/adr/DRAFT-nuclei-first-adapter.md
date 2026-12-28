# DRAFT: Nuclei as the first real tool (Track 2)

Status: draft, research incomplete. **No adapter or recipe code exists, on purpose.** Search
snippets are not enough to pin flags, a license or a checksum, and a hash copied from a fork or
third-party page must never be pinned.

## What the research found (2026-12-26, web search only)

| Item | Result | Status |
|---|---|---|
| Latest release | v3.11.1 (search snapshot says 08 Aug, possibly stale) | unverified; re-check on the releases page |
| v3.11.0 change | custom templates using the `javascript:` protocol must be signed | relevant: we exclude that protocol anyway |
| License | not confirmed by any result | **unverified** (believed MIT; read `LICENSE` in the pinned tag) |
| Flags (`-jsonl`, `-duc`, `-ni`, `-rl`, `-c`, `-timeout`, `-pt`, `-proxy`) | not confirmed | **unverified**; take them from `nuclei -h` of the pinned binary, not from memory |
| Release checksum | two conflicting third-party values (a fork, a PR) | **do not use**; take `nuclei_<ver>_checksums.txt` from the official release and compare |

Sources: the project's GitHub releases page, release v3.11.1 pages, and third-party mirrors
(not authoritative).

## Needed before any code (Session A-style, by me or the owner)

1. Download the official `nuclei_<ver>_checksums.txt` and the linux_amd64 zip into an empty
   directory; verify the checksum; record both hashes here.
2. Run `nuclei -h` and `nuclei -version` from that binary **inside a throwaway container**, and
   copy the flag names for: JSONL output, no update check, no interactsh, rate limit, concurrency,
   timeout, protocol selection, template path, no config, and "no template update".
3. Read `LICENSE` of the pinned tag; record SPDX and any template-license terms (templates are a
   separate repository with its own license).
4. Choose the template subset: a short list of `http` templates, low intrusion, no `code`,
   `headless`, `javascript`, `dast`, or out-of-band (interactsh) templates, copied into our
   repository with a SHA-256 per file and one hash for the set.

## Intended design (subject to the above)

- Our own image built from a pinned base digest; binary added by verified checksum; user
  `65532:65532`; read-only root; no shell entrypoint; `security_profile` `cs-tool-v1`.
- Approved-image manifest entry: image digest, base digest, binary checksum, template-set hash,
  `entrypoint_id`, closed argument registry (the adapter chooses from registry values; no free-form
  arguments), resource limits, provenance; plus a line in the broker's `approved_images`
  (the default empty set denies everything).
- Network: internal-only, with the loopback UDS shim (M5). HTTP only; HTTPS stays denied. First
  target: a plain-HTTP lab fixture served locally. No source mount.
- Output: JSONL to a single writable output directory; parser keeps raw output separately and
  records parse errors (AGENTS.md evidence rules).
- Disabled in the runner: update checks, template downloads, telemetry/dashboard upload, and any
  protocol outside the allow-list.

## Open

- Whether templates may be fetched at build time only (yes, into the image, never at run time).
- Fixture choice (a tiny local HTTP server with known responses and a known-vulnerable template).

## Skeleton status (2026-12-28, repo only, not wired)

`backend/app/services/real_launch/nuclei.py` now holds the planner, an environment-policy check and
a strict flat-output JSONL parser. It still pins **nothing**: the approved-image list is empty (the
planner denies), argument flags come from a closed slot registry supplied as data (to be filled from
the pinned binary's `nuclei -h`), and the JSONL field allow-list is a *candidate* to be compared
with real output. Tests use placeholder flags (`-fx-...`) and a synthesized sample, never a real
Nuclei run. Nothing imports the module; the planner seam stays `NoPlanner`, so a plan could only
ever launch through `assess_prelaunch`, the controls manifest, the engagement's permitted classes
and the reaper's `accepted_classes`, all unchanged. The first target is a bare `http://127.0.0.1:<port>`
origin; target shape is checked, authorization is not decided here.
