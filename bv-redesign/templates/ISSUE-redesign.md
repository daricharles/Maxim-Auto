# Redesign: <application> to the Bureau Veritas Crystalline standard

<!--
  Written by bv-redesign, step 1, before any code changes. It is the plan of
  record and the place every decision and deviation is written down.

  Name it ISSUE-<n>-redesign.md when there is a ticket number, ISSUE-redesign.md
  when there is not. Hard-wrap at 78 columns. Fill every section; a section with
  nothing in it says "none", not nothing.

  Keep it updated as the work proceeds: the Scope table is the progress record,
  and a reviewer reads it before the diff.
-->

Branch `<branch>`. **Status: IN PROGRESS <date>**

## Background

What the frontend looks like today, in a paragraph: the stack, how the pages are
assembled, where the styling comes from, and what is wrong with it. Facts from
the audit, not adjectives.

## Goal

The application carries the Crystalline identity: the Bureau Veritas palette,
the 256px sidebar under a 64px glass topbar, the eyebrow and micro-label
typography, glass cards, and a dark theme that survives a reload without a
flash. No CSS framework, no webfont, no icon package.

## Audit

Produced by `audit_frontend.py` on <date>.

| | |
|---|---|
| Track | `<vanilla / vanilla+island / react-mui>` — <one-line rationale> |
| Template engine | |
| Base template(s) | <path> (extended by N), and any others found |
| React | <version, runtime or tooling only, component count> |
| Bundler | |
| CSS frameworks | <name: declared where, used yes/no> |
| Behavioural JS | <kept / removed, and why> |
| Icon fonts | |
| Webfonts | |
| Existing dark mode | <mechanism, persistence, anti-flash> |
| Existing tokens | <count, and whether they are already Crystalline> |
| Colour literals in CSS | |

## Scope

Every page that will be touched. `todo` becomes `done` once the page has been
seen in both themes — a light and a dark screenshot that was actually viewed —
or `needs human check` when no screenshot could be taken. A row that is
deliberately out of scope says so with a reason.

| Template / route | Kind | Status | Notes |
|---|---|---|---|
| | | todo | |

Out of this table, nothing gets restyled.

## Deliverable

**Added**

- `static/css/tokens.css`, `crystalline.css` <+ companions, if installed>
- `theme-init.js`, `theme-toggle.js`, `sidebar-toggle.js`
- the two Bureau Veritas logos, and the inline icons the shell needs

**Removed** — each with the reason and the risk the audit assigned:

| What | Why | Risk |
|---|---|---|
| | | |

**Kept deliberately** — behavioural JavaScript, a compat stylesheet with an
expiry note, anything the audit flagged and the answer was "leave it":

| What | Why | Until when |
|---|---|---|

## Workflow

1. Audit, this document, and the one scope question.
2. Tokens, assets and the shell; the shell proven before any page.
3. Pages, one at a time, in Scope order.
4. Third-party widgets re-themed through CSS variables.
5. Removals.
6. Verify: contrast, the gotchas walkthrough, screenshots where a development
   server is reachable.
7. Changelog, `CLAUDE.md` pointer, and this document closed out.

## Acceptance criteria

- Every Scope row is `done`, `needs human check`, or excluded with a reason.
- `contrast_check.py` reports no failure in either theme.
- Dark mode persists across a reload with no flash, in a cookie, with
  `prefers-color-scheme` as the fallback.
- No CSS framework, webfont, `@font-face` or icon package remains.
- No colour literal outside the token file, the project-extensions section
  included.
- No `id`, `name` or `data-*` hook that JavaScript or a test depends on was
  dropped.

## Out of scope

Print and PDF themes. Backend, authentication, routing and build-tool changes
beyond what the shell needs. Anything the Scope table marks as excluded.

## Open questions

The step 1 scope question comes first, with the user's answer. Then every other
question the audit raised, with the answer or the assumption made and why. A
question answered by assumption stays here; it is the first thing a reviewer
should check.

| Question | Answer / assumption | Decided by |
|---|---|---|

## References

- `<skill>/reference/design-principles.md` — the spec
- `ISSUE-<n>-redesign.audit.json` — the step 1 audit, the `--baseline` for
  verify and re-runs
- <the commits or merge requests this work lands in>
