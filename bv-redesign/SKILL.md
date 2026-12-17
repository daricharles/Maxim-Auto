---
name: bv-redesign
description: Restyles a repository's frontend to the Bureau Veritas "Crystalline" design system, as vanilla CSS custom properties for server-rendered templates or as a Material UI theme for React applications, with a cookie-backed dark mode. Use this skill whenever the user asks to redesign, restyle, re-skin, modernize or clean up the UI, the front end or the look of an application, asks for the Bureau Veritas look, BV branding, BV UI standards or the crystalline design system, asks to add dark mode or a theme toggle, asks to drop Bootstrap, Tabler, Tailwind, an icon font or a webfont in favour of the house style, asks to make an application look like the portal or like tbac, asks for a front end to be audited against the BV design standard, or invokes /bv-redesign. Not for print, PDF or report themes, not for user manuals or documentation styling, and not for backend, auth, routing or build-tool work beyond the shell the design needs.
---

# BV redesign

Restyle a repository's frontend to the Bureau Veritas Crystalline design system.
Two tracks, one identity: React applications get a Material UI theme,
server-rendered templates get vanilla CSS custom properties. Same palette, same
shell geometry, same typography, same component vocabulary, same dark mode.

The workflow below is stack neutral. Everything that depends on a project comes
from the audit, at run time, and is written down in the repository being changed
— never back into this skill.

Skill files: `reference/design-principles.md` (the spec both tracks implement),
`reference/audit-checklist.md` (step 1), `reference/components.md` (recipes),
`reference/shell-server-rendered.md` and `reference/shell-react.md` (the shell
per track), `reference/mui-theme.md` (the MUI recipe), `reference/dark-mode.md`,
`reference/third-party-widgets.md`, `reference/migration-map.md`,
`reference/gotchas.md`, `reference/icons.md`, `assets/` (the stylesheets, the
theme module, the scripts, the logos, 24 icons), `templates/` (shell skeletons
and the issue-document skeleton), `scripts/` (audit and contrast check).

## Guard rails

- Never introduce a CSS framework, a webfont, `@font-face`, an icon font or an
  icon package. Tailwind, Bootstrap CSS, Tabler and icon libraries are
  removals, not dependencies.
- Never add a preprocessor or a CSS-in-JS runtime for the design system itself.
- Never hard-code a colour in a rule: every colour is a `var(--color-*)`.
  Padding, margin, gap and radius use `var(--space-*)` and `var(--radius*)`
  wherever the value is on the scale; only off-scale geometry — 1px hairlines,
  2px badge padding — stays a px literal. The header of `assets/crystalline.css`
  states the rule exactly.
- Never add a token to `:root` without its `[data-theme="dark"]` counterpart.
- Never use `localStorage` for the theme. It is a cookie so the server can read
  it and the first paint can be correct.
- Never rewrite behaviour while restyling. Class names, `id`s, `data-*` hooks,
  form field names and event wiring that JavaScript or tests depend on stay
  exactly as they are unless the audit listed the change.
- Never delete a template, stylesheet or vendored library before grepping the
  whole repository for every reference to it.
- Never take a screenshot of anything but a local development instance.
- Never put project names, repository paths, internal hostnames or
  application-specific selectors in the body of this file, `reference/`,
  `templates/` or `assets/`. Project knowledge belongs in the repository being
  changed. The frontmatter description is the one exemption: it carries the
  names users type, which is what makes the skill trigger.
- Never commit. Report what to commit and let the user review the diff.
- Do not write code before the audit document exists in the repository root
  and the scope question in step 1 has been answered.
- Do not mark a page `done` until it has been seen in both themes: a light and a
  dark screenshot that you actually viewed. Without them the row is
  `needs human check`, and the final report lists every such row.

## Workflow

### 0. Entry and re-runs

Run the audit first (the command in step 1) and route on what it finds, not on
file names alone. A `data-theme` attribute or a file called `tokens.css` is not
evidence of a previous run; an application may use either for its own theming.

1. **An `ISSUE-*-redesign.md` is in the repository root.** A previous run. Read
   it, re-run the audit with `--baseline` against the saved audit JSON, append
   a dated "Re-run" section to that document rather than writing a new one, and
   resume at the first step below whose exit criterion is not met. A re-run
   asks the step 1 scope question again only for what is new.
2. **No document, `css_variables.crystalline_present` is true, and nothing is
   unmigrated** — no framework CSS used, no icon font, no page outside the
   shell. Already on the system: report that, list the drift (colour literals
   outside the token file, tokens missing a dark counterpart, framework classes
   still in templates, the contrast corrections in `design-principles.md` §10),
   and stop. Proposing that token diff is correct; proposing anything else
   means a real inconsistency was found, and the report says which.
3. **Otherwise** — including a repository migrated by hand, or half migrated,
   with no document — continue at step 1. The Scope table records what is
   already done.

| Step | Exit criterion |
|---|---|
| 1 | the document and its audit JSON exist, and the scope question is answered |
| 3 | tokens, stylesheet (or the MUI theme) and theme scripts are installed and linked |
| 4 | the shell's grep checks pass, and it is `done` or `needs human check` |
| 5 | every Scope row is `done`, `needs human check`, or excluded with a reason |
| 6 | every kept widget reads `var(--color-*)` or subscribes to the change event |
| 7 | every removal in the document is done, or recorded as kept and why |
| 8 | every verify item has a recorded result |

### 1. Audit — always, and always first

```bash
python3 <skill>/scripts/audit_frontend.py . --issue-number <n> > ISSUE-<n>-redesign.audit.json
```

Stdlib only, no install step. JSON on stdout, a summary on stderr. Keep the
JSON beside the document: verify and re-runs diff against it. Read
`reference/audit-checklist.md` for what to confirm by hand, and confirm it — the
script informs the audit, it does not replace reading the base template.

Write `ISSUE-<n>-redesign.md` in the repository root from
`templates/ISSUE-redesign.md`, hard-wrapped at 78 columns. With no ticket
number, write `ISSUE-redesign.md` and `ISSUE-redesign.audit.json`.

**Size the scope to the request.** "Add dark mode" is the tokens, the theme
scripts and the toggle; "drop Bootstrap" is the removals and the pages they
touch; only a request to redesign or restyle is the whole workflow. The Scope
table proposes that and no more.

**Then stop and ask one question** — with the document already written, so the
question arrives with its context. It confirms the Scope table and covers,
together, every gate below that applies. When several apply they go into that
same question; there is no second stop later.

- the proposed scope, always;
- every removal the audit marks `high` risk — a self-hosted font is sometimes
  satisfying a Content-Security-Policy rather than styling anything;
- exit 3 or `track.decision == "none"` — no frontend surface at all;
- `track.decision == "ask"` — React and server-rendered pages are too evenly
  matched to call;
- the frontend is generated by something this system would fight: an admin
  framework's own theme, a CMS, a documentation generator;
- the repository already carries a different in-house design system under
  active development;
- more than about forty templates or routes, where the user should pick a first
  slice rather than receive one enormous diff;
- the current UI carries a brand that is not Bureau Veritas.

Record the question and the answer as the first row of Open questions. Every
other uncertainty is decided, recorded there with the assumption and the
reason, and carried on with. A `high`-risk removal that only surfaces after the
question was answered is left in place and listed in the report.

### 2. Pick the track

From `track.decision` in the audit:

| Decision | Track |
|---|---|
| `react-mui` | `reference/shell-react.md` + `reference/mui-theme.md` |
| `vanilla` | `reference/shell-server-rendered.md` |
| `vanilla+island` | the vanilla shell, plus `reference/third-party-widgets.md` per island |
| `ask` | settled by the step 1 question; do not guess |
| `none` | no templates, no components, no stylesheets (exit 3): settled by the step 1 question |

Both tracks read `reference/design-principles.md` first. Record the choice in
the document.

### 3. Install tokens, assets and shell

1. Copy `assets/tokens.css` and `assets/crystalline.css` into the project's
   stylesheet directory. Add `crystalline-bootstrap.css` only when the markup
   carries `data-bs-*` and the behavioural bundle is being kept; add
   `crystalline-grid-compat.css` only when templates still use `.row`/`.col-*`/
   `.d-*` and are not being relaid out in this pass — and record an expiry note
   in the document when you do. Link tokens first, always.
2. Copy the two logos, `theme-init.js`, `theme-toggle.js`, `sidebar-toggle.js`,
   and the icons the shell uses. The React track copies
   `assets/crystallineMuiTheme.js` instead of the stylesheets and follows
   `reference/mui-theme.md`.
3. Build the shell from `templates/shell/`, wiring the project's real
   navigation and permission checks, and replacing every placeholder its header
   comment lists.
4. Rename the theme cookie (`crystalline_theme`) and the change event
   (`crystalline:themechange`) to the application's own prefix. Adopt the names
   the repository already uses if it has some. Both names
   appear in `theme-init.js` (the cookie read), `theme-toggle.js` (the cookie
   write and the event), and on the React track in `crystallineMuiTheme.js`
   (`THEME_COOKIE`, `THEME_CHANGE_EVENT`). Change every site: a toggle writing
   one name while the init script reads another stops persisting the theme
   silently.
5. Wire dark mode per `reference/dark-mode.md`: the init script blocking in
   `<head>` before the stylesheet, the toggle in the topbar, `color-scheme` on
   `:root`.

### 4. Prove the shell before migrating anything

Check with a grep, not a claim: the init script is blocking and before the
first stylesheet, `color-scheme` is in both token blocks, all three logo rules
are present, the cookie and event names agree across every file that names
them, the hamburger has `aria-controls` pointing at the sidebar's `id`.

Then look at it, if you can. If a development server is already reachable on
localhost, take light and dark screenshots of one page at desktop width and
below 1024px, and view them: no flash on reload with the cookie set to `dark`;
sidebar 256px, topbar 64px at `left: 256px`; below 1024px the hamburger
appears and the sidebar slides in off-canvas; the logo swaps; native controls
are dark in dark mode. Do not start a server or install a browser for this.
Without screenshots, the shell is `needs human check`: hand the user the
checklist in `reference/shell-server-rendered.md`, "Before migrating any
page", which holds for both tracks, and carry on — do not stall here.

Fix what the checks find here. Every page migrated afterwards inherits what is
wrong with the shell.

### 5. Migrate pages, one at a time

In the Scope table's order, for each template or route:

1. Replace framework classes using `reference/migration-map.md` and the recipes
   in `reference/components.md`.
2. Structure the page as: header (optional teal eyebrow, title, right-aligned
   actions) → glass cards → tables, forms, empty states.
3. Replace icon-font glyphs and icon-package components with inline SVGs from
   `assets/icons/`, or new ones drawn to the same contract.
4. Remove `style=` attributes. A value that no class expresses becomes a rule in
   the project-extensions section, using `var()`.
5. Mark the row `done` if you have viewed it in both themes, otherwise
   `needs human check`. Delete templates that fall out of use, after grepping.

### 6. Third-party widgets and retained JavaScript

Follow `reference/third-party-widgets.md`. Keep behavioural JavaScript and
delete presentational CSS: if a script reads a class, that class stays. Replace
a select-enhancement library with `assets/searchable-select.js`. Theme every
kept widget with `var(--color-*)` strings so it follows the attribute without a
re-render; a canvas-based editor subscribes to the change event instead.

### 7. Remove what the system replaces

The CSS framework and its vendored copies, icon fonts, webfont links and
`@font-face` blocks, the replaced select library, superseded skin CSS. Drop the
matching manifest and lockfile entries — the package named in
`removals_proposed[].what`, never the manifest file itself. Grep for every
removed class prefix. List every removal in the document with its risk level;
`high` ones only if the step 1 answer cleared them.

### 8. Verify

1. **Tokens.** `python3 <skill>/scripts/contrast_check.py <tokens.css>` must
   exit 0 — no failure in either theme, with the empty allowlist — and print no
   structural warning. `WARN` lines, pairs within 10% of their threshold, are
   information. Fix a failure by moving a token, never by adding a one-off
   colour. On a token file that predates the system (step 0.2), add
   `--skip-unknown-pairs`: pairs naming a token the file does not define are
   skipped and counted, and a theme where nothing could be measured exits 2
   instead of passing.
2. **Audit diff.** Re-run the audit with `--baseline ISSUE-<n>-redesign.audit.json`
   and read the diff: no framework CSS used, no icon fonts, no webfonts left
   unexplained, dark mode present via `data-theme` and a cookie with an
   anti-flash script, Crystalline tokens present, no new orphan templates.
3. **Gotchas.** Walk `reference/gotchas.md` and ground each item with a grep
   rather than a claim: every `backdrop-filter` has an `@supports` arm, every
   `z-index` is in the ledger, the init script is blocking and first, `Secure`
   is conditional, `color-scheme` is in both blocks, the print block resets the
   shell. Report anything that cannot be grepped as open rather than passing it.
4. **No dropped hooks.** Diff for removed `id=`, `name=` and `data-*`
   attributes. Each one is either intended and recorded, or a bug.
5. **Screenshots, best effort.** If a development server is already reachable
   on localhost, take light and dark screenshots of each migrated page and view
   them; each page seen in both themes becomes `done`. Do not start a server and
   do not install a browser to do it. Report the outcome honestly: skipped,
   refused, partial with the count, or complete.

### 9. Document and report

Close out the document: every Scope row resolved, the removals, the answered
questions, and any deliberate deviation with its reason. Add a changelog entry
in the project's own convention. Add a short "Design system" section to the
project's `CLAUDE.md` if it has one: where the tokens live, the no-raw-colours
rule, and where project-specific rules go.

Then report: the track, files added, changed and deleted, dependencies removed,
the contrast result, the gotchas tally with anything still open, screenshot
status, every row still `needs human check` with the manual checklist from
`reference/dark-mode.md` "Verifying", anything needing a decision, and the list
of files to commit.

## Extending the system in a project

Project-specific rules go in the last section of the project's
`crystalline.css`, and nowhere else. They use `var(--color-*)`, `var(--space-*)`
and `var(--radius*)` only. A new colour is a new token in both theme blocks,
named `--color-<domain>-<role>`.

Derive a new component from what exists: the glass card, the eyebrow, the one
focus ring, the existing shadow scale. A second shadow scale or a second focus
treatment is how a design system stops being one.
