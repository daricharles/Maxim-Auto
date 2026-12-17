# bv-redesign

A Claude Code skill that restyles a repository's frontend to the Bureau Veritas
**Crystalline** design system: deep navy, indigo and teal on a warm off-white,
glass cards, uppercase eyebrow micro-labels, a 256px sidebar under a 64px glass
topbar, and a cookie-backed dark mode with no flash.

Two tracks, one identity. A React application gets a Material UI theme; a
server-rendered application gets vanilla CSS custom properties. Same palette,
same geometry, same typography, same components, same dark mode.

## Installing it

```bash
# all your projects, following this repository as it is updated
ln -s <path-to-this-repo>/skills/bv-redesign ~/.claude/skills/bv-redesign

# one project
ln -s <path-to-this-repo>/skills/bv-redesign <project>/.claude/skills/bv-redesign

# or a pinned copy, if the project should not follow upstream
cp -r skills/bv-redesign <project>/.claude/skills/
```

The audit skips `.claude/` and any nested checkout, so a pinned copy or a
worktree is never mistaken for the project's own frontend.

Then, in that repository: *"restyle this app to the BV standard"*, or
`/bv-redesign`.

## What it does to a repository

1. **Audits** the frontend and writes `ISSUE-<n>-redesign.md` into the
   repository root — the stack, every base template, every framework and where
   it is declared, the existing dark mode, and a Scope table of every page.
2. **Picks a track** from what it found, and says why.
3. **Installs** the tokens, the stylesheet, the shell, the logos, the icons and
   the theme scripts, and proves one page in both themes before going further.
4. **Migrates** the pages one at a time, marking the Scope table as it goes.
5. **Removes** the CSS framework, the icon fonts and the webfonts it replaced,
   confirming anything risky first.
6. **Verifies**: WCAG AA contrast in both themes, an audit diff, a 22-item
   gotchas walkthrough, and light/dark screenshots where a development server
   happens to be reachable.

It never commits. The diff is the review.

## Layout

| Path | Purpose |
|---|---|
| `SKILL.md` | trigger description and the workflow |
| `reference/design-principles.md` | the spec both tracks implement — palette, type, geometry, effects |
| `reference/components.md` | one recipe per component |
| `reference/shell-server-rendered.md` | base template, sidebar, topbar, standalone pages |
| `reference/shell-react.md` | Drawer, sticky header, layout composition |
| `reference/mui-theme.md` | how the MUI theme merges in, and what MUI 7 does to you |
| `reference/dark-mode.md` | the attribute, the cookie, the blocking script |
| `reference/third-party-widgets.md` | theming kept libraries through CSS variables |
| `reference/migration-map.md` | Bootstrap / Tabler / Tailwind class → Crystalline |
| `reference/gotchas.md` | 22 items: stacking contexts, blur traps, portals, CSP, print |
| `reference/icons.md` | the 24 shipped icons and the SVG contract |
| `reference/audit-checklist.md` | what to confirm by hand; when to stop and ask |
| `reference/contrast-pairs.json` | every checked pair, with its surface chain |
| `assets/tokens.css` | the palette — the single source of truth |
| `assets/crystalline.css` | the system |
| `assets/crystalline-bootstrap.css` | opt-in: structural rules for a kept behavioural bundle |
| `assets/crystalline-grid-compat.css` | opt-in: `.row` / `.col-*` / `.d-*` during a migration |
| `assets/crystallineMuiTheme.js` | the same system as MUI theme options; zero imports |
| `assets/searchable-select.js` | dependency-free `<select>` enhancement |
| `assets/islands/reactSelectStyles.js` | the worked example of `var()`-themed widgets |
| `assets/icons/` | 24 Tabler-shaped inline SVGs |
| `templates/shell/` | base, sidebar, topbar, standalone skeletons |
| `templates/ISSUE-redesign.md` | the audit-document skeleton |
| `scripts/audit_frontend.py` | stack detection → JSON |
| `scripts/contrast_check.py` | WCAG AA check of a token file, both themes |

## The two sources of truth, and how they stay in sync

`assets/tokens.css` holds the palette. `assets/crystallineMuiTheme.js` holds the
same values as JavaScript, because MUI cannot use `var()` strings — `alpha()`
and `getContrastRatio()` cannot parse them.

`node tests/bv-redesign/run_tests.mjs` (from the repository root) diffs the
two and fails on any drift — colours, spacing, radii and fonts, including
`var()` aliases resolved per theme. Edit `tokens.css`, run the suite, and fix
what it reports. Never edit only one side.

## Accessibility

The system ships **corrected** tokens. A WCAG 2.1 AA sweep of every pair in
`reference/contrast-pairs.json` — compositing each translucent surface over what
is really behind it — found fourteen failures in the two hand-made redesigns, including a dark success button whose
white label sat at 1.92:1. `reference/design-principles.md` §10 lists every
change.

`scripts/contrast_check.py` passes against the shipped tokens with an **empty
allowlist**, and a test asserts the allowlist stays empty. A waiver requires a
reason and a floor value, so it excuses one measurement rather than a pair
forever.

Running the skill against either of the applications it was derived from
therefore proposes exactly that token diff. That is the fix, not drift.

## Tests

The tests live outside the skill, in `tests/bv-redesign/` at the root of this
repository, so that installing the skill — a symlink or a pinned copy — ships
no fixtures. The fixtures name real projects on purpose; the skill must not.

```bash
python3 tests/bv-redesign/run_tests.py       # the Python scripts against fixture repos, and the spec tables
node tests/bv-redesign/run_tests.mjs         # the MUI theme: token parity and the overrides
bash tests/bv-redesign/test_neutrality.sh    # no project name leaked into the shipped files
python3 skills/bv-redesign/scripts/contrast_check.py skills/bv-redesign/assets/tokens.css --root .
```

No framework, no network, no `node_modules`, no `pip install`. The whole suite
runs in a few seconds on a bare Python 3 and Node. Run all four before
releasing a change.

Each fixture repository is one detection trap: React in build tooling only, a
Tailwind config that is never used, a stale `.next/` directory beside a vendored
`package.json`, inline SVGs carrying `icon-tabler-*` class names with no Tabler
anywhere, a copy of this skill under `.claude/`. Those are all real cases from
real repositories, and each one would otherwise make the audit describe a stack
the project does not have.

## Improving it

The two shipped applications are the ground truth for everything except the
contrast corrections in `design-principles.md` §10, which the system fixes and
they have not yet adopted.

A token change means editing `assets/tokens.css` and re-running the JavaScript
suite, which diffs it against `crystallineMuiTheme.js`, and the Python suite,
which checks the palette table in `design-principles.md`.

Changes to the design system belong here, not in a copy inside a project.
Project-specific rules go in the project-extensions section at the end of that
project's `crystalline.css`, and project knowledge goes in its redesign issue
document — never back into this skill. `tests/bv-redesign/test_neutrality.sh`
enforces that.
