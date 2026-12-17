# Migration map

The lookup table the page-by-page work lives in. Three blocks — Bootstrap,
Tabler, Tailwind — plus what to delete and what to leave strictly alone.

Work one template or route at a time and finish it. A half-migrated page in both
vocabularies is harder to reason about than either one whole.

Contents:

- [Leave alone — behavioural hooks](#leave-alone--behavioural-hooks)
- [Bootstrap 5](#bootstrap-5)
- [Tabler](#tabler)
- [Tailwind](#tailwind)
- [Inline styles](#inline-styles)
- [Icons](#icons)
- [Order of work](#order-of-work)

## Leave alone — behavioural hooks

These are read by JavaScript or by tests. Changing one is a functional change
wearing a styling change's clothes.

- `data-bs-*`, `data-toggle`, `data-target`, `aria-*`
- `.collapse`, `.collapsing`, `.fade`, `.show`, `.active` when a script toggles it
- `.modal`, `.modal-dialog`, `.modal-content`, `.offcanvas`, `.dropdown`,
  `.dropdown-menu`, `.nav-tabs`, `.tab-pane`
- every `id`, `name` and `for`
- any class a selector in the project's own JavaScript or tests matches

`crystalline-bootstrap.css` re-skins all of these in place. The markup does not
move.

Before deleting any class, grep for it in `*.js`, `*.py`, and the test suite.

## Bootstrap 5

| Bootstrap | Crystalline |
|---|---|
| `.card` + `.card-body` | `.card` + `.card-body` — same names, new look |
| `.card-title` | `.card-title` |
| `.btn .btn-primary` | `.btn .btn-primary` |
| `.btn .btn-secondary` | `.btn .btn-secondary` |
| `.btn .btn-outline-*` | `.btn .btn-secondary`, or `.btn-outline-sm` |
| `.btn .btn-light` / `.btn-link` | `.btn .btn-cancel` |
| `.btn-danger` / `.btn-success` | same names |
| `.btn-sm` | `.btn-sm` — now uppercase 11px |
| `.badge .bg-*` | `.badge .badge-<tint>` |
| `.table .table-striped` | `.table` — the system uses hover, not stripes |
| `.table-hover` | `.table` (built in) |
| `.form-group` | remove; the label and control are siblings |
| `.form-label`, `.form-control`, `.form-select` | same names |
| `.form-text`, `.invalid-feedback`, `.is-invalid` | same names |
| `.input-group` | `.input-group` |
| `.alert .alert-*` | `.alert .alert-*` |
| `.list-group`, `.list-group-item` | same names |
| `.spinner-border` | `.spinner-border` |
| `.container`, `.container-fluid` | remove — `.main-content-inner` owns the width |
| `.row`, `.col-*` | keep only with the grid-compat file; otherwise flex or grid |
| `.text-muted` | remove; `color: var(--color-text-muted)` in a rule |
| `.text-center`, `.mb-3`, `.p-2`, `.d-flex` … | remove; express it in a rule |
| `.bg-light`, `.bg-white`, `.border` | remove; the card supplies the surface |
| `.shadow`, `.shadow-sm` | remove; the card supplies the shadow |
| `.navbar`, `.nav-pills` | replaced by the shell |

The names that stay the same are not laziness: keeping the class name means the
markup and any JavaScript reading it survive a redesign that changes everything
visible about them.

## Tabler

Tabler is Bootstrap underneath, so the table above applies, plus:

| Tabler | Crystalline |
|---|---|
| `.page`, `.page-wrapper`, `.page-body` | the shell |
| `.page-header`, `.page-title` | `.page-header`, `.page-title` |
| `.page-pretitle` | `.eyebrow` |
| `.card-sm`, `.card-stacked` | `.card` |
| `.btn-action` | `.btn-action` |
| `.avatar` | `.avatar` |
| `.datagrid`, `.datagrid-item` | `.datagrid` |
| `.empty`, `.empty-title` | `.empty`, `.empty-title` |
| `.status-dot` | `.status-dot` |
| `.bg-*-lt` tints | `.badge-<tint>` |
| `<i class="ti ti-*">` | an inline SVG from `assets/icons/` |

**`icon-tabler-*` on an inline `<svg>` is not Tabler.** It is the target state:
the shipped applications carry those class names on hand-written SVGs with no
Tabler stylesheet anywhere. Leave them.

## Tailwind

There is no class-for-class mapping, because that is the point: utilities in
markup are what the system replaces with named components. The migration is
per-block, not per-class.

| Utility cluster | Becomes |
|---|---|
| `bg-white rounded-lg shadow p-6` | `.card` + `.card-body` |
| `text-2xl font-bold` on a page heading | `.page-title` |
| `text-xs uppercase tracking-wide text-gray-500` | `.eyebrow` or a micro-label |
| `px-4 py-2 rounded bg-blue-600 text-white` | `.btn .btn-primary` |
| `border rounded px-3 py-2` on an input | `.form-control` |
| `bg-green-100 text-green-800 text-xs rounded px-2` | `.badge .badge-mint` |
| `divide-y`, `hover:bg-gray-50` on a table | `.table` |
| `flex items-center gap-2` as layout | keep as a rule, using `var(--space-*)` |
| `dark:` variants | delete — `[data-theme]` owns dark mode now |

Remove `tailwind.config.*`, the `@tailwind` directives and the dependency once
the last utility is gone. Do not remove them while utilities remain: a page
styled by classes that no longer resolve is worse than one that was not migrated.

## Inline styles

`style="..."` goes. If a value cannot be expressed with an existing class, add a
rule to the project-extensions section, using `var()`. An inline colour is
invisible to dark mode and to the contrast check, which is exactly the class of
bug the token system exists to make impossible.

## Icons

Any icon font (`<i class="fa-*">`, `<i class="bi-*">`, `<i class="ti-*">`,
`<span class="material-icons">`) becomes an inline SVG: `viewBox="0 0 24 24"`,
`fill="none"`, `stroke="currentColor"`, `stroke-width="2"`, no `width` or
`height`. Take it from `assets/icons/` or draw it to the same contract.

Remove the font files and the `@font-face` blocks once the last glyph is gone.

## Order of work

1. The shell, proven in both themes.
2. The highest-traffic page, end to end, as the pattern.
3. The rest, in the Scope table's order.
4. Deletions last, after a grep proves nothing references what is going.

Mark each row `done` in the issue document as you go. It is the only thing that
makes a large diff reviewable.
