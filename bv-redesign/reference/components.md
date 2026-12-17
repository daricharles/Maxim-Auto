# Component recipes

One entry per component, in the order the stylesheet defines them, so this file
and `assets/crystalline.css` can be read side by side. Each entry gives the
markup contract — the classes and the structure the CSS expects — and says when
to use it. The CSS itself ships; it is not repeated here.

The numbers are in `design-principles.md`. What is here is the shape.

Contents:

- [Page header](#page-header)
- [Glass card](#glass-card)
- [Buttons](#buttons)
- [Badges](#badges)
- [Tables](#tables)
- [Forms](#forms)
- [Alerts and toasts](#alerts-and-toasts)
- [List groups](#list-groups)
- [Small components](#small-components)
- [Standalone pages](#standalone-pages)
- [Modals, menus, tabs](#modals-menus-tabs)
- [Adding a component](#adding-a-component)

## Page header

```html
<div class="page-header">
  <div class="page-header-content">
    <div class="eyebrow">Section</div>       <!-- optional -->
    <h1 class="page-title">Page title</h1>
  </div>
  <a class="btn btn-primary">Action</a>
</div>
```

`.page-header` is flex and `.page-header-content` is the title column, so the
actions sit beside the title and wrap under it on a narrow viewport. No grid
classes: the header lays out without `crystalline-grid-compat.css`, which is a
migration aid and is not installed on a fresh project.

The eyebrow is the teal micro-label that says where you are. Use it when the
page belongs to a section; skip it when the title is self-evident. On a
hierarchical page, `.breadcrumb-bar` replaces the whole header — never a
breadcrumb *and* a page title, they are the same 30px navy element.

## Glass card

```html
<div class="card">
  <div class="card-header">
    <h3 class="card-title">Title</h3>
    <div class="card-subtitle">Optional context</div>
    <div class="card-actions"><button class="btn btn-sm">Edit</button></div>
  </div>
  <div class="card-body">…</div>
  <div class="card-footer">…</div>
</div>
```

The default container for everything. `.card-header` is optional; a card that is
just content does not need a title bar. `.card-group` lays several out with
consistent gaps.

Do not nest a card in a card. Two levels of glass reads as a rendering artifact,
and the inner one's blur creates a second stacking context — see `gotchas.md` A.

## Buttons

| Class | Use |
|---|---|
| `.btn .btn-primary` | the one action the page exists for |
| `.btn .btn-secondary` / `.btn-default` | everything else |
| `.btn .btn-cancel` | dismiss, go back, close |
| `.btn .btn-danger` | destructive, and only destructive |
| `.btn .btn-success` | confirm a positive outcome; rare |
| `.btn .btn-sm` | uppercase micro-button, inside cards and table rows |
| `.btn-action` | icon only, no chrome until hover |

One primary per view. A screen with three navy buttons has no primary action.

Icons go inside the button element and are sized by CSS: 18px normally, 14px in
`.btn-sm`. Do not set `width` or `height` on the SVG.

## Badges

```html
<span class="badge badge-mint">Active</span>
<span class="badge sev-high">High</span>
```

Tints: `mint amber slate locked red indigo purple`. Severity aliases:
`sev-critical sev-high sev-medium sev-low sev-minimal`. `.badge-sm` for a
denser row.

A badge is a state, not a label. If it never changes, it is not a badge.

## Tables

```html
<div class="table-responsive">
  <table class="table table-vcenter">
    <thead><tr><th>Column</th></tr></thead>
    <tbody>
      <tr class="table-group-header"><td colspan="3">Group</td></tr>
      <tr><td>Cell</td></tr>
    </tbody>
  </table>
</div>
```

`th` is an eyebrow: 10px, 700, uppercase, wide tracking, faint. Wrap wide tables
in `.table-responsive`; a table that overflows its card is the most common
layout break in a migration.

## Forms

```html
<label class="form-label" for="name">Name</label>
<input class="form-control" id="name" name="name">
<div class="form-text">Helper text</div>
<div class="invalid-feedback">What went wrong</div>

<div class="form-actions">
  <button class="btn btn-primary">Save</button>
  <button class="btn btn-cancel">Cancel</button>
</div>
```

- Labels sit **above** the field, as the 11px uppercase micro-label. Never a
  floating label; never a placeholder standing in for a label.
- One focus ring for the whole system. If a control needs focus styling, it uses
  that ring, not a new one.
- `.is-invalid` on the control, `.invalid-feedback` next to it.
- `.form-check` / `.form-switch` for booleans, `.form-selectgroup` for a small
  set of mutually exclusive choices rendered as pills.
- Selects get an inline data-URI chevron with a dark-mode variant. Do not add a
  positioned icon element for it.

### Searchable select

`assets/searchable-select.js` replaces a select-enhancement library. Install it
only where one is being removed, or where a list is long enough to need search —
a short list keeps the native element, which is better on every axis.

```html
<select class="form-select" data-searchable multiple>…</select>
```

```html
<script type="module">
  import Select from '{static}/searchable-select.js';
  document.querySelectorAll('select[data-searchable]').forEach(Select);
</script>
```

The native element stays in the DOM, hidden, and remains the value: every pick
writes back to it and dispatches a bubbling `change`, so form serialisation,
autosave listeners, htmx triggers and `select.value` readers keep working. That
property is why the swap is safe; do not replace it with something that owns the
value itself.

## Alerts and toasts

```html
<div class="alert alert-info" role="alert">…</div>
<div class="toast-stack">
  <div class="alert alert-success alert-toast" role="alert">Saved</div>
</div>
```

`.alert` is an inline notification. `.alert-toast` is the modifier that makes it
a top-right toast, dismissed by a CSS animation after five seconds with no
JavaScript. Put toasts in one `.toast-stack`, which holds the fixed position and
stacks them; a lone `.alert-toast` places itself, and two of them overlap.

Keep the `.alert-danger, .alert-error` alias: Django's message tag is `error`
while the class contract is `danger`, and that one alias is the difference
between a themed and an unstyled error.

A toast has `pointer-events: none`, so it must never contain the only copy of an
action or a link.

## List groups

For a vertical list of navigable or selectable rows — a table with one column is
usually a list group. `.list-group-item-action` for clickable rows, `.active`
for the current one, `.list-group-header` for a section break.

## Small components

| Class | Use |
|---|---|
| `.avatar`, `.avatar-sm` | user image or initials, radius 12 |
| `.status-dot` | inline state marker |
| `.spinner-border` | in-place loading |
| `.datagrid` | label/value pairs in a card |
| `.empty`, `.empty-title`, `.empty-subtitle` | a list with nothing in it |
| `.dropzone` | file drop target; dashed border, provisional by design |
| `.progress`, `.progress-bar` | a proportion; `-amber` / `-red` modifiers |
| `.tooltip` | short explanatory text |
| `.panel-info` | a quieter alternative to `.alert-info` |

The empty state is worth spending a minute on. A centred icon, a 16px/700 title
and one faint line beats a blank card, and it is where most migrations quietly
lose polish.

## Standalone pages

```html
<div class="standalone-layout">
  <div class="card standalone-card">
    <div class="card-body">
      <div class="standalone-icon">…</div>
      <h1>Sign in</h1>
    </div>
  </div>
</div>
```

Login, logout, errors, confirmations. A separate base template that inherits
nothing from the app shell — see `shell-server-rendered.md`.

The login extras (`.login-top-bar`, `.login-card`, `.login-brand`) ship and are
optional. The gradient bar is the one gradient the system sanctions, and it is a
token: a project that wants a flat bar redefines `--color-login-bar` and changes
nothing else.

## Modals, menus, tabs

These come from the behavioural bundle, if the project has one, and are skinned
by `crystalline-bootstrap.css`. Keep the markup and its `data-*` hooks exactly
as they are; only the presentation changes.

A modal rendered inside a card needs the escape hatch in `gotchas.md` A2. It is
already in the shipped CSS, but a new blurred surface will need its own.

## Adding a component

Derive it from what exists: reuse the glass card, the eyebrow, the one focus
ring, the existing shadow scale. A second shadow scale, a second focus
treatment, or a second radius rhythm is how a design system stops being one.

New rules go in the **project extensions** section at the end of the project's
`crystalline.css`, using `var()` only. A new colour is a new token in both
theme blocks.
