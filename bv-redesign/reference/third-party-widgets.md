# Third-party widgets

Libraries the project keeps — a select, a toast, an editor, a data grid — ship
hard-coded light colours and stay white when the theme flips. This is how they
are brought into the system.

Contents:

- [The rule](#the-rule)
- [The escalation ladder](#the-escalation-ladder)
- [react-select](#react-select)
- [Toast libraries](#toast-libraries)
- [Code editors](#code-editors)
- [Data grids](#data-grids)
- [Native controls](#native-controls)
- [Charts](#charts)
- [What not to do](#what-not-to-do)

## The rule

**A widget gets `var(--color-*)` strings, never colours resolved in JavaScript.**

A CSS variable re-resolves when the `data-theme` attribute changes. A widget
styled with variables therefore follows the toggle with **no re-render, no
context and no event listener** — which matters because an island is often
mounted by its own `createRoot` with no provider above it, and because a widget
that re-renders to change colour lags visibly behind the toggle.

Prerequisite: the `:root` / `[data-theme="dark"]` block must exist in the
document — from a `tokens.css` link in a hybrid application, or from
`MuiCssBaseline` in a React-only one. Never both; see `gotchas.md` D15.

## The escalation ladder

Work down it; stop at the first rung that applies.

**1. It takes a style object.** Pass var() strings.

**2. It only takes class names.** Write a scoped CSS block using the variables.
Some libraries' own stylesheet loads after yours, so the override needs extra
specificity — usually the library's container class plus its element class.

**3. It owns a canvas or its own theme registry.** It cannot read CSS at all.
Resolve the tokens once with `getComputedStyle`, register a theme, and
re-register on the `themechange` event.

**4. It is built from MUI.** The theme already covers it. Bridge only what
escapes.

## react-select

`assets/islands/reactSelectStyles.js` is the worked example — copy it in and
import it.

```jsx
<Select styles={selectStyles} menuPortalTarget={document.body} />
```

`menuPortalTarget` is not optional inside a glass card: the card's
`backdrop-filter` creates a stacking context that clips the menu. The style
object already sets `menuPortal: { zIndex: 1055 }` to match the ledger in
`gotchas.md` B.

The control uses `--color-input-bg` with `--color-border-input`, and focus is
the system's single ring: `--color-brand-indigo` plus
`0 0 0 3px var(--color-focus-ring)`. There is an `invalidSelectStyles` variant
for the error state.

## Toast libraries

Rung 2. Most of them expose their own custom properties, which makes this a
mapping rather than an override:

```css
.Toastify__toast-container .Toastify__toast {
  background: var(--color-card-opaque);
  color: var(--color-text);
  border: 1px solid var(--color-border);
  border-radius: var(--radius);
  box-shadow: 0 4px 12px var(--color-shadow-lg);
}
```

The container class is there for specificity: the library's bundled CSS loads
after the project's and wins otherwise.

`notistack` is better handled by giving it MUI `Alert` content, so it inherits
the theme's alert styling instead of being re-skinned.

## Code editors

Rung 3. A canvas-based editor cannot read a CSS variable, so resolve once and
re-register on the event:

```js
const token = (name) =>
  getComputedStyle(document.documentElement).getPropertyValue(`--${name}`).trim();

function defineThemes(monaco) {
  ['light', 'dark'].forEach((mode) => {
    monaco.editor.defineTheme(`crystalline-${mode}`, {
      base: mode === 'dark' ? 'vs-dark' : 'vs',
      inherit: true,
      rules: [],
      colors: { 'editor.background': token('color-card-opaque') },
    });
  });
}

document.addEventListener('<app>:themechange', (event) => {
  monaco.editor.setTheme(`crystalline-${event.detail.theme}`);
});
```

Resolve the tokens **after** the theme attribute is set, or the first
registration captures the wrong palette.

## Data grids

A MUI-based grid (`material-react-table` and similar) is rung 4: the theme's
`MuiTableCell`, `MuiTableRow` and pagination overrides already apply. Bridge
only what the library styles itself:

- `muiTablePaperProps={{ elevation: 0 }}` so it does not stack a second Paper
  surface inside a Card;
- its own container props for the `--color-border-subtle` dividers.

Do not re-specify head cells and body cells through the library's props. They
are already themed, and two sources of truth for a table is worse than none.

## Native controls

Nothing to do beyond `color-scheme` on `:root`, which the token blocks already
carry. That is what makes native date popups, scrollbars and select dropdowns
follow the theme.

## Charts

Charting libraries take colours as values, so rung 3 applies: resolve the tokens
with `getComputedStyle` and re-resolve on the event. Use the semantic tokens —
`--color-bar-green`, `--color-bar-amber`, `--color-bar-red` — which already have
the per-theme values that give a fill 3:1 against its own track. Do not invent a
chart palette; if more series colours are needed, add tokens in both blocks.

## What not to do

- Do not fork a library's stylesheet to change its colours. It becomes the
  project's to maintain, and the next upgrade silently reverts it.
- Do not pass `theme.palette.x.main` to a non-MUI widget. It resolves once, at
  render, and stops following the attribute.
- Do not add a library to solve a styling problem. Every library kept is a
  surface that has to be re-themed on the next redesign too.
