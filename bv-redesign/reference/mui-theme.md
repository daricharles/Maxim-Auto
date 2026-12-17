# The MUI theme

`assets/crystallineMuiTheme.js` is the Crystalline system expressed as MUI theme
options. This file says how to drop it into a project and what MUI 7 will do to
you along the way.

- [What it exports](#what-it-exports)
- [Adopting it](#adopting-it) — white-label patches, the merge gotcha
- [Spacing](#spacing)
- [The theme cookie and event](#the-theme-cookie-and-event)
- [The palette slots](#the-palette-slots)
- [Typography](#typography)
- [Things MUI 7 will do to you](#things-mui-7-will-do-to-you)
- [Migrating an existing form](#migrating-an-existing-form)
- [What does not come from here](#what-does-not-come-from-here)

## What it exports

| Export | What it is |
|---|---|
| `crystallineTokens` | `{ light, dark, space, radius, font }`. Keys are custom-property names minus `--`, so `crystallineTokens.light['color-brand']` and `var(--color-brand)` grep alike. |
| `crystallineThemeOptions(opts)` | **theme options, not a theme.** The caller runs `createTheme`. |
| `crystallineCssVarsObject({ light, dark })` / `crystallineCssVarsText({ light, dark })` | the `:root` and `[data-theme="dark"]` blocks, each with an optional token patch |
| `crystallineSx` | `eyebrow`, `microLabel`, `glassCard`, `focusRing`, `badge(tint)` |
| `THEME_COOKIE`, `THEME_CHANGE_EVENT`, `resolveInitialMode`, `applyThemeMode`, `readThemeCookie`, `themeInitSnippet` | the dark-mode primitives; the functions take `{ cookie, event }` options that default to the two constants |
| `BADGE_TINTS`, `SEVERITY_TINTS` | the tint names |

`opts` is `{ mode, tokens, emitCssVariables, glassCards }`.

### It imports nothing, deliberately

Every tint MUI's `alpha()` or `darken()` would derive already exists as a token,
so the module needs no `@mui/material`. That buys three things: the test suite
runs with no `node_modules`, the server-rendered track can import it to generate
`tokens.css`, and there is no chance of the theme and the stylesheet drifting
because one of them derived a colour the other did not.

If you find yourself adding an import to compute a shade, add a token instead.

### Values, not var() strings

MUI gets resolved colours. `alpha()`, `getContrastRatio()` and the palette
augmentation cannot parse `var(--x)`, and a theme full of var() strings fails at
the first component that tries to lighten one.

`var()` strings are for things MUI does not own — see `third-party-widgets.md`.

## Adopting it

**A greenfield or full adoption:**

```jsx
const theme = useMemo(() => createTheme(crystallineThemeOptions({ mode })), [mode]);
```

**An application with its own theme factory** — `createTheme` deep-merges its
arguments left to right, so no extra dependency:

```jsx
const theme = useMemo(
  () => createTheme(crystallineThemeOptions({ mode }), appThemeOptions(mode)),
  [mode],
);
```

**A white-label application** patches tokens; everything re-derives:

```jsx
createTheme(crystallineThemeOptions({ mode, tokens: { 'color-brand': '#1A3E7D' } }))
```

The palette, every component override and the emitted CSS variables all read
from the patched token bag, so one line changes the whole system consistently.

A flat patch is for the `mode` being built: it lands in the palette and in that
mode's CSS block (`:root` in light, `[data-theme="dark"]` in dark), which is the
only block the page reads while that mode is active. A brand usually needs a
different value per mode, so pass one patch per mode instead — both CSS blocks
take theirs on every build, and the palette takes the one for `mode`:

```jsx
const brand = {
  light: { 'color-brand': '#1A3E7D' },
  dark: { 'color-brand': '#9FB4FF' },
};
createTheme(crystallineThemeOptions({ mode, tokens: brand }));
themeInitSnippet(brand);                       // same shape, for index.html
crystallineCssVarsObject(brand);               // same shape, for <GlobalStyles>
```

Only colour tokens patch. Spacing, radii and font stacks are fixed by the
system.

### The merge gotcha

`createTheme`'s deep merge means an application slot that defines
`MuiButton.styleOverrides.root` replaces only the keys it names — it does not
wipe Crystalline's `contained`. But a `styleOverrides` value expressed as a
**function** replaces the Crystalline function wholesale for that slot.

So: application-side overrides should be objects. When one has to be a function,
spread the corresponding `crystallineSx` fragment into it.

## Spacing

The theme sets no `spacing`, so MUI's default 8px unit stays: `p: 2` is 16px,
`<Stack spacing={2}>` is 16px, exactly as before adoption. Adopting the theme
rescales nothing that already exists.

The system's own lengths never go through the spacing unit. Component overrides
state px, and every `crystallineSx` fragment states its lengths as px
**strings** — `sx` multiplies a bare number on a margin, padding or `gap` by the
spacing unit and a bare `borderRadius` by `shape.borderRadius` (4), so
`gap: 6` there would render 48px and `borderRadius: 8` 32px. Follow the same
rule in application `sx`: `mb: 1` means 8px, and a system length such as the
eyebrow's 4px is written `'4px'`.

The `--space-*` scale (4, 8, 12, 16, 24, 32) is for plain CSS. In `sx`, 8, 16,
24 and 32 are `1`, `2`, `3`, `4`; 4 and 12 are `0.5` and `1.5`.

## The theme cookie and event

`THEME_COOKIE` (`crystalline_theme`) and `THEME_CHANGE_EVENT`
(`crystalline:themechange`) are the React track's copy of the names
`theme-init.js` and `theme-toggle.js` use. When the redesign renames the cookie
to the application's prefix, or adopts an existing theme cookie, **rename these
two constants as well** — they are the only two lines in the module a project
edits. A page that runs both tracks, or a server that reads the cookie, splits
the theme in two if any of the four places disagrees; the repository's
`tests/bv-redesign/run_tests.mjs` checks the shipped files agree.

When the module is vendored unedited, pass the names instead. Every function
takes them as options, defaulting to the constants:

```jsx
const names = { cookie: 'acme_theme', event: 'acme:themechange' };
resolveInitialMode(names);
readThemeCookie(names);
applyThemeMode(next, names);
themeInitSnippet({ ...brand, cookie: names.cookie });
```

Pass them at **every** call site; one call left on the default reads or writes
the stock cookie. Renaming the constants has no such failure mode, which is why
it is the default route.

## The palette slots

`palette.sidebar` (17 keys) and `palette.header` (6) are not MUI concepts. They
exist so the shell reads `theme.palette.sidebar.activeBackground` instead of
branching on `palette.mode` in every component — which is how the reference
implementation ended up with roughly forty ternaries in two files.

Both resolve for the mode being built. `palette.crystalline` carries the whole
resolved token bag for one-off `sx`.

## Typography

`fontSize: 14` is load-bearing. It rebases MUI's rem arithmetic so unstyled
components sit on the 14px scale; without it every `Chip`, `Tab` and
`FormHelperText` drifts back to a 16px rhythm and the 14px body reads as the
exception.

The eyebrow is a **custom variant**. In plain JavaScript that needs no module
augmentation — the TypeScript ceremony people remember is a TypeScript
requirement:

```jsx
<Typography variant="eyebrow">Section</Typography>
```

`variantMapping: { eyebrow: 'div' }` is already set. `overline` is repurposed as
the 11px micro-label.

## Things MUI 7 will do to you

**Chip colours.** MUI validates unknown palette colours, so the tints key on a
`data-tint` attribute, which is always forwarded and never validated:

```jsx
<Chip data-tint="mint" label="Active" />
<Box sx={crystallineSx.badge('critical', mode)}>Critical</Box>
```

**The focus outline thickens.** MUI's default is a 2px outline on focus. The
override resets `borderWidth: 1` inside `&.Mui-focused`; removing that line
brings back a focus ring that is subtly not the system's.

**Paper is opaque on purpose.** It backs `Dialog`, `Menu`, `Popover` and
`Autocomplete`. Blurring it recreates the stacking-context trap that the CSS
track needs `:has(.modal.show)` to escape. Glass belongs on `Card`.

**Backdrops come in two kinds.** `Dialog` and a temporary `Drawer` show a
scrim; `Menu`, `Select` and `Popover` render an **invisible** backdrop that only
catches the outside click. The override colours `root` from `--color-backdrop`
for the mode, and restates `invisible: { backgroundColor: 'transparent' }`,
because a `root` colour from the theme outranks MUI's own invisible rule and
would dim the page behind every dropdown. An application override on
`MuiBackdrop.root` needs the same pair.

**CardHeader's typography props are deprecated.** The theme sets
`slotProps.title` / `slotProps.subheader`, which `CardHeader` reads from
`@mui/material` 6.4; on an older version the defaults are ignored and headers
fall back to MUI's own variants. Theme defaults for `slotProps` win over a
per-instance `titleTypographyProps` or `subheaderTypographyProps`, so an
existing `<CardHeader titleTypographyProps={{ variant: 'h6' }} />` quietly
renders `h5`. Move those instances to `slotProps={{ title: { variant: 'h6' } }}`
(`npx @mui/codemod@latest deprecations/card-header-props <path>` does it).

**Dark Paper gets an overlay.** MUI lightens `Paper` by elevation in dark mode
via `backgroundImage`. The overrides set `backgroundImage: 'none'`; without it
the card surface stops matching the token.

**Scoped CssBaseline.** With `applyOnlyOnChildren`, the `:root` block will not be
emitted. Pass `emitCssVariables: false` and put
`crystallineCssVarsObject()` into a `<GlobalStyles>` instead.

**Two sources of palette truth.** Emit the CSS variables from `MuiCssBaseline`
*or* from a static `tokens.css` link, never both. When both exist the later
injection wins, which is usually the JavaScript one and usually not the file
someone just edited.

## Migrating an existing form

The biggest visible change in an existing MUI application is that labels stop
floating. The system puts an 11px uppercase micro-label above the field, and the
override makes `InputLabel` static to match.

Expect existing forms to look wrong until their markup catches up: a floating
label that has been made static overlaps a placeholder. Migrate forms page by
page rather than expecting the theme alone to finish the job, and drop
placeholders that were standing in for labels.

## What does not come from here

Icons. The system ships inline SVGs; the theme never adds
`@mui/icons-material`. If an application already depends on it, the redesign
does not remove it — that is a separate piece of work with its own risk — but no
new icon comes from a package.
