# The shell, React

The same geometry as the server-rendered shell, built from MUI components. Read
`mui-theme.md` first; this file assumes the theme is in place.

- [One component, one coupling](#one-component-one-coupling)
- [Conventions](#conventions)
- [Sidebar](#sidebar)
- [Header](#header)
- [Layout](#layout)
- [Footer](#footer)
- [Standalone pages](#standalone-pages)
- [Icons](#icons)
- [Dark mode](#dark-mode)

## One component, one coupling

The skill ships no React shell component: `assets/` holds the theme, not JSX.
The redesign **writes** the shell into the project — a `CrystallineShell.jsx`
(any name the project's conventions prefer) composed from the `Sidebar`,
`Header` and `Footer` described below, laid out as in [Layout](#layout).

Give it an injection surface, so it drops into a React Router application, an
app-directory application, or a plain Vite SPA without knowing which it is in.
The props below are the shape to write, not an API to import:

```jsx
// a call site of the project's own CrystallineShell; its body is the Layout below
<CrystallineShell
  brand={{ title: 'Application', subtitle: 'Bureau Veritas', logoLight, logoDark }}
  nav={[{ label: 'Navigation', items: [{ key, label, href, icon }] }]}
  activeKey={/* the caller resolves this from its own router */}
  renderLink={({ href, children, onNavigate }) => (
    <Link to={href} onClick={onNavigate}>{children}</Link>
  )}
  user={{ name, secondary }}
  onThemeToggle={toggle}
  footer={<Footer />}
>
  {children}
</CrystallineShell>
```

`renderLink` is the only router coupling in the whole shell. The adapters are
one line each:

| Router | `renderLink` |
|---|---|
| React Router | ``({ href, children }) => <Link to={href}>{children}</Link>`` |
| app-directory | ``({ href, children }) => <Link href={href}>{children}</Link>`` |
| none | ``({ href, children }) => <a href={href}>{children}</a>`` |

`activeKey` is resolved by the caller too. The shell does not read the URL; a
shell that knows about routing is a shell that only works in one application.

## Conventions

`Styled…` components are declared at **module top level**, never inside a render
function. A `styled()` call inside the component body re-creates the component
class on every render and thrashes Emotion's cache — it is easy to do by
accident and the symptom is a vague slowness, not an error.

`sx` for one-offs, styled components for structure. PropTypes on every
component.

## Sidebar

`styled(Drawer)`, `SIDEBAR_WIDTH = 256`, read from `theme.palette.sidebar.width`.

- `variant={isDesktop ? 'permanent' : 'temporary'}` with
  `useMediaQuery(theme.breakpoints.up('md'), { noSsr: true })`, and
  `ModalProps={{ keepMounted: true }}`.
- Paper: `palette.sidebar.background`, `backgroundImage: 'none'`, no border
  except a 1px right border in `sidebar.divider`, a 4px scrollbar using
  `sidebar.scrollbarThumb`.
- Brand tile: 36px, opaque surface, 1px border, radius 4. Title 17px/900/−0.45 in
  `sidebar.textActive`; subtitle 10px/700 uppercase, 2px tracking, faint.
- Section label: `<Typography variant="overline">`, padding `24px 24px 16px`.
- Item: `12px 24px`, 14px/500, `sidebar.textInactive`, icons 20px,
  `transition: all .15s ease`. Active takes `sidebar.activeBackground`, weight
  600, `sidebar.textActive`, and a **4px left border** in `sidebar.page`.

**Two documented divergences from the CSS track**, both deliberate:

- The active accent sits on the **left** here and on the **right** there. A
  Drawer's own idiom is a left accent, and fighting it costs more than the
  inconsistency does.
- MUI's `md` breakpoint is 900px; the CSS track goes off-canvas at 1024px. Set
  `breakpoints.values.md = 1024` to converge them if an application runs both.

## Header

`styled(Box)`, **not `AppBar`**. AppBar brings a toolbar with its own height,
padding and elevation, all of which have to be undone.

64px, `position: sticky`, `top: 0`, `zIndex: 90` (the ledger's topbar row in
`gotchas.md`), background
`palette.header.background`, `backdropFilter: palette.header.blur` (12px — the
shell reads through it at a distance the cards do not), a 1px bottom border in
`header.border`, padding `0 40px` dropping to `0 16px` below `md`.

Add the `@supports not ((backdrop-filter: blur(1px)) or
(-webkit-backdrop-filter: blur(1px)))` arm falling back to
`header.backgroundOpaque`. Every blurred surface needs its own.

Contents, right-aligned: hamburger (`display: { xs: 'inline-flex', md: 'none' }`),
theme toggle (32×32, radius 8, moon/sun SVG swap), user chip with a 32px avatar
at radius 12.

## Layout

The body of the project's `CrystallineShell`:

```jsx
<ThemeProvider theme={theme}>
  <CssBaseline />
  <Sidebar />
  <Box sx={{ ml: { xs: 0, md: `${SIDEBAR_WIDTH}px` }, isolation: 'isolate', minWidth: 0 }}>
    <Header />
    <StyledMain>{children}</StyledMain>
    <Footer />
  </Box>
</ThemeProvider>
```

`minWidth: 0` is not decoration: without it a wide table inside a flex column
refuses to shrink and the whole page scrolls sideways. `isolation: 'isolate'`
keeps the content column's stacking contexts to itself.

`StyledMain`: padding 40px, dropping to 24px/16px below `sm`, `maxWidth: 1280`.

## Footer

`© Bureau Veritas <year>`, plus a version if the application shows one. 55px
minimum height, the surface colour, 13px muted.

## Standalone pages

Login, errors and confirmations get `<StandalonePage>`: a centred card over two
384px `filter: blur(50px)` blobs in opposite corners. It renders outside the
shell — no Drawer, no Header — for the same reason the server-rendered track has
two base templates.

## Icons

An `icons.jsx` with one wrapper, drawn to the contract in `icons.md`:

```jsx
const Icon = ({ children, ...rest }) => (
  <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
       stroke="currentColor" strokeWidth={2} strokeLinecap="round"
       strokeLinejoin="round" aria-hidden="true" {...rest}>
    <path stroke="none" d="M0 0h24v24H0z" fill="none" />
    {children}
  </svg>
);
```

No `width`, `height` or `size` prop: the container sizes the icon, so the same
component is 18px in a button and 20px in the nav without being told. The theme
already does this for `Button` (`& svg` 18px, 14px small) and `Alert` (20px);
the shell's styled components state their own, matching the CSS track — nav
items `& svg` 20px, the theme toggle 16px, the hamburger 20px. An icon
placed anywhere else gets its size from its parent's `sx`, e.g.
`sx={{ '& svg': { width: 16, height: 16 } }}`.

The paths come from `assets/icons/`, so both tracks draw the same shapes. The
shell never adds `@mui/icons-material`; if an application already has it, the
redesign leaves it alone but takes no new icon from it.

## Dark mode

In `dark-mode.md`. The short version: the `data-theme` attribute is the source
of truth, React observes it with a `MutationObserver` rather than owning it, and
the anti-flash snippet goes in `index.html` before the module bundle.
