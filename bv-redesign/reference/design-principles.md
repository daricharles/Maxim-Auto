# Crystalline design principles

The contract both tracks implement. Read this before deciding anything; the
CSS track and the MUI track differ in mechanism and agree here.

The values are not proposals. They are what two shipped applications render,
transcribed, with the accessibility corrections recorded in the last section.

Contents:

- [1. The identity in one paragraph](#1-the-identity-in-one-paragraph)
- [2. Palette](#2-palette)
- [3. Token discipline](#3-token-discipline)
- [4. Typography](#4-typography)
- [5. Shell geometry](#5-shell-geometry)
- [6. Component vocabulary](#6-component-vocabulary)
- [7. Icons](#7-icons)
- [8. Dark mode](#8-dark-mode)
- [9. Dependency policy](#9-dependency-policy)
- [10. The accessibility corrections](#10-the-accessibility-corrections)

## 1. The identity in one paragraph

Deep navy, indigo and teal on a warm off-white. Glass cards floating on large,
soft, navy-tinted shadows. Headings set tight and heavy; micro-labels set small,
uppercase and widely tracked, which is the pairing that makes the system
recognisable at a glance. No gradients, no webfonts, no icon library, no
framework. There is no Bureau Veritas red anywhere in the system.

## 2. Palette

The canonical primary is **#000261**. Where an application carries `#00049E`
from an earlier brief, that application is realigned; the design system does not
fork.

| Role | Light | Dark |
|---|---|---|
| `--color-brand` primary | `#000261` | `#8b8eff` |
| `--color-brand-dark` | `#312e81` | `#a5a3f0` |
| `--color-brand-indigo` focus, hover, fills | `#4f46e5` | `#6c63ff` |
| `--color-brand-active` active, nav edge | `#4338ca` | `#6c63ff` |
| `--color-brand-teal` eyebrows, accent | `#007580` | `#00c4d6` |
| `--color-link` link and tab text | `#4f46e5` | `#8b8eff` |
| `--color-bg` page | `#fcf9f8` | `#111118` |
| `--color-surface` sidebar | `#f8fafc` | `#16161f` |
| `--color-card` glass | `rgba(255,255,255,.8)` | `rgba(28,28,39,.85)` |
| `--color-card-border` | `rgba(255,255,255,.3)` | `rgba(45,45,61,.5)` |
| `--color-card-opaque` modals, menus | `#ffffff` | `#1c1c27` |
| `--color-text` | `#1b1c1c` | `#e2e4ea` |
| `--color-text-heading` | `#1e1b4b` | `#e2e4ea` |
| `--color-text-secondary` | `#454654` | `#a0a3b5` |
| `--color-text-muted` | `#64748b` | `#8b90a8` |
| `--color-text-faint` | `#657288` | `#8288a8` |
| `--color-border` | `#e2e8f0` | `#2d2d3d` |
| `--color-input-bg` | `#f0eded` | `#22222e` |
| `--color-focus-ring` | `rgba(79,70,229,.2)` | `rgba(108,99,255,.3)` |

The warm off-white `#fcf9f8` is doing more work than it looks. A neutral white
page makes the whole system read as generic; that single degree of warmth
against the cold navy is most of the character.

**Shadows are navy-tinted, never black**: `rgba(0,2,97,.05 / .1 / .15 / .2)` in
light, plain black at higher alpha in dark, where a tint would only muddy.

**Greys** are the Tailwind slate ramp — `#e2e8f0 #f1f5f9 #64748b #94a3b8
#475569` — used as values, not as a framework.

**Semantic and badge tints** are pastel background with dark text in light, and
a low-alpha wash with a light text in dark. The full set is in `tokens.css`:
mint, amber, slate, locked, red, indigo, purple, plus the severity aliases
critical / high / medium / low / minimal. Critical, high and medium are `var()`
aliases of the purple, red and amber badges, so the dark block only redefines
low and minimal.

## 3. Token discipline

Every colour is a custom property in the `--color-*` namespace, defined once on
`:root` and overridden under `[data-theme="dark"]`. A component rule never names
a colour.

- A new colour is a new token in **both** blocks, named `--color-<domain>-<role>`.
- Radii come from `--radius` (4px), `--radius-card` (8px), `--radius-badge`
  (2px), `--radius-chip` (12px). Spacing from `--space-1..6` (4/8/12/16/24/32).
- Semantic aliases resolve through `var()`, so redefining the base token is
  enough and the dark block stays small.
- The foreground token travels with its background: `--color-btn-success-bg`
  and `--color-btn-success-text` are a pair, which is how the dark theme flips
  a label to dark without the rule knowing anything about themes.

## 4. Typography

`font-family: Arial, Helvetica, sans-serif`. No webfont, no `@font-face`, no
Google Fonts. Every control inherits the family rather than falling back to the
user agent's.

| Element | Size | Weight | Tracking |
|---|---|---|---|
| Body | 14px / 1.5 | 400 | — |
| Page title | 30px | 900 | −0.75px, in `--color-brand` |
| Card title | 18px | 700 | −0.45px |
| Modal title | 16px | 700 | — |
| Eyebrow | 10px | 700 | +3px, uppercase, teal |
| Micro-label (form label, sidebar section) | 11px | 700 | +2.2px, uppercase |
| Table head, group header | 10px | 700 | +2px, uppercase |
| Badge | 10px | 700 | +1px, uppercase |
| Small button | 11px | 700 | +1px, uppercase |

The rule underneath the table: **headings carry negative tracking, micro-labels
carry heavy positive tracking.** One is compressed and confident, the other is
spaced and quiet. Getting this backwards produces something that uses the right
colours and still looks wrong.

## 5. Shell geometry

- **Sidebar** 256px fixed, `--color-surface`, 1px right border. Brand tile with
  the logo, then the application name and "Bureau Veritas" beneath. A
  "Navigation" micro-label, then items at 12px/24px padding, 14px/500. The
  active item takes the active-surface background, weight 600, and a **4px right
  border** in `--color-brand-active`.
- **Topbar** 64px fixed, starting at `left: 256px`. `--color-surface-glass` with
  `backdrop-filter: blur(12px)`, 1px bottom border, 0/40px padding. It holds the
  hamburger (below 1024px), the theme toggle (32×32, radius 8), and the user
  chip (32px avatar, radius 12). Page actions do not live here.
- **Content** `margin-left: 256px`, `padding-top: 64px`, 40px inner padding,
  `max-width: 1280px`. Below 768px the inner padding drops to 24px/16px.
- **Below 1024px** the sidebar goes off-canvas: `translateX(-100%)`, a
  `--color-backdrop` scrim, Escape closes it, `aria-expanded` follows. It is
  never a mini rail — a 64px strip of icons is a different design.
- **Page header** an optional teal eyebrow above the `h1`, actions right-aligned.
  Breadcrumbs are opt-in and replace the header on hierarchical pages;
  `.breadcrumb-title` and `.page-title` are the same element, never both.
- **Standalone pages** — login, errors, confirmations — use a separate layout: a
  centred card over two 384px blurred blobs in opposite corners.

## 6. Component vocabulary

- **Glass card** `--color-card`, `backdrop-filter: blur(6px)`, 1px card border,
  radius 8, `0 25px 50px -12px var(--color-shadow)`, and an
  `@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter:
  blur(1px)))` arm falling back to the opaque surface (`gotchas.md` item 4).
- **Buttons** inline-flex, 8px/16px, radius 4, 14px/600, `transition: all .15s
  ease`. Primary is navy with a layered navy shadow and turns indigo on hover.
  Secondary is transparent with a border. Cancel is a warm grey. Small buttons
  are uppercase 11px. Disabled is `opacity: .5; pointer-events: none`.
- **Forms** inputs sit on `--color-input-bg` with a transparent border, radius 4,
  10px/14px padding, 15px text. There is **one** focus ring in the whole system:
  `border-color: var(--color-brand-indigo)` plus
  `box-shadow: 0 0 0 3px var(--color-focus-ring)`. A second focus treatment
  anywhere is a bug.
- **Tables** eyebrow-styled `th` on `--color-surface-subtle`, `td` at 16px/24px
  with a subtle top border, row hover on `--color-surface-hover`.
- **Badges** radius 2, 10px uppercase, a tinted background with dark text.
- **Alerts** radius 8. Framework flash messages render as toasts in one fixed
  `.toast-stack` column at `right: 32px; top: 80px`, so several stack instead of
  overlapping, each dismissed by a 5s CSS animation with no JavaScript.
- **Modals, menus, tabs** opaque surfaces, radius 8,
  `0 10px 30px -5px var(--color-shadow-lg)`, a `--color-backdrop` scrim. The
  active tab is indigo text over a 2px indigo underline.
- **Empty state** centred, 48px/24px padding, faint text, a 16px/700 title.

Signature effects: backdrop blur (12px topbar, 6px cards), soft large-offset
navy shadows, dashed borders for provisional affordances, and
`transition: all 0.15s ease` on anything interactive. No gradients, with one
sanctioned exception: the login top bar, which is a token so a project can
flatten it.

## 7. Icons

Inline SVGs only, Tabler outline shapes: `viewBox="0 0 24 24"`, `fill="none"`,
`stroke="currentColor"`, `stroke-width="2"`, round caps and joins, no `width` or
`height` attribute — size comes from CSS. 20px in the nav, 18px in buttons, 14px
in small buttons.

No icon font. No icon package. `assets/icons/` ships the 24 the shell and the
common vocabulary need; anything else is written by hand to the same contract.

## 8. Dark mode

`data-theme` on `<html>`, persisted in a cookie (`max-age=31536000`,
`SameSite=Lax`, `Secure` only on https) — never `localStorage`, because the
server has to read it to render the first paint correctly.

A blocking `<head>` script reads the cookie, falls back to
`prefers-color-scheme`, and sets the attribute before first paint. `color-scheme`
on `:root` makes native date pickers, scrollbars and select popups follow. A
`CustomEvent` broadcast lets canvas-based editors and islands re-theme live.

Details, and the failure modes, in `dark-mode.md`.

## 9. Dependency policy

The system adds nothing and removes plenty.

**Never**: a CSS framework, a webfont or `@font-face`, an icon font or icon
package, a preprocessor, a CSS-in-JS runtime for the design system itself.

**Keep**: behavioural JavaScript. A component bundle that supplies modal,
dropdown, collapse, tab and offcanvas *behaviour* stays and gets re-skinned;
its stylesheet goes. If a script reads a class, that class stays.

## 10. The accessibility corrections

The two shipped applications predate this check. A WCAG 2.1 AA sweep of every
pair in `contrast-pairs.json`, compositing each translucent surface over what is
actually behind it, found the fourteen failures below, in micro-labels, links,
progress fills and solid buttons. The system ships the
corrected values, so a re-run against either application proposes exactly this
set and nothing else.

| Token / rule | Was | Ratio | Now | Ratio |
|---|---|---|---|---|
| `--color-brand-teal` light (the eyebrow) | `#00a3b2` | 2.91 | `#007580` | 5.20 |
| `--color-text-faint` light (table heads) | `#94a3b8` | 2.45 | `#657288` | 4.64 |
| `--color-text-placeholder` light | `rgba(118,118,133,.6)` | 2.08 | `#5f6a7e` | 4.69 |
| `--color-error-text` light | `#dc2626` | 4.41 | `#c81e1e` | 5.24 |
| `--color-bar-green-text` light | `#059669` | 3.60 | `#047857` | 5.23 |
| `--color-bar-amber-text` light | `#d97706` | 3.04 | `#b45309` | 4.79 |
| `.btn-success` light | white on `#059669` | 3.77 | on `#047857` | 5.48 |
| `--color-text-muted` dark (over a card) | `#6b7089` | 3.53 | `#8b90a8` | 5.46 |
| `--color-text-faint` dark (over a card) | `#525770` | 2.43 | `#8288a8` | 4.95 |
| `--color-text-placeholder` dark | `rgba(107,112,137,.6)` | 2.01 | `#8b90a8` | 5.46 |
| `.btn-primary` dark | white on `#6c63ff` | 4.32 | on `#5b52e8` | 5.50 |
| link text dark | `#6c63ff` | 4.36 | `--color-link` `#8b8eff` | 6.63 |
| `.btn-success` dark | white on `#34d399` | **1.92** | `#062e22` on `#34d399` | 7.68 |
| progress fills light | `#10b981` / `#f59e0b` on the track | 2.06 / 1.74 | `#047857` / `#b45309` | 4.45 / 4.07 |

Two consequences worth knowing before someone "fixes" them back:

- **In light mode, faint and muted now sit close together.** That is what an AA
  ramp costs at 10px. The two-step distinction was only ever visible because the
  lighter step was unreadable.
- **The dark success button has dark text on a light green.** It looks unusual
  next to the other solid buttons and it is the only way that fill can carry a
  label at all.

Two things are deliberately *not* treated as failures. The focus *halo*
(`rgba(79,70,229,.2)` over the page, 1.35) is decoration; the indicator is the
indigo border at 5.40. And the input fill against a card (1.15) is not an SC
1.4.11 failure, because the control is identified by its fill and its focus
ring, not by that edge — though on a dense form it is worth setting
`--color-border-input` to `var(--color-border)`.

`contrast_check.py` enforces all of this. The shipped tokens pass it with an
empty allowlist, and that is the state to keep them in.
