# Gotchas

Everything that cost a day the first two times. Walk this list at the end of a
redesign; each item is symptom, cause, fix, and most of them can be checked with
a grep rather than an opinion.

Contents:

- [A. Stacking contexts created by backdrop-filter](#a-stacking-contexts-created-by-backdrop-filter)
- [B. The z-index ledger](#b-the-z-index-ledger)
- [C. Dark mode](#c-dark-mode)
- [D. React and MUI](#d-react-and-mui)
- [E. Print, motion and the rest](#e-print-motion-and-the-rest)

## A. Stacking contexts created by backdrop-filter

The single largest source of bugs in this system. `backdrop-filter` creates a
stacking context, and a stacking context changes what `position: fixed` means
for everything inside it.

**1. A dropdown inside a card renders behind the next card.**
The card's blur scopes the menu's `z-index` inside the card, so a later sibling
paints over it.
Fix, shipped: `.card:has(.dropdown-menu.show), .card:has(.searchable-select.open)
{ z-index: 10 }`. Without `:has()` support, toggle a class on the card from the
same code that opens the menu.

**2. A fixed modal rendered inside a card covers the card, not the viewport —
and sits under the body-level backdrop.**
Same cause: `fixed` now positions against the card.
Fix, shipped: `.card:has(.modal.show) { backdrop-filter: none; -webkit-backdrop-filter: none }`.
Both properties. Dropping only the unprefixed one leaves the context alive in
Safari, where the bug then survives every test on a Linux CI.

**3. A select popup, date picker or React menu is clipped.**
A card ancestor with `overflow: hidden`, plus the blur context.
Fix: render it in a portal — `menuPortalTarget={document.body}` with
`menuPortal: { zIndex: 1055 }` — or use the native control.

**4. Text on a card looks smudged on Windows or Firefox.**
Compositing, not your CSS.
Fix: the `@supports not ((backdrop-filter: blur(1px)) or
(-webkit-backdrop-filter: blur(1px)))` arm swaps to `--color-card-opaque`.
**Every new blurred surface needs its own arm.** There is no global fallback,
and this is the most commonly forgotten line in the system. Test both
properties: Safari shipped the `-webkit-` form nine years before the unprefixed
one, and a one-armed query sends every one of those versions down the fallback
path with a blur that already works — an opaque fill on top of it.

**5. The card's shadow disappears.**
A large soft shadow under a translucent surface gets eaten. Keep the shadow on
the card itself, never on a child.

Grep: every `backdrop-filter` should have a matching `@supports not
((backdrop-filter` nearby — with the `-webkit-` arm in it — and
`:has(.modal.show)` must be present.

## B. The z-index ledger

Pick from this list; never invent a value. A new fixed element "works" right up
until a modal opens.

| Layer | z-index |
|---|---|
| card lifted for an open menu | 10 |
| topbar | 90 |
| sidebar | 100 |
| dropdown menu | 1000 |
| `.fixed-top` / `.fixed-bottom` (compat sheet) | 1030 |
| offcanvas backdrop / sidebar backdrop | 1040 |
| offcanvas / off-canvas sidebar | 1045 |
| modal backdrop | 1050 |
| modal, and portalled React menus | 1055 |
| tooltip | 1070 |
| toast | 9999 |

Grep: `grep -o "z-index: *[0-9]*" | sort -u` and compare against this table.

On the React track the header takes the topbar's 90, and everything MUI layers
itself — temporary Drawer 1200, Modal, Menu and Popover 1300, Tooltip 1500 —
keeps MUI's own scale, which the theme leaves untouched. The 1000–1070 rows
above apply to the CSS track and to portalled non-MUI widgets.

## C. Dark mode

Each item is one line here; the mechanism and the reasons are in
`dark-mode.md`.

**6. A white flash on every page load.** `theme-init.js` is not a blocking
script in `<head>` before the stylesheet. `defer`, `async` or a move to the end
of `<body>` all bring the flash back.

**7. The theme is lost after a login redirect or on another subdomain.** It was
stored in `localStorage`. Use the cookie.

**8. The theme silently stops persisting in local development.** `Secure` was
hard-coded; on `http://localhost` the browser drops the cookie. `Secure` only
when `location.protocol === "https:"`.

**9. Native date pickers, scrollbars and select popups stay light.**
`color-scheme` is missing from one of the two token blocks.

**10. An embedded editor or island keeps the old theme until reload.** It read
the theme once at mount and does not subscribe to the change event.

**11. A third-party React widget stays white.** It ships hard-coded hex; style it
with `var(--color-*)` strings, per `third-party-widgets.md`.

**12. The dark logo never appears.** One of the three logo rules is missing, or
JavaScript swaps the `src`.

**13. Dark badges look washed out in a modal but fine on a card.** Expected: the
dark badge fills are `rgba()` over different surfaces, and `contrast_check.py`
measures against the darker of the two.

## D. React and MUI

**14. Every MUI style is missing in production, and only in production.**
A Content-Security-Policy without `'unsafe-inline'`: Emotion injects `<style>`
elements with no nonce and the browser drops them.
Fix, no new dependency: a `document.createElement` shim in the same blocking
head script, stamping the nonce on every `<style>` any library creates. The
alternative is `createCache({ nonce })` plus `<CacheProvider>`, which needs
`@emotion/cache` as a direct dependency — and needs the nonce in **both**
places, or the second wave of injected styles is still blocked.

**15. MUI and the plain CSS disagree by one shade.** The token blocks are
emitted twice, by `MuiCssBaseline` and by a `tokens.css` link; see
`mui-theme.md`. Pick one.

**16. A toggle fired outside React does not re-theme MUI.** React sets the
attribute and never observes it; `dark-mode.md` has the observer.

**17. Inputs grow a floating label again.**
MUI's default. The system puts the micro-label above the field.
Fix: `MuiInputLabel` with `shrink: true`, `position: static`, `transform: none`,
and `legend { display: none }` on the notched outline.

## E. Print, motion and the rest

**18. Every printed page has an empty 256px left gutter and a 64px top gap.**
The shell offsets are never reset for print. This was a real gap in the shipped
stylesheet, where the entire print block was one `display: none` rule.
Fix, shipped: the print block resets `.main-content`, `.main-content-inner` and
flattens `.card`.

**19. Badges and alerts print as white boxes.**
User-agent default.
Fix, shipped: `print-color-adjust: exact` on them, since the tint carries the
meaning.

**20. The toast animates for a user who asked for reduced motion.**
The 5s slide is also the dismissal, so it cannot simply be removed.
Fix, shipped: under `prefers-reduced-motion`, the toast keeps its duration while
every other transition collapses.

**21. Tab reaches links in a closed off-canvas sidebar.**
`translateX(-100%)` moves it off screen but leaves it focusable.
Fix, shipped: below 1024px `sidebar-toggle.js` sets `inert` on the closed
sidebar, moves focus into it on open and back to the hamburger on Escape or a
backdrop click. It needs the sidebar's `id` and the hamburger's
`aria-controls`; grep that both are present and match. Focus is not trapped
inside the open sidebar — the backdrop covers the page, but Tab can still leave
it. Report that rather than passing it silently.

**22. A `hidden` attribute stops working.**
`display: flex` in a component rule beats the user agent's `[hidden]` rule.
Fix: `[hidden] { display: none !important }`, or do not use `hidden` on a flex
component.
