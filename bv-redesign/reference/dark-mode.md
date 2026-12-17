# Dark mode

One mechanism, both tracks. Get this working before migrating any page: every
later page inherits it, and retrofitting it is far more work than fitting it.

Contents:

- [The contract](#the-contract)
- [The blocking script](#the-blocking-script)
- [React](#react)
- [Following the OS, but only until the user chooses](#following-the-os-but-only-until-the-user-chooses)
- [The change event](#the-change-event)
- [Native widgets](#native-widgets)
- [The logo](#the-logo)
- [Verifying](#verifying)

## The contract

1. `data-theme` on `<html>`, always set explicitly to `light` or `dark`.
2. Persisted in a cookie, never `localStorage`.
3. A **blocking** `<head>` script applies it before first paint.
4. `prefers-color-scheme` is the fallback, used only until the user chooses.
5. `color-scheme` on `:root` so native widgets follow.
6. A `CustomEvent` announces changes for anything that cannot follow a CSS
   variable on its own.

### Why the attribute is always set

The original vanilla implementation *removed* the attribute for light. That
works for `[data-theme="dark"]` selectors and breaks everything that reads the
current theme: a `MutationObserver` sees a removal rather than a value, and an
island that starts before the toggle has ever run sees nothing at all. Setting
it explicitly costs nothing and makes the attribute a value rather than a flag.

### Why a cookie and not localStorage

The server has to be able to read the theme. A server-rendered page that does
not know the theme paints light, then corrects itself — which is exactly the
flash the blocking script exists to prevent. `localStorage` is invisible to the
server, scoped to one origin, and unavailable during server-side rendering.

Cookie attributes: `path=/; max-age=31536000; SameSite=Lax`, plus `Secure` only
when `location.protocol === "https:"`. An unconditional `Secure` is dropped
silently on a plain-http development server.

## The blocking script

```html
<script src="{static}/js/theme-init.js"></script>
<link rel="stylesheet" href="{static}/css/tokens.css">
```

In `<head>`, before the stylesheet, with no `defer` and no `async`. This is the
one script in the system that must not be optimised: deferred, or moved to the
end of `<body>`, and every navigation flashes light first.

It is eight lines. Inline it if a project's CSP makes an external script awkward
— but then the nonce applies to it too.

## React

The React track adds one thing: an anti-flash `<style>` next to the script.

```html
<style>
  html[data-theme='dark'], html[data-theme='dark'] body { background-color: #111118 !important; }
  html[data-theme='light'], html[data-theme='light'] body { background-color: #fcf9f8 !important; }
</style>
```

This is not redundant with the tokens. `CssBaseline` paints `body` from
`palette.background.default` through a `<style>` element Emotion injects *after*
this one, so without it the first paint is the wrong colour even though the
attribute is already correct. `themeInitSnippet()` in `crystallineMuiTheme.js`
emits both, with the values read from the tokens.

Keeping MUI in sync: make the attribute the source and React the observer.

```jsx
const [mode, setMode] = useState(() => document.documentElement.dataset.theme || resolveInitialMode());

useEffect(() => {
  const observer = new MutationObserver(() =>
    setMode(document.documentElement.dataset.theme || 'light'));
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  return () => observer.disconnect();
}, []);

const theme = useMemo(() => createTheme(crystallineThemeOptions({ mode })), [mode]);
```

Pushing one way from React instead — setting the attribute and never listening —
looks simpler and breaks the mixed case: a toggle in a server-rendered header,
or in another island, changes the attribute and MUI never notices.

## Following the OS, but only until the user chooses

```js
useEffect(() => {
  if (readThemeCookie()) return undefined;        // the user decided; stop following
  const query = window.matchMedia('(prefers-color-scheme: dark)');
  const onChange = (event) => {
    document.documentElement.dataset.theme = event.matches ? 'dark' : 'light';
  };
  query.addEventListener('change', onChange);
  return () => query.removeEventListener('change', onChange);
}, []);
```

The cookie check is the whole point. Without it, a user who picked light watches
the application go dark at sunset.

## The change event

```js
document.dispatchEvent(new CustomEvent('<app>:themechange', { detail: { theme: next } }));
```

For anything that cannot follow a CSS variable: a canvas-based editor, a
charting library with its own palette registry, an island that resolved colours
once at mount. Everything that *can* follow a variable should — see
`third-party-widgets.md`.

Namespace the event with the application's name, the same way the cookie is
namespaced, and use the name the repository already has if it has one.

## Native widgets

```css
:root { color-scheme: light; }
[data-theme="dark"] { color-scheme: dark; }
```

Two lines that make date pickers, scrollbars, select popups and form controls
follow the theme. They are the first declaration in each token block because
they are the easiest thing in the system to leave out and the hardest to
attribute when something looks wrong.

## The logo

Both images stay in the DOM and CSS chooses:

```css
.logo-dark { display: none; }
[data-theme="dark"] .logo-light { display: none; }
[data-theme="dark"] .logo-dark { display: block; }
```

All three rules. Swapping the `src` in JavaScript flashes on load.

## Verifying

The grep-checkable half — the init script blocking and first in `<head>`,
`color-scheme` in both token blocks, all three logo rules, `Secure` conditional
— is checked by the agent. The rest needs a browser; unless screenshots were
taken and viewed, it goes to the user as a checklist:

- Set the cookie to `dark` and hard-reload: no light frame, at any point.
- Toggle with a network-throttled reload: still no flash.
- In dark mode, open a native date input and a `<select>`: both dark.
- Toggle while an editor or a third-party widget is open: it follows without a
  reload.
- Clear the cookie, change the OS preference: the page follows. Set the cookie,
  change it again: the page does not.
