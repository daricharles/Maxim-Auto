# The shell, server-rendered

For Django, Jinja, Flask, static sites and anything else that assembles HTML on
the server. The skeletons are in `templates/shell/`; this file says how to fit
them to a project.

The skeletons are Django templates and render on Django only. On Jinja2 or
another engine, translate the tags: `extends`, `block` and `include` carry
over, but `{% load %}`, `{% static %}`, `{% comment %}` and the messages loop do
not. On a static site, drop the tags and keep the structure.

Contents:

- [Files](#files)
- [Order in <head>](#order-in-head)
- [The two bases](#the-two-bases)
- [Sidebar](#sidebar)
- [Topbar](#topbar)
- [Content](#content)
- [Flash messages](#flash-messages)
- [Behavioural JavaScript](#behavioural-javascript)
- [Static sites and other frameworks](#static-sites-and-other-frameworks)
- [Before migrating any page](#before-migrating-any-page)

## Files

```
static/css/tokens.css            the palette
static/css/crystalline.css       the system
static/css/crystalline-bootstrap.css     only with a behavioural bundle
static/css/crystalline-grid-compat.css   only while .row/.col-* survive
static/js/theme-init.js          blocking, in <head>
static/js/theme-toggle.js
static/js/sidebar-toggle.js
static/img/bureauveritas_logo_light.png
static/img/bureauveritas_logo_dark.png

templates/shell/base.html        the authenticated shell
templates/shell/sidebar.html
templates/shell/topbar.html
templates/shell/standalone.html  login, errors, confirmations
```

Put them where the project already puts such things. The paths above are a
default, not a requirement.

## Order in `<head>`

```html
<script src="{static}/js/theme-init.js"></script>   <!-- blocking, first -->
<link href="{static}/css/tokens.css" rel="stylesheet">
<link href="{static}/css/crystalline.css" rel="stylesheet">
```

Tokens before the system, always: `crystalline.css` is `var()` references from
top to bottom and renders unstyled without them. The script before both, and
blocking — see `dark-mode.md`.

## The two bases

`base.html` is the authenticated shell: sidebar, topbar, content column.
`standalone.html` is for pages outside it — login, logout, errors, confirmation
screens, public forms.

They share nothing. Trying to serve both from one base, with a conditional
sidebar, is how a sidebar ends up on the login page of every application that
has tried it. Two files, fifteen lines of duplication, no conditionals.

## Sidebar

Replace the example nav with the project's real routes, wrapped in whatever
permission checks it already uses. Keep:

- the brand tile: both logos, the application name, "Bureau Veritas" beneath;
- the "Navigation" micro-label above the list;
- one `.sidebar-nav-item` per destination, with an inline SVG and a label.

Marking the active item: the CSS keys off `.active`, and how you decide which
one is active is the project's business. The simplest approach that works
everywhere is a single `active` value in the template context, compared by name.
A `request.resolved_route`-style check works too. Whatever you pick, it has to
be right on every page, because a sidebar with nothing active looks broken.

Sections: a longer navigation takes more than one `.sidebar-nav-label` group.
Do not add collapsing until there are enough items to need it.

## Topbar

Three things: the hamburger (CSS hides it above 1024px), the theme toggle, the
user chip. Page-level actions belong in the page header — a topbar that collects
actions becomes a second, worse navigation.

Both the moon and the sun SVG stay in the DOM; CSS shows one per theme.

The user chip is a `<span>` when there is nothing to open, and a dropdown when
there is a logout route. Do not ship a dropdown that opens an empty menu. Its
second line is the `{{USER_SUBTITLE}}` placeholder — a role or a team, whatever
the project's user model has; Django's stock `User` has none, so delete the
line rather than invent a field.

The hamburger's `aria-controls` names the sidebar's `id` (`app-sidebar`). Keep
the two in step if either is renamed: `sidebar-toggle.js` uses them to make the
closed off-canvas sidebar `inert` and to move focus in and back.

## Content

The first element in `<body>` is a skip link to `<main id="main">`; keep both.
`base.html` provides the page-header block and the content block. A page
supplies a title, optionally an eyebrow, optionally header actions, and its
content. It should not need to know about the shell at all.

## Flash messages

Django:

```html
{% if messages %}
  <div class="toast-stack">
    {% for message in messages %}
      <div class="alert alert-{{ message.level_tag }} alert-toast" role="alert">
        <p class="mb-0">{{ message }}</p>
      </div>
    {% endfor %}
  </div>
{% endif %}
```

Flask is `get_flashed_messages(with_categories=True)` and produces the same
markup. Keep `role="alert"`, and keep the `.alert-danger, .alert-error` alias in
the CSS — Django's tag is `error` while the class contract is `danger`.

The `.toast-stack` wrapper is what stacks several messages; without it they
overlap at the same coordinates.

## Behavioural JavaScript

If the markup carries `data-bs-*`, keep the bundle, delete its stylesheet, and
link `crystalline-bootstrap.css`, which supplies the structural rules the
bundle's JavaScript expects, already skinned. The markup does not change.

If it does not, delete the bundle too. A later need for a disclosure or a dialog
is `<details>` or `<dialog>`, not a re-added framework.

A different behavioural library — Alpine, Stimulus, htmx — stays, and gets its
equivalent structural rules written in the project-extensions section, tokens
only. Do not port Bootstrap's class names onto it.

## Static sites and other frameworks

Everything above holds with the template tags removed. The only real work is
that a static site has no server to read the theme cookie, so the blocking
script is doing all of it — which it already does.

## Before migrating any page

Prove the shell as `SKILL.md` step 4 describes: the grep checks first, then —
only if a development server is already reachable — a light and a dark
screenshot at desktop width and below 1024px, actually viewed. Without
screenshots, hand the user this checklist and record the shell as
`needs human check`:

- reload with the cookie set to `dark`: no light frame;
- sidebar 256px, topbar 64px starting at `left: 256px`;
- below 1024px: the hamburger appears, the sidebar slides in over a backdrop,
  Escape and the backdrop both close it, focus moves in and back,
  `aria-expanded` follows;
- the logo swaps;
- a native `<select>` and a date input are dark in dark mode.

Fix the shell here. Every page migrated after this inherits whatever is wrong
with it.
