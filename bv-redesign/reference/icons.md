# Icons

Twenty-four inline SVGs: the six the shell cannot be built without, and the
vocabulary the components use. Every one is a Tabler outline shape.

## The contract

```html
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
     stroke="currentColor" stroke-width="2" stroke-linecap="round"
     stroke-linejoin="round" aria-hidden="true">
  <path stroke="none" d="M0 0h24v24H0z" fill="none"/>
  <!-- the shape -->
</svg>
```

No `width` or `height` attribute: size comes from CSS, so an icon inside a
button is 18px and the same file inside the nav is 20px without being edited.
`stroke="currentColor"` is what makes an icon inherit its container's colour
and follow the theme with no rule of its own.

The leading zero-size path is Tabler's own spacer. Keep it; it keeps the
optical bounds identical across the set.

## Adding one

Draw it to the contract above, or take the path data from any Tabler outline
icon. Never add an icon package, an icon font, or an SVG sprite sheet -- the
dependency policy has no exception for icons, and a sprite sheet reintroduces
the fill/stroke coupling that `currentColor` removes.

## The set

| Icon | Group | Used for | Typical px |
|---|---|---|---|
| `menu-2` | shell | topbar hamburger, below 1024px | 20 |
| `moon` | shell | theme toggle, shown in light mode | 16 |
| `sun` | shell | theme toggle, shown in dark mode | 16 |
| `logout` | shell | user menu | 18 |
| `chevron-down` | shell | dropdown and disclosure caret | 16 |
| `x` | shell | close a dialog, remove a chip | 16 |
| `layout-dashboard` | nav | overview or home destination | 20 |
| `settings` | nav | configuration | 20 |
| `users` | nav | people, teams, roles | 20 |
| `file-text` | nav | documents, records | 20 |
| `book` | nav | reference, guide | 20 |
| `clipboard-text` | nav | templates, forms, checklists | 20 |
| `plus` | action | create | 18 |
| `edit` | action | edit in place | 18 |
| `trash` | action | delete; pair with .btn-danger | 18 |
| `search` | action | search field affordance | 18 |
| `download` | action | export, download | 18 |
| `external-link` | action | leaves the application | 14 |
| `copy` | action | copy to clipboard | 18 |
| `filter` | action | filter a table or list | 18 |
| `alert-triangle` | feedback | warning alert | 20 |
| `circle-check` | feedback | success alert, completed state | 20 |
| `info-circle` | feedback | info alert, help | 20 |
| `lock` | feedback | locked or read-only state | 18 |

The six in the **shell** group are not optional: the topbar and sidebar
templates reference them directly. The rest are a starting vocabulary -- a
project will need more, and writing them is the intended path.
