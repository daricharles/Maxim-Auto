/* Blocking <head> script: applies the saved theme before first paint.
 *
 * It MUST be loaded in <head>, before the stylesheet, with no defer and no
 * async. Deferred, or moved to the end of <body>, the page paints light first
 * and every navigation flashes.
 *
 * Rename the cookie to the application's own prefix. The cookie name and the
 * change event are written out at every site that uses them; rename all of
 * them together, and nothing else in these files needs editing:
 *   crystalline_theme        theme-init.js (read, below), theme-toggle.js
 *                            (write), crystallineMuiTheme.js (THEME_COOKIE)
 *   crystalline:themechange  theme-toggle.js (dispatch),
 *                            crystallineMuiTheme.js (THEME_CHANGE_EVENT)
 * plus any server-side read of the cookie and any listener the project adds
 * for the event. If the repository already has a theme cookie, adopt its name
 * instead of adding a second one.
 */
(function () {
  var match = document.cookie.match(/(?:^|;\s*)crystalline_theme=(\w+)/);
  var theme = match
    ? match[1]
    : (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light");
  document.documentElement.setAttribute("data-theme", theme === "dark" ? "dark" : "light");
})();
