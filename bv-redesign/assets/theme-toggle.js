/* The topbar theme toggle.
 *
 * The attribute on <html> is the single source of truth; the cookie only
 * persists it. A cookie rather than localStorage because the server has to read
 * it to render the first paint in the right theme -- localStorage is invisible
 * to it, which is what makes a theme "flash" on every navigation.
 *
 * The CustomEvent is for anything that cannot follow a CSS variable on its own:
 * a canvas-based editor, a charting library, a React island holding its own
 * palette. See reference/third-party-widgets.md.
 *
 * The cookie name and the event name here are two of several copies; the full
 * list of sites to rename together is in theme-init.js.
 */
document.addEventListener("DOMContentLoaded", function () {
  var button = document.getElementById("theme-toggle");
  if (!button) return;

  button.addEventListener("click", function () {
    var isDark = document.documentElement.getAttribute("data-theme") === "dark";
    var next = isDark ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);

    /* Secure only on https. An unconditional Secure flag is dropped silently on
       a plain-http development server, and the theme stops persisting locally
       with nothing to show why. */
    var secure = location.protocol === "https:" ? ";Secure" : "";
    document.cookie =
      "crystalline_theme=" + next + ";path=/;max-age=31536000;SameSite=Lax" + secure;

    document.dispatchEvent(
      new CustomEvent("crystalline:themechange", { detail: { theme: next } })
    );
  });
});
