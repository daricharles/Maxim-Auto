/* Off-canvas sidebar for narrow screens: the topbar hamburger (only visible
   below 1024px, see crystalline.css section 16) slides the sidebar in as an
   overlay; the backdrop or Escape closes it.

   Off-canvas, a closed sidebar is only translated out of view, so it is also
   made inert: otherwise Tab walks through links nobody can see. At 1024px and
   up it is the permanent navigation and never inert. The media query must
   match the one in crystalline.css. */
document.addEventListener("DOMContentLoaded", function () {
  var btn = document.getElementById("sidebar-toggle");
  if (!btn) return;
  var sidebar =
    document.getElementById(btn.getAttribute("aria-controls")) ||
    document.querySelector(".sidebar");
  var backdrop = document.querySelector(".sidebar-backdrop");
  var offCanvas = window.matchMedia("(max-width: 1024px)");

  function isOpen() {
    return document.body.classList.contains("sidebar-open");
  }

  function syncInert() {
    if (sidebar) sidebar.toggleAttribute("inert", offCanvas.matches && !isOpen());
  }

  /* returnFocus: closing by Escape or the backdrop hands focus back to the
     hamburger, or it is left on an element that has just gone inert */
  function setOpen(open, returnFocus) {
    document.body.classList.toggle("sidebar-open", open);
    btn.setAttribute("aria-expanded", open ? "true" : "false");
    syncInert();
    if (open && sidebar) {
      var first = sidebar.querySelector("a[href], button:not([disabled])");
      if (first) first.focus({ preventScroll: true });
    } else if (returnFocus) {
      btn.focus();
    }
  }

  btn.addEventListener("click", function () {
    setOpen(!isOpen(), true);
  });
  if (backdrop) {
    backdrop.addEventListener("click", function () {
      setOpen(false, true);
    });
  }
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && isOpen()) setOpen(false, true);
  });

  // widening past the breakpoint closes the overlay and lifts the inert
  offCanvas.addEventListener("change", function () {
    if (!offCanvas.matches && isOpen()) setOpen(false, false);
    else syncInert();
  });
  syncInert();
});
