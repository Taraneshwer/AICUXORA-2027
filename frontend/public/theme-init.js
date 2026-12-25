(function () {
  try {
    var saved = localStorage.getItem("firmscope-theme");
    var dark =
      saved === "dark" ||
      (saved !== "light" && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", dark);
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", dark ? "#0B2226" : "#0A3339");
  } catch (_) {
    // Ignore storage or matchMedia access restrictions.
  }
})();
