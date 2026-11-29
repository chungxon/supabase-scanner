// Applies the saved theme before first paint so the page does not flash.
// A separate file, not inline, because the CSP allows only 'self' scripts.
try {
  var saved = localStorage.getItem("theme");
  if (saved === "light" || saved === "dark") {
    document.documentElement.dataset.theme = saved;
  }
} catch (e) {
  // Storage blocked (private mode): fall back to the OS setting.
}
