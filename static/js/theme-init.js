// Theme set before the first paint: the saved choice, else the system's.
// Loaded as a classic script in <head>; the page's state reads the class.
(function () {
  var saved = null;
  try { saved = localStorage.getItem('theme'); } catch (e) { /* private mode */ }
  var light = saved ? saved === 'light' : matchMedia('(prefers-color-scheme: light)').matches;
  document.documentElement.classList.toggle('light', light);
})();
