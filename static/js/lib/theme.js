// Light or dark theme: the `light` class on <html> (set by /js/theme-init.js),
// read by the canvas views that cannot use CSS classes.

export const isLight = () => document.documentElement.classList.contains('light');

/** Sets the theme, remembers it, and tells the views drawn in JS */
export function setTheme(light) {
  document.documentElement.classList.toggle('light', light);
  try {
    localStorage.setItem('theme', light ? 'light' : 'dark');
  } catch { /* private mode */ }
  window.dispatchEvent(new CustomEvent('themechange', { detail: { light } }));
}
