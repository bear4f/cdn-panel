'use strict';
// Runs before the page is drawn, so a dark page never flashes white.
(() => {
  const dark = matchMedia('(prefers-color-scheme: dark)'), root = document.documentElement;
  const read = () => { try { return localStorage.getItem('theme') || 'auto'; } catch { return 'auto'; } };
  const paint = () => { const t = read(); root.dataset.theme = t === 'auto' ? (dark.matches ? 'dark' : 'light') : t; };
  dark.addEventListener('change', paint);
  addEventListener('storage', paint);
  window.theme = { read, set(v) { try { localStorage.setItem('theme', v); } catch { /* private window: lasts until reload */ } paint(); if (read() !== v) root.dataset.theme = v === 'auto' ? (dark.matches ? 'dark' : 'light') : v; } };
  paint();
})();
