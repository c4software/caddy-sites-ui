// Formatting and request classification shared by every view.
//
// Data read from the access log (host, path, User-Agent…) is never inserted
// as HTML: x-text in the templates, text nodes (el) elsewhere.

import { isLight } from './theme.js';

export const now = () => Date.now() / 1000;

export function flag(cc) {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return '';
  return String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

export function ago(ts) {
  const d = Math.max(0, now() - ts);
  if (d < 60) return `il y a ${Math.round(d)} s`;
  if (d < 3600) return `il y a ${Math.round(d / 60)} min`;
  if (d < 86400) return `il y a ${Math.round(d / 3600)} h`;
  return `il y a ${Math.round(d / 86400)} j`;
}

export const clock = (ts) => new Date(ts * 1000).toLocaleTimeString('fr-FR', { hour12: false });
export const size = (n) =>
  n < 1024 ? `${n} o`
  : n < 1048576 ? `${(n / 1024).toFixed(1)} Ko`
  : n < 1073741824 ? `${(n / 1048576).toFixed(1)} Mo`
  : `${(n / 1073741824).toFixed(2)} Go`;


/** Whether a site address covers a host of the log (`*.example.com`: one label below), as on the server */
export const covers = (site, host) => {
  if (!site.startsWith('*.')) return site === host;
  const dot = host.indexOf('.');
  return dot > 0 && host.slice(dot + 1) === site.slice(2);
};

/** A route parameter or a path as people read it (left as is when not valid) */
export function decode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

const REGIONS = (() => {
  try {
    return new Intl.DisplayNames(['fr'], { type: 'region' });
  } catch {
    return null;
  }
})();

/** Name of a country from its ISO code, in French by the browser (the code when it has none) */
export function regionName(cc) {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return '';
  try {
    return REGIONS?.of(cc.toUpperCase()) || cc;
  } catch {
    return cc;
  }
}

/** Name of a country of the statistics: code, or a kind of network */
export function countryName(cc) {
  if (cc === 'local') return 'Réseau local';
  if (cc === 'tailscale') return 'Tailscale';
  if (!cc) return 'Autres';
  if (cc === '?') return 'Pays inconnu';
  return `${flag(cc)} ${regionName(cc) || cc}`;
}
export const num = (n) => Number(n || 0).toLocaleString('fr-FR');

/** Host without scheme nor port, lower case: the key of per-host data */
/** …with its port when it is not 80 nor 443 (gitlab.example.com:5050 is another site) */
export const hostKey = (h) => String(h || '').replace(/^https?:\/\//, '').replace(/:(80|443)$/, '').toLowerCase();

/** Saved preferences; private browsing may refuse the storage: then nothing is kept */
export function stored(key) {
  try { return localStorage.getItem(key); } catch { return null; }
}
export function store(key, value) {
  try { localStorage.setItem(key, value); } catch { /* not kept */ }
}

/** DOM element without HTML: el('div', { class: 'x' }, 'text', child…) */
export function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'style') Object.assign(e.style, v);
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null && c !== false) e.append(c);
  return e;
}

/** Response classes: colour and labels */
export const CLASSES = {
  '2xx': { color: '#10b981', label: 'Succès (2xx)', short: '2xx' },
  '3xx': { color: '#3b82f6', label: 'Redirection (3xx)', short: '3xx' },
  '4xx': { color: '#f59e0b', label: 'Erreur client (4xx)', short: '4xx' },
  '403': { color: '#f43f5e', label: 'Refusé (403)', short: '403' },
  '429': { color: '#a855f7', label: 'Limite de débit (429)', short: '429' },
  '0': { color: '#ef4444', label: 'Connexion coupée (accès refusé)', short: 'coupé' },
  '5xx': { color: '#dc2626', label: 'Erreur serveur (5xx)', short: '5xx' },
};

export function statusClass(s) {
  if (s === 0) return '0';
  if (s === 403) return '403';
  if (s === 429) return '429';
  if (s < 300) return '2xx';
  if (s < 400) return '3xx';
  if (s < 500) return '4xx';
  return '5xx';
}

/** Answers that refuse: connection closed, forbidden, rate limited */
export const blocked = (s) => s === 0 || s === 403 || s === 429;
/** A request Caddy stopped itself: the application behind it gave no such answer */
export const stopped = (ev) => blocked(ev.status) && !ev.by_app;

export const KIND = {
  local: { color: '#2dd4bf', label: 'Réseau local' },
  tailscale: { color: '#a78bfa', label: 'Tailscale' },
  // Light grey on the dark theme, dark grey on the light one
  public: { get color() { return isLight() ? '#525252' : '#e4e4e7'; }, label: 'Internet' },
};

/** Where a request comes from, for a line of text */
export function where(ev, short) {
  if (ev.kind !== 'public') return KIND[ev.kind]?.label || '';
  const country = regionName(ev.cc) || ev.country;
  if (short) return `${flag(ev.cc)} ${ev.city || country || ''}`;
  return `${flag(ev.cc)} ${ev.city ? ev.city + ', ' : ''}${country || '?'}`;
}

export const dateTime = (ts) => new Date(ts * 1000).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'medium' });
