// Statistics page of a site (/stats/<site>): requests per hour by class,
// response times, most requested paths, clients and countries.

import { api } from '../lib/api.js';
import { flag } from '../lib/format.js';
import { navigate } from './core.js';

/** Response classes, in the server's order; palette checked for colour-blind readers on the dark surface */
export const STAT_CLASSES = [
  { key: '2xx', label: 'Succès', color: '#10b981' },
  { key: '3xx', label: 'Redirections', color: '#3b82f6' },
  { key: '4xx', label: 'Erreurs client', color: '#d97706' },
  { key: 'refused', label: 'Refusées par Caddy', color: '#a855f7' },
  { key: '5xx', label: 'Erreurs serveur', color: '#ef4444' },
];

function decode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Latest request of the statistics: older answers are dropped */
let statsSeq = 0;

/** Periods offered: a day, and the whole history kept when longer */
export function periods(max) {
  return max > 24 ? [['24 h', 24], [max % 24 ? `${max} h` : `${max / 24} j`, max]] : [['24 h', 24]];
}

export const stats = () => ({
  STAT_CLASSES,
  /** Report of the site shown, period in hours */
  st: null,
  stHours: 24,
  stName: '',
  stTip: null,

  statsRoute(ctx) {
    this.stName = decode(ctx.params.site || '');
    this.st = null;
    this.stTip = null;
    this.loadStats();
  },

  async loadStats() {
    try {
      await this.ready;
    } catch {
      return;
    }
    const name = this.stName;
    const seq = ++statsSeq;
    try {
      const d = await api('GET', `/api/stats/${encodeURIComponent(name)}?hours=${this.stHours}`);
      if (seq === statsSeq) this.st = d;
    } catch (e) {
      if (seq === statsSeq) this.toast('Statistiques illisibles', e);
    }
  },

  statsPeriod(h) {
    this.stHours = h;
    this.stTip = null;
    this.loadStats();
  },

  openStats(s) { navigate(`/stats/${encodeURIComponent(s.name)}`); },
  get stSite() { return this.sites.find((s) => s.name === this.stName); },

  /** Periods offered: a day, and the whole history kept */
  get stPeriods() { return periods(this.st?.max_hours || 24 * (this.info?.backlog_days || 7)); },

  pct(n) {
    const t = this.st?.total;
    return t ? `${((n / t) * 100).toFixed(n / t < 0.1 ? 1 : 0)} %` : '—';
  },
  bytes(n) {
    if (n < 1e6) return `${(n / 1e3).toFixed(0)} ko`;
    if (n < 1e9) return `${(n / 1e6).toFixed(1)} Mo`;
    return `${(n / 1e9).toFixed(2)} Go`;
  },
  msText(v) { return v == null ? '—' : v < 1000 ? `${Math.round(v)} ms` : `${(v / 1000).toFixed(1)} s`; },

  // Chart: one stacked bar per hour

  get stMax() { return Math.max(1, ...(this.st?.series || []).map((p) => p.classes.reduce((a, b) => a + b, 0))); },
  barTotal(p) { return p.classes.reduce((a, b) => a + b, 0); },
  /** Height of a segment, % of the plot (12rem: segments under a pixel are not drawn, their gap would show more than them) */
  segHeight(n) { return (n / this.stMax) * 100; },
  /** Axis labels: every 6 hours over a day, every day otherwise */
  axisLabel(p, i) {
    const d = new Date(p.t * 1000);
    if (this.st.hours <= 48) return d.getHours() % 6 === 0 ? `${d.getHours()} h` : '';
    return d.getHours() === 0 || i === 0 ? d.toLocaleDateString('fr-FR', { weekday: 'short', day: 'numeric' }) : '';
  },
  showTip(p, ev) {
    const box = ev.currentTarget.closest('[data-plot]').getBoundingClientRect();
    const r = ev.currentTarget.getBoundingClientRect();
    const d = new Date(p.t * 1000);
    const end = new Date((p.t + 3600) * 1000);
    this.stTip = {
      // Tooltip 14rem wide, centred on the bar: kept inside the plot
      x: Math.max(114, Math.min(r.left - box.left + r.width / 2, box.width - 114)),
      title: `${d.toLocaleDateString('fr-FR', { weekday: 'short', day: 'numeric', month: 'short' })}, ${d.getHours()} h – ${end.getHours()} h`,
      total: this.barTotal(p),
      rows: STAT_CLASSES.map((c, i) => [c, p.classes[i]]).filter((x) => x[1]),
    };
  },

  countryName(c) {
    if (c.cc === 'local') return 'Réseau local';
    if (c.cc === 'tailscale') return 'Tailscale';
    if (!c.cc) return 'Autres';
    if (c.cc === '?') return 'Pays inconnu';
    return `${flag(c.cc)} ${c.name || c.cc}`;
  },
  /** Width of a row's bar in a top list */
  share(n, list) { return `${(n / Math.max(1, ...list.map((x) => x.count))) * 100}%`; },
});
