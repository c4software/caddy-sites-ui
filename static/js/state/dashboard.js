// Dashboard (/): key figures of all sites, the sites by traffic, and the
// state of targets, certificates and blocks, as cards.

import { api, apiAll } from '../lib/api.js';
import { mergeOverview } from '../lib/merge.js';
import { countryName } from '../lib/format.js';
import { STAT_CLASSES, periods } from './stats.js';

/** Latest request of the dashboard: older answers are dropped */
let dashSeq = 0;

/** Key figures: label, value, previous value, colour of the bars, values per hour */
const TILES = [
  { key: 'total', label: 'Requêtes', color: '#10b981' },
  { key: 'refused', label: 'Refusées par Caddy', color: STAT_CLASSES[3].color, share: true },
  { key: 'errors', label: 'Erreurs serveur (5xx)', color: STAT_CLASSES[4].color, share: true },
  { key: 'p50', label: 'Temps de réponse médian' },
  { key: 'bytes', label: 'Volume envoyé' },
];

export const dashboard = () => ({
  /** Answer of /api/overview, period in hours */
  dash: null,
  dashHours: 24,

  async loadDash() {
    const seq = ++dashSeq;
    try {
      await this.ready;
      const url = `/api/overview?hours=${this.dashHours}`;
      const d = this.allMode ? mergeOverview(await apiAll(url, this.serverNames())) : await api('GET', url);
      if (!d) throw new Error('Aucun serveur ne répond');
      if (seq === dashSeq) this.dash = d;
    } catch (e) {
      if (seq === dashSeq) this.toast('Tableau de bord illisible', e);
    }
  },
  dashEnter() { this.loadDash(); },
  topCountries() { return ((this.dash && this.dash.countries) || []).filter((x) => x.cc).slice(0, 5); },
  dashPeriod(h) {
    this.dashHours = h;
    this.loadDash();
  },
  get dashPeriods() { return periods(this.dash?.max_hours || 24 * (this.info?.backlog_days || 7)); },

  /** Each tile: { label, text, sub, trend, bars, color } */
  get dashTiles() {
    const d = this.dash;
    if (!d) return [];
    const c = d.current;
    const p = d.previous;
    const pick = { total: [c.total, p.total], refused: [c.classes[3], p.classes[3]], errors: [c.classes[4], p.classes[4]], bytes: [c.bytes, p.bytes], p50: [c.p50, p.p50] };
    const perHour = {
      total: c.hours.map((h) => h.reduce((a, b) => a + b, 0)),
      refused: c.hours.map((h) => h[3]),
      errors: c.hours.map((h) => h[4]),
    };
    return TILES.map((t) => {
      const [now, before] = pick[t.key];
      let text = this.num(now);
      if (t.key === 'p50') text = this.msText(now);
      if (t.key === 'bytes') text = this.bytes(now || 0);
      const sub = t.share && c.total ? `${((now / c.total) * 100).toFixed(1)} % des requêtes` : t.key === 'p50' ? `90 % sous ${this.msText(c.p90)}` : '';
      // No trend while the log does not reach back over the previous period
      return { ...t, text, sub, trend: d.previous_complete ? this.trend(now, before) : '', bars: perHour[t.key] || null };
    });
  },

  /** Change from the period before, as text */
  trend(now, before) {
    if (now == null || !before) return '';
    const r = (now - before) / before;
    if (Math.abs(r) < 0.01) return '= période précédente';
    return `${r > 0 ? '▲' : '▼'} ${Math.abs(r * 100).toFixed(Math.abs(r) < 0.1 ? 1 : 0)} % vs période précédente`;
  },

  /** Height of a bar of a sparkline, in % */
  sparkH(v, bars) { return v ? Math.max(4, (v / Math.max(1, ...bars)) * 100) : 0; },
  hourLabel(i) {
    const start = this.dash.current.start ?? (Math.floor(Date.now() / 3600000) - (this.dash.current.hours.length - 1)) * 3600;
    const d = new Date((start + i * 3600) * 1000);
    return d.toLocaleString('fr-FR', { weekday: 'short', hour: '2-digit', minute: '2-digit' });
  },

  certCount(state) { return this.dash?.certs?.states?.[state] || 0; },
  /** Hosts whose certificate Caddy fails to obtain or renew */
  get certFailing() { return this.dash?.certs?.failing || []; },
  dashCountry(c) { return countryName(c.cc); },
  /** A site of the dashboard (`server` set for all servers) */
  openSite(row) {
    const s = this.sites.find((x) => x.name === (row.name || row.site) && x.server === (row.server || ''));
    if (s) this.openStats(s);
  },
  dashRowKey(x) { return (x.server || '') + '/' + (x.name || x.site) + (x.upstream || ''); },
});
