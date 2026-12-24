// Detail page of a site (/site/<site>): its actions, its configuration, and
// its statistics (requests per hour by class, response times, most requested
// paths, clients and countries).

import { api } from '../lib/api.js';
import { countryName, covers, decode, hostKey, size, store, stored } from '../lib/format.js';
import { live, nextId } from '../lib/live.js';

/** Response classes of the statistics, in the server's order (403, 429 and
 * closed connections together): their own palette, checked for colour-blind
 * readers side by side in a stacked bar, unlike the feed's CLASSES */
export const STAT_CLASSES = [
  { key: '2xx', label: 'Succès', color: '#10b981' },
  { key: '3xx', label: 'Redirections', color: '#3b82f6' },
  { key: '4xx', label: 'Erreurs client', color: '#d97706' },
  { key: 'refused', label: 'Refusées par Caddy', color: '#a855f7' },
  { key: '5xx', label: 'Erreurs serveur', color: '#ef4444' },
];

/** Latest request of the statistics: older answers are dropped */
let statsSeq = 0;
/** Same for the requests of the site */
let logSeq = 0;
/** Requests kept in the site's panel */
const SITE_LOG = 100;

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
  /** The site file shown as text */
  siteRaw: false,

  statsRoute(ctx) {
    const name = decode(ctx.params.site || '');
    if (this.leaveAll(name, '/site/' + encodeURIComponent(name))) return;
    if (name !== this.stName) this.siteRaw = false;
    this.stName = name;
    this.st = null;
    this.stTip = null;
    this.loadStats();
    this.loadSiteCerts();
    if (this.siteLogOpen) this.loadSiteLog();
  },

  /** Last requests of the site, live (newest first) */
  siteLog: [],
  siteLogPaused: false,
  /** Panel shown (kept from one visit to the next) */
  siteLogOpen: stored('site-log') === 'open',
  toggleSiteLog() {
    this.siteLogOpen = !this.siteLogOpen;
    store('site-log', this.siteLogOpen ? 'open' : 'closed');
    if (this.siteLogOpen) this.loadSiteLog();
  },
  /** Hosts of the site as the log names them */
  get siteLogHosts() { return (this.stSite?.hosts || []).map(hostKey); },
  siteLogMatch(ev) {
    const h = hostKey(ev.host);
    return this.siteLogHosts.some((s) => covers(s, h));
  },
  async loadSiteLog() {
    const seq = ++logSeq;
    this.siteLog = [];
    try {
      await this.ready;
      if (this.allMode) return;
    } catch {
      return;
    }
    const hosts = this.siteLogHosts;
    if (!hosts.length || seq !== logSeq) return;
    let events = [];
    try {
      events = (await api('GET', `/api/recent?host=${encodeURIComponent(hosts.join(','))}`)).events;
    } catch { /* the live ones below */ }
    if (seq !== logSeq) return;
    // What arrived during the request, and wildcard hosts the server does not expand
    const last = events.at(-1)?.ts ?? 0;
    const all = [...events, ...live.events.filter((e) => e.ts > last && this.siteLogMatch(e))];
    this.siteLog = all.slice(-SITE_LOG).reverse().map((e) => ({ ...e, _id: nextId(), _fresh: false }));
  },
  /** Requests just received (from flush) */
  siteLogAdd(fresh) {
    if (this.siteLogPaused || !this.siteLogOpen) return;
    const add = fresh.filter((e) => this.siteLogMatch(e)).reverse().map((e) => ({ ...e, _fresh: true }));
    if (add.length) this.siteLog = [...add, ...this.siteLog.map((r) => (r._fresh ? { ...r, _fresh: false } : r))].slice(0, SITE_LOG);
  },
  /** Certificates: read on each visit, and again when the sites change while on it */
  siteCertsError: '',
  async loadSiteCerts() {
    try {
      await this.ready;
      if (this.allMode) return;
      this.certs = await api('GET', '/api/certs');
      this.siteCertsError = '';
    } catch (e) {
      this.siteCertsError = e.message;
    }
  },
  /** What the certificate line says when no certificate serves the site */
  get siteCertNote() {
    const s = this.stSite;
    if (!s) return '';
    if (!s.enabled) return 'Site désactivé';
    if (s.features.http_only) return 'HTTP seulement';
    if (this.siteCertsError) return `Certificats illisibles : ${this.siteCertsError}`;
    if (!this.certs) return 'Lecture…';
    if (!this.certs.readable) return 'Dossier des certificats de Caddy illisible';
    return 'Aucun certificat trouvé';
  },

  async loadStats() {
    try {
      await this.ready;
    } catch {
      return;
    }
    if (this.allMode) return; // leaving for the site's server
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

  openStats(s) { this.openOn(s, `/site/${encodeURIComponent(s.name)}`); },
  get stSite() { return this.sites.find((s) => s.name === this.stName); },
  /** Why Caddy fails to obtain or renew this site's certificate, from its
   *  log; `renew` when a certificate still serves that name */
  get siteCertFail() {
    const c = this.certs;
    if (!c || this.allMode) return null;
    const m = (c.missing || []).find((x) => x.site === this.stName && x.failure);
    if (m) return { failure: m.failure, renew: false };
    const r = (c.certs || []).find((x) => x.failure && x.used.some((u) => u.site === this.stName));
    return r ? { failure: r.failure, renew: true } : null;
  },
  get siteCertFailure() { return this.siteCertFail ? this.siteCertFail.failure : null; },
  get siteCertFailTitle() {
    const f = this.siteCertFail;
    if (!f) return '';
    const head = f.failure.fallback ? 'Caddy n’obtient pas le certificat public : ' : f.renew ? 'Le renouvellement échoue : ' : 'Caddy n’obtient pas le certificat : ';
    return head + this.failText(f.failure);
  },
  /** Certificates serving this site */
  get siteCerts() { return (this.certs?.certs || []).filter((c) => c.used.some((u) => u.site === this.stName)); },
  /** Actions of the site page, and of a row's menu (opening is the row itself) */
  pageActions() { return this.siteActions.filter((a) => this.stSite && (!a.when || a.when(this.stSite)) && !(a.write && this.noWrite)); },
  menuActions() { return this.allMode ? [] : this.siteActions.filter((a) => a.id !== 'open' && !(a.write && this.noWrite)); },
  /** Everything that can be done with a site, in the order of its toolbar */

  get siteActions() {
    return [
      // On the site's page: its requests in a side panel; in the list: the feed of the site
      { id: 'logs', label: this.view === 'site' ? (this.siteLogOpen ? 'Masquer les requêtes' : 'Requêtes de ce site, en direct') : 'Requêtes de ce site', icon: 'M4 6h16M4 10h10M4 14h16M4 18h8', active: this.view === 'site' && this.siteLogOpen, run: (s) => (this.view === 'site' ? this.toggleSiteLog() : this.openLogs(s)) },
      { id: 'live', label: 'Carte en direct de ce site', icon: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9s1.3-6.3 3.8-9z', run: (s) => this.openLogs(s, '/direct') },
      { id: 'open', label: 'Ouvrir le site', icon: 'M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5', when: (s) => s.hosts.length > 0, run: (s) => window.open(this.hrefOf(s.hosts[0]), '_blank', 'noopener') },
      { id: 'edit', write: true, label: 'Modifier', icon: 'M4 20h4L19 9l-4-4L4 16v4zM14 6l4 4', run: (s) => this.openEditor(s) },
      { id: 'copy', write: true, label: 'Dupliquer : nouveau site à partir de celui-ci', icon: 'M9 9h11v11H9zM5 15H4V4h11v1', run: (s) => this.copySite(s) },
      { id: 'history', label: 'Historique du fichier', icon: 'M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5M12 7v5l3 2', run: (s) => this.openHistory(this.siteKey(s), s.hosts[0] || s.name, s.server) },
      { id: 'delete', write: true, label: 'Supprimer', danger: true, icon: 'M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3', run: (s) => this.askDelete(s, '/sites') },
    ];
  },

  /** Periods offered: a day, and the whole history kept */
  get stPeriods() { return periods(this.st?.max_hours || 24 * (this.info?.backlog_days || 7)); },

  pct(n) {
    const t = this.st?.total;
    return t ? `${((n / t) * 100).toFixed(n / t < 0.1 ? 1 : 0)} %` : '—';
  },
  bytes(n) { return size(n); },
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

  countryName(c) { return countryName(c.cc); },
  /** Width of a row's bar in a top list */
  share(n, list) { return `${(n / Math.max(1, ...list.map((x) => x.count))) * 100}%`; },
});
