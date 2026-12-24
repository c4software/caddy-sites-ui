// Request feed (/flux, /flux/<site>): last requests, filters, history of one site.

import { api, apiAll } from '../lib/api.js';
import { CLASSES, blocked, decode, hostKey, statusClass } from '../lib/format.js';
import { live, nextId } from '../lib/live.js';
import { mergeSearch } from '../lib/merge.js';
import { geomap } from '../views/geomap.js';
import { FEED_MAX, navigate } from './core.js';

export const FEED_CLASSES = [
  ['all', 'Toutes', '#a1a1aa'],
  ['2xx', '2xx', CLASSES['2xx'].color],
  ['3xx', '3xx', CLASSES['3xx'].color],
  ['4xx', '4xx', CLASSES['4xx'].color],
  ['blocked', 'Refusées', CLASSES['403'].color],
  ['5xx', '5xx', CLASSES['5xx'].color],
];

/** Requests listed beside the live map */
export const LIVE_ROWS = 150;

/** Requests asked to the server at once, over a period */
const SEARCH_LIMIT = 1000;

/** Last search sent: an older answer is dropped */
let searchSeq = 0;
/** Abort of the log search running */
let searchAbort = null;

/** Value of a datetime-local field, from seconds */
export function localInput(ts) {
  const d = new Date(ts * 1000);
  d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
  return d.toISOString().slice(0, 16);
}

export const feed = () => ({
  FEED_CLASSES,
  LIVE_ROWS,
  /** Site whose history is being asked for */
  siteLoading: null,
  /** site: { name, hosts } when the feed shows one site; siteEvents: its history */
  feed: { site: null, siteEvents: null, q: '', cls: 'all', nolocal: false, paused: false, rows: [], rate: 0, period: 0, from: '', to: '' },
  /** Answer of the last search over a period: { total, ms, loading, error } */
  logSearch: null,

  /** Periods of the feed, in hours: 0 is the live feed, -1 dates typed */
  get feedPeriods() {
    // All servers: as far as the one that keeps the most
    const days = Math.max(...(this.allMode ? Object.values(this.infoBy) : [this.info]).map((x) => x?.backlog_days || 0), 0) || 7;
    return [[0, 'Direct'], [1, '1 h'], [6, '6 h'], [24, '24 h'], [24 * days, `${days} j`], [-1, 'Dates…']];
  },

  setPeriod(h) {
    const f = this.feed;
    f.period = h;
    if (h === -1 && !f.from) {
      const now = Date.now() / 1000;
      f.from = localInput(now - 86400);
      f.to = localInput(now);
    }
    this.feedRefresh();
  },

  /** Period searched, in seconds: [from, to); the live map's is the map's */
  periodRange() {
    const f = this.feed;
    const now = Date.now() / 1000;
    if (this.view === 'direct') return [now - this.mapInfo.since, now + 1];
    if (f.period > 0) return [now - f.period * 3600, now + 1];
    const from = Date.parse(f.from) / 1000;
    const to = f.to ? Date.parse(f.to) / 1000 : now + 1;
    return [from, to];
  },

  /** Requests of the period from the log files; `more`: older ones, after those shown */
  async feedSearch(more = false) {
    const f = this.feed;
    let [from, to] = this.periodRange();
    // Older ones: before the last shown (their times come back to the last bit)
    if (more) to = f.rows.at(-1)?.ts ?? to;
    const seq = ++searchSeq;
    // The search still running is dropped: the server stops reading the files
    searchAbort?.abort();
    searchAbort = null;
    // A link opened, its server or its site not known yet: again once the stream has said them
    if (!this.info || (f.site && !f.site.hosts.length)) {
      f.rows = [];
      this.logSearch = { total: 0, ms: 0, loading: !this.sites.length, error: '' };
      return;
    }
    if (!Number.isFinite(from) || !Number.isFinite(to) || from >= to) {
      if (more) {
        this.logSearch = { ...this.logSearch, more: false };
        return;
      }
      this.logSearch = { error: 'Période invalide', total: 0 };
      f.rows = [];
      return;
    }
    const params = new URLSearchParams({ from, to, limit: SEARCH_LIMIT, cls: f.cls, q: f.q.trim(), nolocal: f.nolocal });
    if (f.site) params.set('host', f.site.hosts.join(','));
    this.logSearch = { ...(more ? this.logSearch : { total: 0 }), loading: true, error: '' };
    const abort = (searchAbort = new AbortController());
    // Asked several times at once (the stream says the sites, then the state): the last one only
    await new Promise((done) => setTimeout(done, 30));
    if (seq !== searchSeq) return;
    try {
      const url = `/api/search?${params}`;
      const d = this.allMode ? mergeSearch(await apiAll(url, this.serverNames(), { signal: abort.signal }), SEARCH_LIMIT) : await api('GET', url, undefined, abort.signal);
      if (seq !== searchSeq) return;
      for (const x of d.failed || []) this.toast(`Requêtes : ${x.server} injoignable`, new Error(x.error));
      const rows = d.events.map((e) => ({ ...e, _id: nextId(), _fresh: false }));
      // Live map: the requests received while the files were read, on top
      if (this.view === 'direct' && !more) {
        const top = rows[0]?.ts ?? from;
        for (const e of live.events) if (e.ts > top && this.feedMatch(e)) rows.unshift({ ...e, _fresh: false });
      }
      f.rows = more ? [...f.rows, ...rows] : rows;
      this.logSearch = { total: more ? this.logSearch.total : d.total, ms: d.ms, loading: false, partial: d.partial, more: d.events.length === SEARCH_LIMIT };
    } catch (e) {
      if (seq !== searchSeq) return;
      this.logSearch = { ...this.logSearch, loading: false, error: e.message };
    }
  },

  /** Time of a row: with the day when it is not today */
  feedTime(ev) {
    const d = new Date(ev.ts * 1000);
    if (d.toDateString() === new Date().toDateString()) return this.clock(ev.ts);
    return `${d.toLocaleDateString('fr-FR', { day: '2-digit', month: '2-digit' })} ${this.clock(ev.ts)}`;
  },

  /** The request feed or the live map is shown: both list the filtered requests */
  get feedOn() { return this.view === 'flux' || this.view === 'direct'; },

  /** Path of the view showing the feed: /flux or /direct */
  get feedBase() { return this.view === 'direct' ? '/direct' : '/flux'; },

  /** Route handler of /flux/:site? and /direct/:site? (also when only the site changes) */
  feedRoute(ctx) {
    const name = decode(ctx.params.site || '');
    this.readUrl(ctx);
    if (name && this.leaveAll(name, ctx.path)) return;
    if (name !== (this.feed.site?.name || '')) {
      this.feed.site = name ? { name, hosts: this.siteHosts(name) } : null;
      this.feed.siteEvents = null;
    }
    this.feedEnter();
  },

  /** On entering the view, or when the stream starts again */
  feedEnter() {
    // The live map: its period's requests (the site's included), then live ones
    if (this.view === 'direct') {
      this.feedRefresh();
      return;
    }
    if (this.feed.period) this.feedSearch();
    else if (this.feed.site?.hosts.length && !this.allMode) this.loadSiteEvents();
    else this.feedRefresh();
  },

  siteHosts(name) {
    return (this.sites.find((s) => s.name === name)?.hosts || []).map(hostKey);
  },

  /** Sites read after the route (first load): hosts of the chosen site */
  feedSitesChanged() {
    const site = this.feed.site;
    if (!site) return;
    const hosts = this.siteHosts(site.name);
    if (hosts.join() === site.hosts.join()) return;
    this.feed.site = { ...site, hosts };
    if (this.feedOn) this.feedEnter();
  },

  /** Requests of a site, in the feed or on the live map */
  openLogs(site, base = '/flux') {
    this.feed.q = '';
    const path = `${base}/${encodeURIComponent(site.name)}`;
    // The router ignores a navigation to the current path
    if (location.pathname === path) this.feedEnter();
    else navigate(path);
  },
  clearFeedSite() { navigate(this.feedBase); },
  showIp(ip) {
    // On the feed, the watch on the filter refreshes it
    this.feed.q = ip;
    if (!(this.feedOn && !this.feed.site)) navigate(this.feedOn ? this.feedBase : '/flux');
  },

  /** History of the chosen site, asked to the server (the page keeps only the last requests) */
  async loadSiteEvents() {
    const site = this.feed.site;
    // Already asked for this site (route and stream start together)
    if (this.siteLoading === site) return;
    this.siteLoading = site;
    let events = [];
    try {
      events = (await api('GET', `/api/recent?host=${encodeURIComponent(site.hosts.join(','))}`)).events;
    } catch { /* empty */ }
    if (this.siteLoading === site) this.siteLoading = null;
    if (this.feed.site !== site) return;
    for (const ev of events) ev._id = nextId();
    this.feed.siteEvents = events;
    this.feedRefresh();
  },

  /** A client of the period (/api/ips) through the list's filters: the live map's points and trails */
  clientMatch(s) {
    const f = this.feed;
    const st = s.status || {};
    if (f.site && !(s.hosts || []).some(([h]) => f.site.hosts.includes(hostKey(h)))) return false;
    if (f.nolocal && s.kind !== 'public') return false;
    if (f.cls === 'blocked' ? !(st['0'] || st['403'] || st['429']) : f.cls !== 'all' && !st[f.cls]) return false;
    const q = f.q.trim().toLowerCase();
    return !q || [s.ip, s.country, s.city, s.cc, ...(s.hosts || []).map(([h]) => h)].some((v) => String(v || '').toLowerCase().includes(q));
  },

  feedMatch(ev) {
    const f = this.feed;
    if (f.site && !f.site.hosts.includes(hostKey(ev.host))) return false;
    if (f.nolocal && ev.kind !== 'public') return false;
    if (f.cls === 'blocked' ? !blocked(ev.status) : f.cls !== 'all' && statusClass(ev.status) !== f.cls) return false;
    const q = f.q.trim().toLowerCase();
    return !q || [ev.host, ev.path, ev.ip, ev.country, ev.city, ev.cc, ev.method, String(ev.status), ev.ua].some((v) => String(v || '').toLowerCase().includes(q));
  },

  setFeedClass(k) { this.feed.cls = k; this.feedRefresh(); },
  togglePause() {
    this.feed.paused = !this.feed.paused;
    if (!this.feed.paused) this.feedRefresh();
  },

  feedRefresh() {
    this.keepInUrl();
    // The live map: requests of the map's period, read in the files; its points and trails follow the filters
    if (this.view === 'direct') {
      this.feed.period = 0;
      geomap.redraw();
      this.feedSearch();
      return;
    }
    if (this.feed.period) {
      this.feedSearch();
      return;
    }
    // A search still running is no longer wanted
    ++searchSeq;
    searchAbort?.abort();
    searchAbort = null;
    this.logSearch = null;
    let source = live.events;
    if (this.feed.site && this.feed.siteEvents) {
      const last = this.feed.siteEvents.at(-1)?.ts ?? 0;
      source = [...this.feed.siteEvents, ...live.events.filter((e) => e.ts > last)];
    }
    const rows = [];
    for (let i = source.length - 1; i >= 0 && rows.length < FEED_MAX; i--) {
      if (this.feedMatch(source[i])) rows.push({ ...source[i], _fresh: false });
    }
    this.feed.rows = rows;
  },

  /** Requests just received, on top of the feed */
  feedAdd(fresh) {
    if (this.feed.paused || this.feed.period) return;
    const add = fresh.filter((e) => this.feedMatch(e)).reverse().map((e) => ({ ...e, _fresh: true }));
    if (add.length) this.feed.rows = [...add, ...this.feed.rows.map((r) => (r._fresh ? { ...r, _fresh: false } : r))].slice(0, FEED_MAX);
  },
});
