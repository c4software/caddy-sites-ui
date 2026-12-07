// Request feed (/flux, /flux/<site>): last requests, filters, history of one site.

import { api } from '../lib/api.js';
import { CLASSES, blocked, hostKey, statusClass } from '../lib/format.js';
import { live, nextId } from '../lib/live.js';
import { FEED_MAX, navigate } from './core.js';

export const FEED_CLASSES = [
  ['all', 'Toutes', '#a1a1aa'],
  ['2xx', '2xx', CLASSES['2xx'].color],
  ['3xx', '3xx', CLASSES['3xx'].color],
  ['4xx', '4xx', CLASSES['4xx'].color],
  ['blocked', 'Refusées', CLASSES['403'].color],
  ['5xx', '5xx', CLASSES['5xx'].color],
];

/** Route parameters are not decoded by the router */
function decode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Requests listed beside the live map */
export const LIVE_ROWS = 150;

export const feed = () => ({
  FEED_CLASSES,
  LIVE_ROWS,
  /** Site whose history is being asked for */
  siteLoading: null,
  /** site: { name, hosts } when the feed shows one site; siteEvents: its history */
  feed: { site: null, siteEvents: null, q: '', cls: 'all', nolocal: false, paused: false, rows: [], rate: 0 },

  /** The request feed or the live map is shown: both list the filtered requests */
  get feedOn() { return this.view === 'flux' || this.view === 'direct'; },

  /** Path of the view showing the feed: /flux or /direct */
  get feedBase() { return this.view === 'direct' ? '/direct' : '/flux'; },

  /** Route handler of /flux/:site? and /direct/:site? (also when only the site changes) */
  feedRoute(ctx) {
    const name = decode(ctx.params.site || '');
    if (name !== (this.feed.site?.name || '')) {
      this.feed.site = name ? { name, hosts: this.siteHosts(name) } : null;
      this.feed.siteEvents = null;
    }
    this.feedEnter();
  },

  /** On entering the view, or when the stream starts again */
  feedEnter() {
    if (this.feed.site?.hosts.length) this.loadSiteEvents();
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
    this.feed.q = ip;
    if (this.feedOn && !this.feed.site) this.feedRefresh();
    else navigate(this.feedOn ? this.feedBase : '/flux');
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

  feedMatch(ev) {
    const f = this.feed;
    if (f.site && !f.site.hosts.includes(hostKey(ev.host))) return false;
    if (f.nolocal && ev.kind !== 'public') return false;
    if (f.cls === 'blocked' ? !blocked(ev.status) : f.cls !== 'all' && statusClass(ev.status) !== f.cls) return false;
    const q = f.q.trim().toLowerCase();
    return !q || [ev.host, ev.path, ev.ip, ev.country, ev.city, ev.cc, ev.method, String(ev.status), ev.ua].some((v) => String(v || '').toLowerCase().includes(q));
  },

  feedRefresh() {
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
    if (this.feed.paused) return;
    const add = fresh.filter((e) => this.feedMatch(e)).reverse().map((e) => ({ ...e, _fresh: true }));
    if (add.length) this.feed.rows = [...add, ...this.feed.rows.map((r) => (r._fresh ? { ...r, _fresh: false } : r))].slice(0, FEED_MAX);
  },
});
