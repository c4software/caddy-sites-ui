// Page state shared by every view: start, live stream, navigation, toasts,
// confirmation dialog and display helpers.

import { api, apiUrl, setServer, toLogin } from '../lib/api.js';
import { CLASSES, store, stored, blocked, clock, covers, dateTime, hostKey, num, size, statusClass, where } from '../lib/format.js';
import { MAX_EVENTS, live, nextId } from '../lib/live.js';
import { geomap } from '../views/geomap.js';
import { graph } from '../views/graph.js';
import { isLight, setTheme } from '../lib/theme.js';

/** Menu entries: view id, path, label, icon */
/** The live stream (EventSource) */
let stream = null;

export const NAV = [
  { id: 'tableau', path: '/', label: 'Tableau de bord', icon: 'M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z' },
  { id: 'sites', path: '/sites', label: 'Sites', icon: 'M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01' },
  { id: 'flux', path: '/flux', label: 'Flux des requêtes', icon: 'M4 6h16M4 12h16M4 18h10' },
  { id: 'carte', path: '/carte', label: 'Carte et trafic', group: ['direct', 'visu'], icon: 'M9 4 3 6v14l6-2 6 2 6-2V4l-6 2-6-2zM9 4v14M15 6v14' },
  { id: 'blocages', path: '/blocages', label: 'Blocages', icon: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM5.6 5.6l12.8 12.8' },
  { id: 'certificats', path: '/certificats', label: 'Certificats', icon: 'M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3zM9 12l2 2 4-4' },
  { id: 'reglages', path: '/reglages', label: 'Réglages', icon: 'M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M14 6a2 2 0 1 0 4 0 2 2 0 0 0-4 0M8 12a2 2 0 1 0 4 0 2 2 0 0 0-4 0M16 18a2 2 0 1 0 4 0 2 2 0 0 0-4 0' },
];

/** Views of the traffic, one page with tabs: id, path, label */
export const TRAFFIC_TABS = [
  ['carte', '/carte', 'Clients'],
  ['direct', '/direct', 'En direct'],
  ['visu', '/visualiseur', 'Graphe'],
];

/** Older links (#flux…) still lead to the right page */
const LEGACY_HASH = { '#sites': '/sites', '#flux': '/flux', '#carte': '/carte', '#visu': '/visualiseur', '#reglages': '/reglages' };

export const FEED_MAX = 400;

const SERVER_KEY = 'server';

/** The server of the address (?s=), else the last one shown, else the first that answers */
function pickServer(list) {
  const known = (n) => n && list.some((s) => s.name === n);
  const asked = new URLSearchParams(location.search).get('s');
  if (known(asked)) return asked;
  const last = stored(SERVER_KEY);
  if (known(last)) return last;
  return (list.find((s) => s.online) || list[0] || { name: '' }).name;
}

export const navigate = (path) => window.PineconeRouter.navigate(path);

export const core = () => ({
  NAV,
  TRAFFIC_TABS,
  CLASSES,
  CLASS_LIST: Object.values(CLASSES),
  fatal: '',
  conn: 'off',
  /** Id of the current view (NAV), set on every navigation */
  view: '',
  info: null,
  /** Caddy servers driven by this page (their agents), and the one shown */
  servers: [],
  server: '',
  centralVersion: '',
  /** Login: { mode: off | password | oidc, user } */
  me: null,
  /** Resolved once /api/info is read: views that need it wait for it */
  ready: null,
  toasts: [],
  confirm: null,
  /** Phones: sidebar drawer open */
  navOpen: false,
  theme: isLight() ? 'light' : 'dark',

  init() {
    geomap.ui = this;
    graph.ui = this;
    this.ready = this.start();
    // The router writes the new address after its handlers: ?s= is put back once it has
    document.addEventListener('pinecone:end', () => this.keepServerInUrl());
    this.$watch('feed.q', () => this.feedRefresh());
  },

  // Helpers for the views: Alpine's CSP build runs no arrow function,
  // statement list nor global (encodeURIComponent, Date, location…) in them
  enc(s) { return encodeURIComponent(s); },
  reloadPage() { location.reload(); },
  goHome() { return navigate('/'); },
  newSite() { this.navOpen = false; this.openEditor(null); },
  /** 08/12/2026 14:05, from seconds */
  dateShort(t) { return new Date(t * 1000).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' }); },
  /** 08/12/2026, from seconds */
  dayText(t) { return new Date(t * 1000).toLocaleDateString('fr-FR'); },
  /** Entries of a list where this field is set */
  having(list, key) { return (list || []).filter((x) => x[key]); },

  // With the page's header: the server refuses a logout from elsewhere
  async logout() {
    await fetch('/auth/logout', { method: 'POST', headers: { 'x-requested-by': 'caddy-sites-ui' }, redirect: 'manual' }).catch(() => {});
    location.assign('/auth/login?out=1');
  },

  async start() {
    try {
      await this.loadServers();
      this.server = pickServer(this.servers);
      setServer(this.server);
      this.keepServerInUrl();
      this.info = await api('GET', '/api/info');
      this.me = await fetch('/auth/info', { cache: 'no-store' }).then((r) => r.json()).catch(() => null);
    } catch (e) {
      this.fatal = this.server ? e.message : `Serveur injoignable : ${e.message}`;
      throw e;
    }
    // Everything else comes from the stream: last requests, sites, statistics
    this.connect();
    // The settings view loads them itself
    if (location.pathname !== '/reglages') this.loadSettings().catch(() => {});
    setInterval(() => this.flush(), 300);
    setInterval(() => this.loadServers().catch(() => {}), 30000);
    setInterval(() => {
      if (live.dirty) this.computeTraffic();
      this.rate();
      this.vis.nodes = graph.nodes.size;
      this.vis.links = graph.links.size;
    }, 2000);
  },

  // ------------------------------------------------------------------ servers

  async loadServers() {
    const r = await api('GET', '/api/servers');
    this.servers = r.servers || [];
    this.centralVersion = r.version || '';
  },
  get multiServer() { return this.servers.length > 1; },
  get serverNow() { return this.servers.find((s) => s.name === this.server) || null; },
  serverLabel(s) { return s.name + (s.online ? '' : ' (hors ligne)'); },
  /** Another server: the page starts again on it (its own sites, logs, settings) */
  switchServer(name) {
    if (!name || name === this.server) return;
    store(SERVER_KEY, name);
    const first = `/${location.pathname.split('/')[1] || ''}`;
    // A site's page belongs to its server: the list of the other's sites, or the same view without the site
    const path = first === '/site' || first === '/stats' ? '/sites' : (first === '/flux' || first === '/direct') ? first : location.pathname;
    location.assign(path + '?s=' + encodeURIComponent(name));
  },
  onServerPick(e) { this.switchServer(e.target.value); },
  /** The selector shows the current server (an option's :selected alone does not set it) */
  syncServer(el) {
    void this.servers;
    void this.server;
    this.$nextTick(() => { el.value = this.server; });
  },
  /** ?s= in the address with several servers: a link or a reload opens the same one */
  keepServerInUrl() {
    if (!this.multiServer || !this.server) return;
    const u = new URL(location.href);
    if (u.searchParams.get('s') === this.server) return;
    u.searchParams.set('s', this.server);
    history.replaceState(history.state, '', u.pathname + u.search + u.hash);
  },
  /** Versions in the footer: the page's, and the server's when it differs */
  versionText() {
    const own = this.centralVersion || (this.info && this.info.version) || '';
    const agent = this.info && this.info.version;
    return 'v' + own + (agent && agent !== own ? ' · agent v' + agent : '');
  },
  statusUrl() { return apiUrl('/api/status'); },

  /** Global route handler: which view is shown, and what it loads */
  onRoute(ctx) {
    const legacy = LEGACY_HASH[location.hash];
    // Navigating from a handler replaces the route, without a history entry
    if (legacy) return navigate(legacy);
    const first = `/${ctx.path.split('/')[1] || ''}`;
    this.view = NAV.find((n) => n.path === first)?.id || TRAFFIC_TABS.find((x) => x[1] === first)?.[0] || (first === '/site' ? 'site' : '');
    this.navOpen = false;
  },

  /** Title of the current view, for the phone top bar */
  get viewLabel() {
    if (this.view === 'site') return 'Site';
    return NAV.find((n) => n.id === this.view || n.group?.includes(this.view))?.label || 'Caddy';
  },

  toggleTheme() {
    this.theme = this.theme === 'light' ? 'dark' : 'light';
    setTheme(this.theme === 'light');
  },

  toast(msg, err) {
    const id = nextId();
    this.toasts.push({ id, msg, err: !!err, detail: err ? [err.message !== msg ? err.message : '', err.detail].filter(Boolean).join('\n') : '' });
    setTimeout(() => (this.toasts = this.toasts.filter((t) => t.id !== id)), err ? 9000 : 3500);
  },

  async runConfirm() {
    const c = this.confirm;
    if (!c || c.busy) return;
    c.busy = true;
    try {
      await c.action();
      if (this.confirm === c) this.confirm = null;
    } catch (e) {
      this.toast(e.message, e);
    } finally {
      c.busy = false;
    }
  },

  // -------------------------------------------------------------- live stream

  connect() {
    // One stream at a time: the previous one closed before reconnecting
    // (kept out of Alpine: a reactive proxy breaks the native methods)
    stream?.close();
    const es = (stream = new EventSource(apiUrl('/api/events')));
    es.onopen = () => {
      this.conn = 'on';
      if (this.multiServer) this.loadServers().catch(() => {});
    };
    es.onerror = () => {
      // Closed (expired session, not an event stream): the browser stops trying
      if (this.servers.length) this.loadServers().catch(() => {});
      if (es.readyState === EventSource.CLOSED) {
        this.conn = 'closed';
        // This server's session ended: to the login
        if (this.me?.mode !== 'off') {
          fetch('/auth/info', { cache: 'no-store' }).then((r) => r.json()).then((m) => { if (m.mode !== 'off' && !m.user) toLogin(); }).catch(() => {});
        }
        setTimeout(() => this.connect(), 15000);
      } else this.conn = 'retry';
    };
    es.onmessage = (m) => {
      try { this.addEvents([JSON.parse(m.data)], true); } catch { /* line ignored */ }
    };
    const on = (name, fn) => es.addEventListener(name, (m) => {
      try { fn(JSON.parse(m.data)); } catch (e) { console.error(name, e); }
    });
    // On every (re)connection: the whole state, replacing the previous one
    on('hello', (d) => {
      Object.assign(this.info, d.info);
      live.events = [];
      live.pending = [];
      this.addEvents(d.recent, false);
      this.stats = d.stats;
      this.health = d.health || {};
      live.counts = new Map();
      if (d.sites) this.applySites(d.sites);
      else this.computeTraffic();
      if (this.feedOn) this.feedEnter();
      if (graph.canvas) graph.rebuild();
      if (geomap.map) geomap.load();
      this.loadBlocks();
    });
    on('sites', (d) => {
      this.applySites(d);
      // A site enabled or its addresses changed: its certificate may differ
      if (this.view === 'site') this.loadSiteCerts();
    });
    on('blocks', (d) => (this.bl = d));
    on('health', (d) => (this.health = d));
    on('stats', (d) => {
      if (this.view === 'tableau') this.loadDash();
      Object.assign(this.info, d.info);
      this.stats = d.stats;
      live.counts = new Map();
      this.computeTraffic();
    });
  },

  addEvents(list, fresh) {
    for (const ev of list) {
      ev._id = nextId();
      live.events.push(ev);
      if (!fresh) continue;
      live.times.push(ev.ts);
      const h = hostKey(ev.host);
      // Hosts of the sites, those under a wildcard address included
      if (live.known.has(h) || live.wild.some((w) => covers(w, h))) {
        const c = live.counts.get(h) || { total: 0, blocked: 0, errors: 0 };
        c.total++;
        if (blocked(ev.status)) c.blocked++;
        if (ev.status >= 500) c.errors++;
        live.counts.set(h, c);
        live.dirty = true;
      }
      live.pending.push(ev);
      geomap.add(ev);
      graph.add(ev);
    }
    if (live.events.length > MAX_EVENTS) live.events.splice(0, live.events.length - MAX_EVENTS);
    if (live.pending.length > FEED_MAX) live.pending.splice(0, live.pending.length - FEED_MAX);
  },

  /** Adds the requests received to the feed and the visualizer, in batches */
  flush() {
    const fresh = live.pending;
    live.pending = [];
    if (!fresh.length) return;
    if (this.feedOn) this.feedAdd(fresh);
    if (this.view === 'site') this.siteLogAdd(fresh);
    if (this.view === 'visu' && this.vis.feed) {
      const shown = fresh.filter((e) => !this.vis.nolocal || e.kind === 'public');
      if (shown.length) this.vis.packets = [...shown.slice(-30).reverse(), ...this.vis.packets].slice(0, 120);
    }
  },

  rate() {
    const t = Date.now() / 1000;
    live.times = live.times.filter((x) => x > t - 60);
    this.feed.rate = live.times.length;
  },

  // -------------------------------------------------------------- display helpers

  num,
  clock,
  dateTime,
  size,
  where,
  cls(ev) { return CLASSES[statusClass(ev.status)]; },

  shortHost(h) {
    const base = this.info?.base_domain;
    h = String(h ?? '').replace(/^https?:\/\//, '');
    return base && h.endsWith(`.${base}`) ? h.slice(0, -base.length - 1) : h;
  },

  /** Tab inserts a tab in code fields */
  insertTab(ev) {
    const t = ev.target;
    const [a, b] = [t.selectionStart, t.selectionEnd];
    t.value = t.value.slice(0, a) + '\t' + t.value.slice(b);
    t.selectionStart = t.selectionEnd = a + 1;
    t.dispatchEvent(new Event('input'));
  },
});
