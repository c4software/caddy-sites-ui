// Page state shared by every view: start, live stream, navigation, toasts,
// confirmation dialog and display helpers.

import { ALL, ApiError, api, apiAll, apiUrl, setServer, toLogin } from '../lib/api.js';
import { CLASSES, decode, store, stored, stopped, clock, covers, dateTime, hostKey, num, size, statusClass, where } from '../lib/format.js';
import { MAX_EVENTS, live, nextId } from '../lib/live.js';
import { geomap } from '../views/geomap.js';
import { graph } from '../views/graph.js';
import { retrier } from '../lib/retry.js';
import { isLight, setTheme } from '../lib/theme.js';

/** The live stream (EventSource) */
let stream = null;
/** Its next attempt, when it is down */
let retry = null;
/** Open for less than this, the stream is not back: the waits keep growing */
const STEADY = 10000;

/** Menu entries: view id, path, label, icon */
export const NAV = [
  { id: 'tableau', path: '/', label: 'Tableau de bord', icon: 'M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z' },
  { id: 'sites', path: '/sites', label: 'Sites', icon: 'M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01' },
  { id: 'flux', path: '/flux', label: 'Flux des requêtes', icon: 'M4 6h16M4 12h16M4 18h10' },
  { id: 'carte', path: '/carte', label: 'Carte et trafic', group: ['direct', 'visu'], icon: 'M9 4 3 6v14l6-2 6 2 6-2V4l-6 2-6-2zM9 4v14M15 6v14' },
  { id: 'blocages', path: '/blocages', label: 'Blocages', icon: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM5.6 5.6l12.8 12.8' },
  { id: 'sauvegardes', path: '/sauvegardes', label: 'Sauvegardes', icon: 'M12 3v12M7 10l5 5 5-5M4 17v3h16v-3' },
  { id: 'certificats', path: '/certificats', label: 'Certificats', icon: 'M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3zM9 12l2 2 4-4' },
  { id: 'reglages', path: '/reglages', label: 'Réglages', icon: 'M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M14 6a2 2 0 1 0 4 0 2 2 0 0 0-4 0M8 12a2 2 0 1 0 4 0 2 2 0 0 0-4 0M16 18a2 2 0 1 0 4 0 2 2 0 0 0-4 0' },
];

/** Pages of one server only (not shown for all servers) */
const SERVER_PAGES = ['blocages'];

/** Views of the traffic, one page with tabs: id, path, label */
export const TRAFFIC_TABS = [
  ['carte', '/carte', 'Clients'],
  ['direct', '/direct', 'En direct'],
  ['visu', '/visualiseur', 'Graphe'],
];

/** Older links (#flux…) still lead to the right page */

export const FEED_MAX = 400;

const SERVER_KEY = 'server';

/** The server of the address (?s=), else the last one shown, else the first that answers */
function pickServer(list) {
  const known = (n) => n && (list.some((s) => s.name === n) || (n === ALL && list.length > 1));
  const asked = new URLSearchParams(location.search).get('s');
  if (known(asked)) return asked;
  const last = stored(SERVER_KEY);
  if (known(last)) return last;
  if (list.length > 1) return ALL;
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
  /** Each server's info, statistics, target checks and sites, from its stream
   *  (by name; '' when one server is shown) */
  infoBy: {},
  /** Whose info the page shows (all servers: the first that answers) */
  infoServer: '',
  /** All servers: a site's page asked before the sites came */
  leaveLater: null,
  statsBy: {},
  healthBy: {},
  sitesBy: {},
  /** Login: { mode: off | password | oidc, user } */
  me: null,
  /** Resolved once /api/info is read: views that need it wait for it */
  ready: null,
  toasts: [],
  confirm: null,
  /** Phones: sidebar drawer open */
  navOpen: false,
  theme: isLight() ? 'light' : 'dark',
  /** A wide screen (xl): a site's requests beside its statistics, not under them */
  xlWide: false,

  init() {
    const wide = matchMedia('(min-width: 1280px)');
    this.xlWide = wide.matches;
    wide.addEventListener('change', (e) => { this.xlWide = e.matches; });
    geomap.ui = this;
    graph.ui = this;
    this.ready = this.start();
    // The router writes the new address after its handlers: ?s= and the search are put back once it has
    document.addEventListener('pinecone:end', () => this.keepInUrl());
    this.$watch('feed.q', () => this.feedRefresh());
    for (const k of ['search', 'kind', 'filter', 'serverFilter']) this.$watch(k, () => this.keepInUrl());
  },

  // Helpers for the views: Alpine's CSP build runs no arrow function,
  // statement list nor global (encodeURIComponent, Date, location…) in them
  enc(s) { return encodeURIComponent(s); },
  reloadPage() { location.reload(); },
  goHome() { return navigate('/'); },
  newSite() {
    this.navOpen = false;
    if (this.noWrite) return this.needServer();
    this.openEditor(null);
  },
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
    const me = fetch('/auth/info', { cache: 'no-store' }).then((r) => r.json()).catch(() => null);
    try {
      await this.loadServers();
      this.server = pickServer(this.servers);
      setServer(this.server);
      this.keepInUrl();
      if (this.allMode) {
        await this.loadAllInfo();
        this.routeAll();
      }
      else this.info = await api('GET', '/api/info');
      this.me = await me;
    } catch (e) {
      this.fatal = this.server ? e.message : `Serveur injoignable : ${e.message}`;
      this.me = await me;
      this.waitBack();
      throw e;
    }
    // Everything else comes from the stream: last requests, sites, statistics
    retry = retrier((signal) => this.reconnect(signal));
    this.connect();
    // Back on the page, or on the network: at once
    document.addEventListener('visibilitychange', () => { if (!document.hidden) retry.now(); });
    window.addEventListener('online', () => retry.now());
    // A page left may be kept by the browser, its stream open: over HTTP/1.1 a few of them
    // hold all the connections the next page may have. Opened again on the way back
    window.addEventListener('pagehide', () => stream?.close());
    window.addEventListener('pageshow', (e) => { if (e.persisted) this.connect(); });
    // The settings view loads them itself (all servers: no server's settings)
    if (location.pathname !== '/reglages' && !this.allMode) this.loadSettings().catch(() => {});
    setInterval(() => this.flush(), 300);
    // Stream down: each attempt reads them
    setInterval(() => { if (this.conn === 'on') this.loadServers().catch(() => {}); }, 30000);
    // The menu says when the backups need a look
    this.loadBackupStatus();
    setInterval(() => this.loadBackupStatus(), 300000);
    setInterval(() => {
      if (live.dirty) this.computeTraffic();
      this.rate();
      this.vis.nodes = graph.nodes.size;
      this.vis.links = graph.links.size;
    }, 2000);
  },

  // ------------------------------------------------------------------ servers

  async loadServers(signal) {
    const r = await api('GET', '/api/servers', undefined, signal);
    // Given up while its answer was read: it may be cut short
    signal?.throwIfAborted();
    this.servers = r.servers || [];
    this.centralVersion = r.version || '';
  },
  get multiServer() { return this.servers.length > 1; },
  /** « All servers »: reads of each one put together, no change */
  get allMode() { return this.server === ALL; },
  serverNames() { return this.servers.map((s) => s.name); },
  offlineNames() { return this.servers.filter((s) => !s.online).map((s) => s.name).join(', '); },
  /** Menu: blocks (CrowdSec's included) are a server's (all servers: choose one first) */
  navItems() { return this.allMode ? NAV.filter((n) => !SERVER_PAGES.includes(n.id)) : NAV; },
  /** The page's info: the first server that answers (its map centre, its
   *  domain); each one's kept for its own sites */
  async loadAllInfo() {
    const all = await apiAll('/api/info', this.serverNames());
    for (const r of all) if (r.ok) this.infoBy[r.server] = r.data;
    const first = all.find((r) => r.ok);
    if (!first) throw new Error(all.map((r) => r.error).join(' · ') || 'Aucun serveur ne répond');
    this.infoServer = first.server;
    this.info = { ...first.data };
  },
  serverVersion(name) {
    const s = this.servers.find((x) => x.name === name);
    return s && s.version ? 'v' + s.version : '';
  },
  /** Info of a site's server (its snippets' labels, its domain) */
  infoOf(s) { return (s && s.server && this.infoBy[s.server]) || this.info; },
  /** A site's page on its own server: from all servers or another one, the page switches to it */
  openOn(s, path, search = '') {
    if (s.server && s.server !== this.server) {
      const u = new URLSearchParams(search);
      u.set('s', s.server);
      location.assign(path + '?' + u);
    }
    else navigate(path);
  },
  /** All servers: a page of one site (an old link, a typed address) goes to its server,
   *  or to the list when several have it. True when it left. */
  leaveAll(name, path) {
    if (!this.allMode) return false;
    // Every server up has said its sites: the one with that name, or the list (none, or several)
    const known = this.servers.filter((x) => x.online).every((x) => this.sitesBy[x.name]);
    if (name && !known) {
      this.leaveLater = [name, path];
      return true;
    }
    const on = this.sites.filter((s) => s.name === name);
    // A link opened keeps its search
    if (on.length === 1) this.openOn(on[0], path, path === location.pathname ? location.search : '');
    else navigate('/sites');
    return true;
  },
  /** All servers, on load: a page of one server (an old link) leaves for its own */
  routeAll() {
    const [, first, site] = location.pathname.split('/');
    if (SERVER_PAGES.includes(first)) location.replace('/?s=' + encodeURIComponent(ALL));
    else if ((first === 'site' || first === 'flux' || first === 'direct') && site) this.leaveAll(decode(site), location.pathname);
  },
  /** All servers: a change needs one */
  needServer() {
    if (this.serverReadOnly) return this.toast('Serveur en lecture seule (AGENT_READONLY sur son agent) : rien n’y est modifié');
    this.toast('Choisissez d’abord un serveur dans le menu');
    const pick = document.getElementById('server-pick');
    if (pick) pick.focus();
  },
  /** The server acted on, named when there are several (confirmations, editor) */
  get onServer() { return this.servers.length > 1 && !this.allMode ? this.server : ''; },
  /** The server shown is only watched (AGENT_READONLY on its agent) */
  get serverReadOnly() { const s = this.serverNow; return !!(s && s.read_only) && !this.allMode; },
  /** No change from here: all servers, or a server only watched */
  get noWrite() { return this.allMode || this.serverReadOnly; },
  get serverNow() { return this.servers.find((s) => s.name === this.server) || null; },
  serverLabel(s) { return s.name + (s.online ? '' : ' (hors ligne)'); },
  /** Short tag of a server on a site or a request (all servers only) */
  serverTag(x) { return this.allMode && x && x.server ? x.server : ''; },
  /** Another server: the page starts again on it (its own sites, logs, settings) */
  switchServer(name, remember = true) {
    if (!name || name === this.server) return;
    if (remember) store(SERVER_KEY, name);
    const first = `/${location.pathname.split('/')[1] || ''}`;
    // A site's page belongs to its server: the list of the other's sites, or the same view without the site
    const path = first === '/site' || first === '/stats' ? '/sites'
      : (first === '/flux' || first === '/direct') ? first
      : SERVER_PAGES.includes(first.slice(1)) && name === ALL ? '/' : first === '/ports' ? '/sites' : location.pathname;
    location.assign(path + '?s=' + encodeURIComponent(name));
  },
  onServerPick(e) { this.switchServer(e.target.value); },
  /** The selector shows the current server (an option's :selected alone does not set it) */
  syncServer(el) {
    void this.servers;
    void this.server;
    this.$nextTick(() => { el.value = this.server; });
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
    const first = `/${ctx.path.split('/')[1] || ''}`;
    this.view = NAV.find((n) => n.path === first)?.id || TRAFFIC_TABS.find((x) => x[1] === first)?.[0] || (first === '/site' ? 'site' : '');
    this.viewPath = ctx.path;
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

  /** One request while the central does not answer; the stream once it does */
  async reconnect(signal) {
    try {
      await this.loadServers(AbortSignal.any([AbortSignal.timeout(20000), signal]));
    } catch (e) {
      // An answer, but not the central's (a login in front of it): reloading the page may help.
      // Not with a 5xx: the central restarts behind its proxy, the page would be lost
      const refused = e instanceof ApiError && e.status < 500;
      if (!signal.aborted) this.conn = refused ? 'closed' : 'retry';
      throw e;
    }
    this.connect();
  },

  connect() {
    // One stream at a time: the previous one closed before reconnecting
    // (kept out of Alpine: a reactive proxy breaks the native methods)
    stream?.close();
    const es = (stream = new EventSource(apiUrl('/api/events')));
    let opened = 0;
    es.onopen = () => {
      opened = Date.now();
      this.conn = 'on';
      // Read just before, while its agent was coming back
      if (this.serverNow && !this.serverNow.online) this.loadServers().catch(() => {});
    };
    es.onerror = () => {
      // Closed by the browser (expired session, not an event stream), or cut
      const refused = es.readyState === EventSource.CLOSED;
      // The browser would try again every 3 s, without end: the page does it
      es.close();
      if (opened && Date.now() - opened > STEADY) retry.reset();
      retry.later();
      this.conn = refused ? 'closed' : 'retry';
      // This server's session ended: to the login
      if (refused && this.me?.mode !== 'off') {
        fetch('/auth/info', { cache: 'no-store' }).then((r) => r.json()).then((m) => { if (m.mode !== 'off' && !m.user) toLogin(); }).catch(() => {});
      }
    };
    // One server: requests come as unnamed messages
    es.onmessage = (m) => {
      try { this.addEvents([JSON.parse(m.data)], true); } catch { /* line ignored */ }
    };
    // One server: its own events; all servers: each one's, with its name
    // (one state per server, '' for the only one)
    const all = this.allMode;
    const on = (name, fn) => es.addEventListener(name, (m) => {
      try {
        const v = JSON.parse(m.data);
        if (all) fn(v.server, v.d);
        else fn('', v);
      } catch (e) { console.error(name, e); }
    });
    if (all) es.onmessage = null;
    let dashTimer = 0;
    on('server', (srv, d) => {
      const s = this.servers.find((x) => x.name === srv);
      // Its sites stay shown during a break: its card says it is down
      if (s) { s.online = d.online; s.error = d.error || ''; }
    });
    // On every (re)connection: the whole state of that server, replacing the previous one
    on('hello', (srv, d) => {
      this.setInfo(srv, d.info);
      const other = (e) => (e.server || '') !== srv;
      live.events = live.events.filter(other);
      live.pending = live.pending.filter(other);
      if (srv) for (const ev of d.recent || []) ev.server = srv;
      this.addEvents(d.recent || [], false, all);
      this.statsBy[srv] = d.stats || {};
      this.healthBy[srv] = d.health || {};
      live.counts.delete(srv);
      if (d.sites) this.setSites(srv, d.sites);
      else this.computeTraffic();
      if (this.feedOn) this.feedEnter();
      if (graph.canvas) graph.rebuild();
      if (geomap.map) geomap.load();
      if (!all) this.loadBlocks();
      // Ports relayed: rows of the site list (with what Docker publishes)
      this.loadPortsSoon();
    });
    on('req', (srv, d) => {
      d.server = srv;
      this.addEvents([d], true);
    });
    on('sites', (srv, d) => {
      this.setSites(srv, d);
      // A site enabled or its addresses changed: its certificate may differ
      if (!all && this.view === 'site') this.loadSiteCerts();
    });
    // Blocks are a server's: none with all servers
    on('blocks', (srv, d) => { if (!all) this.bl = d; });
    // Ports: changed here or elsewhere, read again (with what Docker publishes)
    on('ports', () => this.loadPortsSoon());
    on('health', (srv, d) => (this.healthBy[srv] = d));
    // Caddy's log said a certificate failed, or was obtained at last
    on('certs', () => {
      this.certsChanged();
      if (this.view === 'tableau') this.loadDash();
    });
    on('stats', (srv, d) => {
      this.statsBy[srv] = d.stats;
      // Its info here is in part: what changes every minute
      if (d.info) this.setInfo(srv, d.info);
      live.counts.delete(srv);
      this.computeTraffic();
      // All servers send theirs every minute: the dashboard is read again once
      if (this.view === 'tableau') {
        clearTimeout(dashTimer);
        dashTimer = setTimeout(() => this.loadDash(), all ? 3000 : 0);
      }
    });
  },

  /** A server's info, in part or whole; the page's own when it is the one shown */
  setInfo(srv, part) {
    if (!part) return;
    this.infoBy[srv] = { ...this.infoBy[srv], ...part };
    if (srv === this.infoServer) Object.assign(this.info, part);
  },

  addEvents(list, fresh, sorted = false) {
    for (const ev of list) {
      ev._id = nextId();
      live.events.push(ev);
      if (!fresh) continue;
      live.times.push(ev.ts);
      const h = hostKey(ev.host);
      const srv = ev.server || '';
      // Hosts of the sites, those under a wildcard address included (each server its own)
      const known = live.known.get(srv);
      if (known && (known.has(h) || (live.wild.get(srv) || []).some((w) => covers(w, h)))) {
        if (!live.counts.has(srv)) live.counts.set(srv, new Map());
        const counts = live.counts.get(srv);
        const c = counts.get(h) || { total: 0, blocked: 0, errors: 0 };
        c.total++;
        if (stopped(ev)) c.blocked++;
        if (ev.status >= 500) c.errors++;
        counts.set(h, c);
        live.dirty = true;
      }
      live.pending.push(ev);
      geomap.add(ev);
      graph.add(ev);
    }
    // Several servers: in time order before the oldest go
    if (sorted) live.events.sort((a, b) => a.ts - b.ts);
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

  /** A host without the base domain (all servers: any server's) */
  shortHost(h, server) {
    h = String(h ?? '').replace(/^https?:\/\//, '');
    // A relayed port's connections: its name
    const p = /^(tcp|udp)\/\d+$/.test(h) && this.portOfHost(h, server);
    if (p) return `${p.name} (${this.portLabel(p)})`;
    const bases = [this.info, ...Object.values(this.infoBy)].map((i) => i && i.base_domain);
    const base = bases.filter((b) => b && h.endsWith(`.${b}`)).sort((a, b) => b.length - a.length)[0];
    return base ? h.slice(0, -base.length - 1) : h;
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
