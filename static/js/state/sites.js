// Site list: filters, traffic counters, enable/disable, deletion.

import { api } from '../lib/api.js';
import { covers, hostKey, store, stored } from '../lib/format.js';
import { live } from '../lib/live.js';
import { navigate } from './core.js';

export const FILTERS = [
  ['all', 'Tous'],
  ['sso', 'SSO'],
  ['local', 'Accès restreint'],
  ['public', 'Internet'],
  ['unprotected', 'Internet sans protection'],
  ['down', 'Cible injoignable'],
  ['off', 'Désactivés'],
];

/** What an entry of the list is: the kind of a form site, a site in text, or a port relayed */
export const KIND_FILTERS = [
  ['', 'Tous les types'],
  ['proxy', 'Applications'],
  ['redirect', 'Redirections'],
  ['static', 'Fichiers'],
  ['text', 'Texte (Caddyfile)'],
  ['port', 'Ports TCP/UDP'],
];

export const NO_TRAFFIC = Object.freeze({ total: 0, blocked: 0, errors: 0, hour: 0, spark: new Array(24).fill(0), max: 1 });


/** Hosts of the log a site answers for: its names, and what its wildcards cover */
function hostsOf(site, stats, counts) {
  if (site.logHost) return new Set([site.logHost]);
  const out = new Set();
  for (const k of new Set(site.hosts.map(hostKey))) {
    if (!k.startsWith('*.')) out.add(k);
    else for (const h of [...Object.keys(stats || {}), ...counts.keys()]) if (covers(k, h)) out.add(h);
  }
  return out;
}

export const sites = () => ({
  FILTERS,
  KIND_FILTERS,
  NO_TRAFFIC,
  /** Kind shown ('' for all) */
  kind: '',
  sites: [],
  /** Counters per site name, computed from stats + live requests */
  traffic: {},
  search: '',
  filter: 'all',
  // Saved choice; without one, cards on narrow screens (the table needs width)
  layout: stored('sites-layout') || (window.innerWidth < 768 ? 'grid' : 'list'),

  /** A server's sites (and its snippet roles); the list shows every server's, in their order */
  setSites(srv, d) {
    this.sitesBy[srv] = d.sites;
    if (d.roles) this.setInfo(srv, { snippets: d.roles });
    // `key` names a site in lists and counters: its name, or server/name for all servers
    const names = this.allMode ? this.serverNames() : [''];
    this.sites = names.flatMap((n) => (this.sitesBy[n] || []).map((s) => ({ ...s, server: n, key: n ? n + '/' + s.name : s.name })));
    this.knowHosts();
    // All servers, a site's page asked before: once every server up has said its sites
    const later = this.leaveLater;
    if (later && this.servers.filter((x) => x.online).every((x) => this.sitesBy[x.name])) {
      this.leaveLater = null;
      this.leaveAll(later[0], later[1]);
    }
  },
  knowHosts() {
    live.known = new Map();
    live.wild = new Map();
    for (const s of [...this.sites, ...this.portRows]) {
      if (!live.known.has(s.server)) live.known.set(s.server, new Set());
      for (const h of s.logHost ? [s.logHost] : s.hosts.map(hostKey)) live.known.get(s.server).add(h);
    }
    for (const [srv, hosts] of live.known) live.wild.set(srv, [...hosts].filter((h) => h.startsWith('*.')));
    this.computeTraffic();
    this.feedSitesChanged();
  },

  async loadSites(quiet) {
    try {
      const d = await api('GET', '/api/sites');
      // The list only (the statistics come with the stream): kept when absent
      if (d.stats) {
        this.statsBy[''] = d.stats;
        live.counts.delete('');
      }
      this.setSites('', d);
    } catch (e) {
      if (!quiet) this.toast('Lecture des sites impossible', e);
    }
  },

  /** After a change: the stream sends the new list; without it, ask for it */
  async refreshSites() {
    if (this.conn !== 'on') await this.loadSites();
  },

  /** Traffic of each site: server statistics + requests received since, computed once per batch */
  computeTraffic() {
    live.dirty = false;
    const all = {};
    for (const site of [...this.sites, ...this.portRows]) {
      const out = { total: 0, blocked: 0, errors: 0, hour: 0, spark: new Array(24).fill(0) };
      const stats = this.statsBy[site.server] || {};
      const counts = live.counts.get(site.server) || new Map();
      for (const h of hostsOf(site, stats, counts)) {
        const st = stats[h];
        if (st) {
          out.total += st.day.total;
          out.blocked += st.day.blocked;
          out.errors += st.day.errors;
          out.hour += st.hour;
          st.spark.forEach((v, i) => (out.spark[i] += v));
        }
        const c = counts.get(h);
        if (c) {
          out.total += c.total;
          out.blocked += c.blocked;
          out.errors += c.errors;
          out.hour += c.total;
          out.spark[23] += c.total;
        }
      }
      out.max = Math.max(1, ...out.spark);
      all[site.key] = out;
    }
    this.traffic = all;
  },

  trafficOf(s) { return this.traffic[s.key || s.name] || NO_TRAFFIC; },
  bar(st, v) { return v ? Math.max(1, (v / st.max) * 20) : 0; },

  /** Colour of a site's initial: from its name, never red (kept for what goes wrong) */
  avatarColor(name) {
    let h = 0;
    for (const c of name) h = (h * 31 + c.charCodeAt(0)) % 360;
    return `hsl(${40 + (h * 270) / 360} 55% 45%)`;
  },
  /** Requests of the last hour, in the menu: refused ones are said, not shown as an error */
  sideCountTitle(s) {
    const t = this.trafficOf(s);
    return `${this.num(t.hour)} requêtes dans l’heure · ${this.num(t.blocked)} refusées et ${this.num(t.errors)} erreurs serveur sur 24 h`;
  },
  /** Line under a site's domains: its description, or its file */
  subOf(s) { return s.description.split('\n')[0] || (s.port ? s.name : s.name + '.caddy'); },
  initial(s) { return this.shortHost(s.hosts[0] || s.name)[0]?.toUpperCase() || '?'; },
  hostsOf(s) { return s.hosts.length ? s.hosts : [s.name]; },
  hrefOf(h) { return /^https?:\/\//i.test(h) ? h : `https://${h}`; },

  matchesSearch(s) {
    const q = this.search.trim().toLowerCase();
    return !q || [s.name, s.description, ...s.hosts, ...s.features.upstreams, s.port && this.portLabel(s.port)].some((v) => String(v || '').toLowerCase().includes(q));
  },
  kindOf(s) { return s.port ? 'port' : s.spec ? s.spec.kind : 'text'; },
  matchesKind(s, k) { return !k || this.kindOf(s) === k; },
  matchesFilter(s, f) {
    if (s.port) return this.portFilter(s, f);
    const x = s.features;
    switch (f) {
      case 'sso': return x.sso;
      case 'local': return !!x.access;
      case 'public': return (!x.access && !x.http_only) || this.internetPaths(s).length > 0;
      case 'unprotected': return this.exposed(s);
      case 'down': return this.siteDown(s);
      case 'off': return !s.enabled;
      default: return true;
    }
  },
  /** A port by the same filters, where they mean something for it */
  portFilter(s, f) {
    const p = s.port;
    switch (f) {
      case 'sso': return false;
      case 'local': return p.allow.length > 0;
      case 'public': return !p.allow.length;
      case 'unprotected': return this.exposed(s);
      case 'down': return this.siteDown(s);
      case 'off': return !s.enabled;
      default: return true;
    }
  },
  /** The list: sites, then ports relayed */
  get rows() { return this.sites.concat(this.portRows); },
  get shown() { return this.rows.filter((s) => this.matchesSearch(s) && this.matchesFilter(s, this.filter) && this.matchesKind(s, this.kind) && this.matchesServer(s)); },
  /** All servers: the sites of one only ('' for all) */
  serverFilter: '',
  /** The same, when there is such a server (an address may name any) */
  get serverOnly() { return this.allMode && this.serverNames().includes(this.serverFilter) ? this.serverFilter : ''; },
  matchesServer(s) { return !this.serverOnly || s.server === this.serverOnly; },
  serverCount(name) { return this.rows.filter((s) => s.server === name && this.matchesSearch(s) && this.matchesFilter(s, this.filter) && this.matchesKind(s, this.kind)).length; },
  get sideSites() { return this.sites.filter((s) => this.matchesSearch(s)); },
  /** Sidebar: sites with requests in the last hour or a target down first; the
   *  others folded (all shown while searching). Order kept: no jumps on each update */
  get sideActive() { return this.sideSites.filter((s) => this.search || this.sideBusy(s)); },
  get sideQuiet() { return this.search ? [] : this.sideSites.filter((s) => !this.sideBusy(s)); },
  sideBusy(s) { return s.enabled && (this.trafficOf(s).hour > 0 || this.siteDown(s)); },
  sideQuietOpen: stored('side-quiet') === 'open',
  toggleSideQuiet() {
    this.sideQuietOpen = !this.sideQuietOpen;
    store('side-quiet', this.sideQuietOpen ? 'open' : 'closed');
  },
  filterCount(f) { return this.rows.filter((s) => this.matchesSearch(s) && this.matchesFilter(s, f) && this.matchesKind(s, this.kind) && this.matchesServer(s)).length; },
  kindCount(k) { return this.rows.filter((s) => this.matchesSearch(s) && this.matchesFilter(s, this.filter) && this.matchesKind(s, k) && this.matchesServer(s)).length; },
  /** Kinds in the selector: those of some entry, and the one chosen */
  kindOptions() { return KIND_FILTERS.filter(([k]) => !k || k === this.kind || this.rows.some((s) => this.kindOf(s) === k)); },
  kindOptionLabel(k, l) { return l + ' (' + this.kindCount(k) + ')'; },
  setLayout(l) {
    this.layout = l;
    store('sites-layout', l);
  },

  /** Checks of the targets of a site's server */
  healthOf(s) { return this.healthBy[(s && s.server) || ''] || {}; },
  /** Check of a target, if it was checked */
  upHealth(u, s) { return s && s.port && (s.port.udp || !s.enabled) ? undefined : this.healthOf(s)[u]; },
  /** An enabled site with a target that does not answer */
  siteDown(s) { return s.enabled && s.features.upstreams.some((u) => this.upHealth(u, s)?.ok === false); },
  upstreamsTitle(s) { return s.features.upstreams.map((u) => u + ' · ' + this.healthTitle(u, s)).join('\n'); },

  healthTitle(u, s) {
    if (s && s.port && s.port.udp) return 'Non vérifiée (UDP : pas de connexion à tester)';
    if (s && s.port && !s.enabled) return 'Non vérifiée (port désactivé)';
    const h = this.healthOf(s)[u];
    if (!h) return this.infoOf(s)?.health_checks === false ? 'Non vérifiée (HEALTH_INTERVAL=0)' : 'Non vérifiée (adresse locale, socket ou valeur variable)';
    return `${h.ok ? 'Répond' : `Injoignable : ${h.error}`} depuis ${new Date(h.since * 1000).toLocaleString('fr-FR')}`;
  },

  /** What a site without a target does */
  noTarget(s) {
    if (s.spec?.kind === 'redirect') return `redirige vers ${s.spec.redirect_to}`;
    if (s.spec?.kind === 'static') return `fichiers de ${s.spec.root}`;
    return '—';
  },

  exposed(s) {
    if (s.port) return !s.port.crowdsec && !s.port.allow.length;
    const f = s.features;
    return (!f.access && !f.http_only && !f.crowdsec && !f.sso) || this.internetPaths(s).some((l) => !l.access.sso && !l.access.protect);
  },
  /** Paths of a form site opened to the Internet (their own access, no access snippet) */
  internetPaths(s) {
    return ((s.spec && s.spec.locations) || []).filter((l) => l.access && !l.access.access);
  },
  badges(s) {
    if (s.port) return this.portBadges(s);
    const f = s.features;
    const b = [];
    const access = (this.infoOf(s).snippets?.access || []).find((a) => a.snippet === f.access);
    if (access) b.push(['bg-sky-950 text-sky-300 border-sky-800', access.label]);
    else if (f.access) b.push(['bg-sky-950 text-sky-300 border-sky-800', f.access]);
    else if (f.http_only) b.push(['bg-neutral-800 text-neutral-300 border-neutral-700', 'HTTP']);
    else b.push(['bg-amber-950 text-amber-300 border-amber-800', 'Internet']);
    if (f.sso) b.push(['bg-emerald-950 text-emerald-300 border-emerald-800', 'SSO']);
    if (f.crowdsec) b.push(['bg-rose-950 text-rose-300 border-rose-900', 'CrowdSec']);
    if (f.appsec) b.push(['bg-rose-950 text-rose-300 border-rose-900', 'AppSec']);
    if (f.rate_limit) b.push(['bg-rose-950 text-rose-300 border-rose-900', 'Débit']);
    if (f.hsts) b.push(['bg-neutral-900 text-neutral-400 border-neutral-800', 'HSTS']);
    if (s.spec?.kind === 'redirect') b.push(['bg-neutral-900 text-neutral-300 border-neutral-700', 'Redirection']);
    if (s.spec?.kind === 'static') b.push(['bg-neutral-900 text-neutral-300 border-neutral-700', 'Fichiers']);
    const paths = (s.spec && s.spec.locations) || [];
    if (paths.length) b.push(['bg-neutral-900 text-neutral-300 border-neutral-700', paths.length === 1 ? '1 chemin' : `${paths.length} chemins`]);
    if (this.internetPaths(s).length) b.push(['bg-amber-950 text-amber-300 border-amber-800', `Internet : ${this.internetPaths(s).map((l) => l.path).join(', ')}`]);
    if (s.spec?.streaming) b.push(['bg-neutral-900 text-neutral-400 border-neutral-800', 'Flux']);
    if (!s.spec) b.push(['bg-violet-950 text-violet-300 border-violet-900', 'Texte']);
    return b;
  },

  portBadges(s) {
    const p = s.port;
    const b = [];
    if (p.allow.length) b.push(['bg-sky-950 text-sky-300 border-sky-800', p.allow.length === 1 ? p.allow[0] : `${p.allow.length} adresses`]);
    else b.push(['bg-amber-950 text-amber-300 border-amber-800', 'Internet']);
    if (p.crowdsec) b.push(['bg-rose-950 text-rose-300 border-rose-900', 'CrowdSec']);
    b.push(['bg-neutral-900 text-neutral-300 border-neutral-700', 'Port ' + this.portProto(p)]);
    if (s.enabled && this.portPublished(s) === false) b.push(['bg-amber-950 text-amber-300 border-amber-800', 'Non publié par Docker']);
    return b;
  },
  /** Actions of a row in the list: a port's are only its own */
  rowActions(s) {
    if (!s.port) return this.menuActions();
    if (this.noWrite) return [];
    return this.siteActions.filter((a) => a.id === 'edit' || a.id === 'delete');
  },

  async toggle(s, box) {
    if (s.port) return this.togglePort(s, box);
    box.disabled = true;
    try {
      const r = await api('POST', `/api/sites/${encodeURIComponent(s.name)}/toggle`);
      this.toast(`${s.name} ${r.enabled ? 'activé' : 'désactivé'} · Caddy rechargé`);
    } catch (e) {
      box.checked = s.enabled;
      this.toast(e.message, e);
    } finally {
      box.disabled = false;
    }
    await this.refreshSites();
  },

  /** `then`: page to show once deleted (the site's own page is gone) */
  askDelete(s, then) {
    if (s.port) return this.askDeletePort(s);
    this.confirm = {
      title: `Supprimer ${s.hosts[0] || s.name} ?`,
      server: this.onServer,
      text: `Le fichier ${s.name}.caddy sera supprimé et Caddy rechargé. Pour le garder de côté, désactivez-le plutôt.`,
      ok: 'Supprimer',
      action: async () => {
        await api('DELETE', `/api/sites/${encodeURIComponent(s.name)}`);
        this.toast(`${s.name} supprimé · Caddy rechargé`);
        await this.refreshSites();
        if (then) navigate(then);
      },
    };
  },

  async reloadCaddy() {
    try {
      await api('POST', '/api/reload');
      this.toast('Caddy rechargé');
    } catch (e) {
      this.toast(e.message, e);
    }
  },
});
