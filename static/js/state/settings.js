// Settings view: snippet of each form option, access restrictions, snippets.

import { ApiError, api } from '../lib/api.js';
import { formsOf, formsShown, keepTyped } from '../lib/forms.js';
import { store, stored } from '../lib/format.js';
import { navigate } from './core.js';

export const ROLES = [
  { key: 'tls_no_hsts', title: 'Base', when: 'Dans chaque site', none: 'Les sites n’importent aucune base',
    help: 'Ce que tous les sites partagent : journal d’accès, en-têtes de sécurité, options TLS…' },
  { key: 'tls', title: 'Base avec HSTS', when: 'Case « HSTS » cochée', none: 'Le formulaire ajoute lui-même l’en-tête HSTS',
    help: 'Remplace la base quand HSTS est coché : la même chose, plus l’en-tête Strict-Transport-Security.' },
  { key: 'sso', title: 'Connexion obligatoire', when: 'Case « Connexion obligatoire » cochée', none: 'Option masquée dans le formulaire',
    help: 'Demande une connexion avant d’afficher le site : forward_auth vers Authelia, Authentik, oauth2-proxy… ou basic_auth.' },
  { key: 'public', title: 'Protection Internet', when: 'Case « Protection Internet » cochée', none: 'Option masquée dans le formulaire',
    help: 'Pour les sites ouverts sur Internet : CrowdSec, AppSec, rate_limit… Reçoit deux valeurs : un nom de zone et une limite de requêtes par minute et par IP.' },
  { key: 'public_skip', title: 'Protection Internet, chemins sans AppSec', when: 'Champ « Chemins sans AppSec » rempli', none: 'Champ masqué dans le formulaire',
    help: 'La même protection, sans AppSec sur certains chemins (git, API de CI…). Reçoit la zone, la limite, puis les chemins : par ex. @inspecte not path {args[2:]} puis appsec @inspecte.' },
];

/** What a token opens: id, label, what it does */
export const SCOPES = [
  ['status', 'Supervision', 'lit /api/status, rien d’autre'],
  ['read', 'Agent MCP · lecture', 'lit les sites, le trafic, les certificats et les blocages sur /mcp (et /api/status)'],
  ['write', 'Agent MCP · modification', 'modifie aussi les sites (champs du formulaire) et les blocages'],
  ['raw', 'Agent MCP · texte Caddyfile', 'écrit aussi le texte Caddyfile des sites : autant de pouvoir que vous sur Caddy'],
];
const RAW_WARNING = 'L’agent pourra écrire n’importe quelle directive dans un site, avec autant de pouvoir que vous sur Caddy. Le trafic qu’il lit vient d’Internet et peut contenir des instructions qui lui sont destinées : à réserver à un agent dont vous relisez les changements.';

/** Tabs of the settings page: id, label, other words Ctrl+K finds them by */
export const SETTINGS_TABS = [
  ['form', 'Formulaire', 'snippets de base sso protection'],
  ['acces', 'Accès', 'restrictions adresses sans limite de débit'],
  ['snippets', 'Snippets', 'caddyfile'],
  ['acme', 'Certificats', 'acme dns letsencrypt'],
  ['mcp', 'MCP', 'agents journal'],
  ['jetons', 'Jetons', 'tokens accès'],
  ['supervision', 'Supervision', 'status monitoring'],
  ['alertes', 'Alertes', 'attaques pannes notifications apprise telegram slack mail ntfy webhook home assistant'],
  ['sauvegarde', 'Sauvegarde', 'git forge'],
];
const SET_TAB = 'settings-tab';
const firstTab = () => {
  const t = stored(SET_TAB);
  return SETTINGS_TABS.some((x) => x[0] === t) ? t : 'form';
};

const lines = (t) => t.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

export const settings = () => ({
  ROLES,
  SETTINGS_TABS,
  /** Tab shown, kept in the browser */
  setTab: firstTab(),
  openSetTab(id) {
    this.setTab = id;
    store(SET_TAB, id);
    if (id === 'mcp') this.refreshMcp();
    if (id === 'acme') this.loadAcme();
    if (id === 'alertes') this.loadAlerts();
    if (this.$refs.setBody) this.$refs.setBody.scrollTop = 0;
    this.$nextTick(() => this.centerTab(this.$refs.setTabs));
  },
  /** From another page (Ctrl+K): the page opens on this tab, and loads it */
  goSetTab(id) {
    if (this.view === 'reglages') return this.openSetTab(id);
    this.setTab = id;
    store(SET_TAB, id);
    navigate('/reglages');
  },
  /** Tabs shown: all servers, only the page's own (a server's settings need it chosen) */
  setTabs() { return this.allMode ? SETTINGS_TABS.filter((x) => !this.serverTabId(x[0])) : SETTINGS_TABS; },
  serverTabId(id) { return id !== 'mcp' && id !== 'jetons' && id !== 'sauvegarde' && id !== 'alertes'; },
  /** A tab of the server shown (not the page's own tokens and MCP) */
  serverTab() { return this.serverTabId(this.setTab); },
  /** Arrows, Home and End move between the tabs */
  tabKey(e) {
    const tabs = this.setTabs();
    const n = tabs.length;
    const i = tabs.findIndex((x) => x[0] === this.setTab);
    const next = { ArrowRight: (i + 1) % n, ArrowLeft: (i - 1 + n) % n, Home: 0, End: n - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    this.openSetTab(tabs[next][0]);
    this.$nextTick(() => this.$refs.setTabs?.querySelector('[aria-selected="true"]')?.focus());
  },
  /** On a phone the tabs scroll in their track: the open one is brought into view */
  centerTab(track) {
    requestAnimationFrame(() => {
      const on = track?.querySelector('[aria-selected="true"]');
      if (!on) return;
      const box = track.getBoundingClientRect();
      if (!box.width) return; // view still hidden
      const b = on.getBoundingClientRect();
      track.scrollLeft += b.left - box.left - (box.width - b.width) / 2;
    });
  },
  /** As read from the server */
  settings: null,
  SCOPES,
  /** Tokens as read, the one being made, and the one shown */
  tok: null,
  /** MCP server (tools and the rights they need) and its journal */
  mcpInfo: null,
  mcpLog: [],
  mcpWritesOnly: false,
  mcpSeq: 0,
  /** server: '' for all, or one's name */
  newTok: { name: '', scope: 'read', server: '' },
  shownTok: null,
  /** Being edited */
  set: { roles: {}, access: [], snippets: [], newAccess: { name: '', label: '', ranges: '' }, unlimited: '', newSnip: { name: '', text: '', auto: true } },

  /** Reads started: only the last one counts */
  setSeq: 0,
  /** One save at a time */
  setBusy: false,

  /** What is being typed stays. `sent`, after a save: the form saved (`id`), and the `forms` then */
  async loadSettings(sent = null) {
    const seq = ++this.setSeq;
    const st = await api('GET', '/api/settings');
    if (seq !== this.setSeq) return;
    const next = formsOf(st);
    const clash = this.settings ? keepTyped(next, formsOf(this.settings), this.set, sent) : [];
    this.settings = st;
    this.info.snippets = st.roles;
    Object.assign(this.set, next);
    if (clash.length) this.toast(`${clash.join(', ')} : modifié entre-temps`, new ApiError('Votre saisie en cours est gardée ; l’enregistrer telle quelle annulerait ce changement.', ''));
  },

  /** Route handler; without `ctx`, read again where it is (a version put back) */
  async settingsEnter(ctx) {
    try {
      await this.ready;
    } catch {
      return; // server unreachable: already shown
    }
    if (this.allMode) {
      if (this.serverTabId(this.setTab)) this.setTab = 'jetons';
    } else {
      // A save under way reads them itself, with what it sent
      if (!ctx || !this.setBusy) {
        // Left without saving: back to what the server has, not shown as if saved
        if (ctx && this.settings) Object.assign(this.set, formsOf(this.settings));
        this.loadSettings().catch((e) => this.toast('Réglages illisibles', e));
      }
      if (this.setTab === 'acme') this.loadAcme();
    }
    this.shownTok = null;
    this.loadTokens().catch((e) => this.toast('Jetons illisibles', e));
    this.loadMcp().catch((e) => this.toast('Serveur MCP illisible', e));
    this.bkForgeLoad();
    // Reads every server: only when shown
    if (this.setTab === 'alertes') this.loadAlerts();
  },

  roleLine(r, name) {
    if (r.key === 'public') return `import ${name} <zone> <requêtes/min>`;
    if (r.key === 'public_skip') return `import ${name} <zone> <requêtes/min> <chemin>…`;
    return `import ${name}`;
  },
  snippetBody(name) { return name ? this.settings?.snippets.find((x) => x.name === name)?.body || '' : ''; },

  /** Example file with the chosen snippets (including those not saved yet) */
  roleExample() {
    const r = this.set.roles;
    const host = `app.${this.info?.base_domain || 'example.com'}`;
    const access = this.set.access[0];
    const out = [[`${host} {`, '']];
    if (r.tls) out.push([`\timport ${r.tls}`, 'base avec HSTS']);
    else {
      if (r.tls_no_hsts) out.push([`\timport ${r.tls_no_hsts}`, 'base']);
      out.push(['\theader Strict-Transport-Security …', 'HSTS']);
    }
    if (access) out.push([`\timport ${access.snippet}`, `accès : ${access.label}`]);
    if (r.sso) out.push([`\timport ${r.sso}`, 'connexion']);
    if (r.public) out.push([`\timport ${r.public} app 600`, 'protection']);
    out.push(['\treverse_proxy app:8080', 'cible']);
    out.push(['}', '']);
    return out;
  },

  /** A role's select shows its value once the snippets it lists are there */
  syncRole(el, key) {
    // Read here so that x-effect runs again when the snippets change
    void this.snippetNames;
    this.$nextTick(() => { el.value = this.set.roles[key] ?? ''; });
  },

  get snippetNames() { return (this.settings?.snippets || []).map((x) => x.name); },
  used(name) { return this.settings?.used[name] || []; },
  usedText(name) {
    const u = this.used(name);
    return u.length ? `utilisé par ${u.join(', ')}` : 'utilisé par aucun site';
  },

  /** `saved`: the form saved */
  async settingsRun(fn, done, saved = '') {
    if (this.setBusy) return this.toast('Un enregistrement est déjà en cours : réessayez dans un instant');
    this.setBusy = true;
    const forms = formsShown(this.set);
    try {
      await fn();
      this.toast(done);
      await this.loadSettings({ id: saved, forms });
      await this.refreshSites();
    } catch (e) {
      this.toast(e.message, e);
    } finally {
      this.setBusy = false;
    }
  },

  /** Saved roles, with another access list (unsaved choices of the form stay aside) */
  rolesPayload(access) {
    const r = this.settings.roles;
    return { tls: r.tls, tls_no_hsts: r.tls_no_hsts, sso: r.sso, public: r.public, public_skip: r.public_skip || '', access };
  },

  saveRoles() {
    return this.settingsRun(() => api('PUT', '/api/settings', { ...this.set.roles, access: this.settings.roles.access }), 'Briques enregistrées', 'roles');
  },

  saveAccess(a) {
    const label = a.label.trim();
    return this.settingsRun(() => (a.editable
      ? api('PUT', `/api/access/${encodeURIComponent(a.snippet)}`, { label, ranges: lines(a.ranges) })
      : api('PUT', '/api/settings', this.rolesPayload(this.settings.roles.access.map((x) => (x.snippet === a.snippet ? { ...x, label } : x))))),
    `${a.snippet} enregistré`, `access:${a.snippet}`);
  },

  /** Addresses the rate limit of the protection snippets leaves alone */
  saveUnlimited() {
    return this.settingsRun(() => api('PUT', '/api/unlimited', { ips: lines(this.set.unlimited) }), 'Adresses sans limite enregistrées', 'unlimited');
  },

  /** What saving does to a protection snippet's zones */
  unlimitedText(p) {
    const custom = p.custom ? ` ; ${p.custom} zone${p.custom > 1 ? 's' : ''} avec un match propre, à adapter à la main (import sans_limite)` : '';
    if (p.zones > p.ready + p.custom) return `${p.name} : sa limite sera modifiée à l’enregistrement (match { import sans_limite })${custom}`;
    return `${p.name} : ${p.ready ? 'limite appliquée sauf à ces adresses' : 'non modifié à l’enregistrement'}${custom}`;
  },
  unlimitedWarn(p) { return p.zones !== p.ready; },

  get unlimitedProtections() {
    return (this.settings?.unlimited?.protections || []).filter((p) => p.zones > 0);
  },

  removeAccess(a) {
    // A snippet of addresses is deleted with it; another one is only taken off the list
    return this.settingsRun(() => (a.editable
      ? api('DELETE', `/api/access/${encodeURIComponent(a.snippet)}`)
      : api('PUT', '/api/settings', this.rolesPayload(this.settings.roles.access.filter((x) => x.snippet !== a.snippet)))),
    `${a.snippet} retiré`);
  },

  addAccess() {
    const n = this.set.newAccess;
    const name = n.name.trim();
    const label = n.label.trim() || name;
    if (!name) return;
    if (this.settings.roles.access.some((a) => a.snippet === name)) {
      this.toast(`${name} est déjà dans la liste`, new ApiError('', ''));
      return;
    }
    const existing = this.settings.snippets.find((x) => x.name === name);
    return this.settingsRun(async () => {
      if (existing && !existing.ranges) {
        await api('PUT', '/api/settings', this.rolesPayload([...this.settings.roles.access, { snippet: name, label }]));
      } else {
        const ranges = lines(n.ranges);
        await api('PUT', `/api/access/${encodeURIComponent(name)}`, { label, ranges: ranges.length ? ranges : existing?.ranges || [] });
      }
      this.set.newAccess = { name: '', label: '', ranges: '' };
    }, 'Restriction ajoutée');
  },

  saveSnippet(x) {
    return this.settingsRun(() => api('PUT', `/api/snippets/${encodeURIComponent(x.name)}`, { text: x.body }), `${x.name} enregistré · Caddy rechargé`, `snippets:${x.name}`);
  },

  deleteSnippet(x) {
    this.confirm = {
      title: `Supprimer le snippet ${x.name} ?`,
      text: `Le bloc (${x.name}) sera retiré de ${x.file} et Caddy rechargé.`,
      ok: 'Supprimer',
      action: () => this.settingsRun(() => api('DELETE', `/api/snippets/${encodeURIComponent(x.name)}`), `${x.name} supprimé · Caddy rechargé`),
    };
  },

  async loadMcp() {
    const seq = ++this.mcpSeq;
    const [info, log] = await Promise.all([api('GET', '/api/mcp'), api('GET', `/api/mcp/log?limit=1000&writes=${this.mcpWritesOnly}`)]);
    // An older answer arriving late is dropped
    if (seq !== this.mcpSeq) return;
    this.mcpInfo = info;
    this.mcpLog = log.entries;
  },
  refreshMcp() { this.loadMcp().catch((e) => this.toast('Journal MCP illisible', e)); },
  toggleMcpWrites() {
    this.mcpWritesOnly = !this.mcpWritesOnly;
    this.refreshMcp();
  },
  /** Names of the tokens that open /mcp */
  mcpTokenNames() {
    if (!this.tok || this.tok.broken) return [];
    return [...this.tok.tokens.filter((t) => t.scope !== 'status').map((t) => t.name), ...this.tok.env.filter((e) => !e.off && e.scope !== 'status').map((e) => e.var)];
  },
  /** From the token list when read (kept fresh by the Jetons tab), else from the server */
  mcpOn() { return this.tok ? this.mcpTokenNames().length > 0 : !!(this.mcpInfo && this.mcpInfo.on); },
  mcpState() {
    if (!this.mcpInfo && !this.tok) return '';
    if (!this.mcpOn()) return 'Désactivé : aucun jeton n’ouvre /mcp';
    const n = this.mcpTokenNames();
    return `Actif · ${n.length} jeton${n.length > 1 ? 's' : ''} : ${n.join(', ')}`;
  },
  mcpUrl() { return `${location.origin}/mcp`; },
  /** To the Jetons tab, the form set for an agent */
  newAgentToken() {
    this.newTok.scope = 'read';
    this.openSetTab('jetons');
    this.$nextTick(() => document.getElementById('tok-name')?.focus());
  },
  mcpTools(need) { return this.mcpInfo ? this.mcpInfo.tools.filter((t) => t.need === need) : []; },
  mcpRawTools() { return this.mcpInfo ? this.mcpInfo.tools.filter((t) => t.raw_text).map((t) => t.name).join(', ') : ''; },
  mcpResult(e) { return e.ok ? 'ok' : (e.error || 'erreur'); },

  async loadTokens() {
    this.tok = await api('GET', '/api/tokens');
  },

  /** A token's rights: those offered, and its own kept shown */
  rowScopes(t) { return SCOPES.filter((x) => x[0] === t.scope || this.scopesShown().includes(x)); },
  /** Rights offered: without a login of the page's own, reading only */
  scopesShown() { return this.tok && this.tok.read_only ? SCOPES.filter((x) => x[0] === 'status' || x[0] === 'read') : SCOPES; },
  scopeLabel(id) { return SCOPES.find((x) => x[0] === id)?.[1] || id; },
  scopeHelp(id) { return SCOPES.find((x) => x[0] === id)?.[2] || ''; },
  tokUsed(t) { return t.used ? `utilisé le ${this.dateTime(t.used)}` : 'pas utilisé depuis le démarrage'; },
  tokMeta(t) { return [t.created ? `créé le ${this.dateTime(t.created)}` : '', this.tokUsed(t)].filter(Boolean).join(' · '); },
  tokList() { return this.tok ? this.tok.tokens : []; },
  envList() { return this.tok ? this.tok.env : []; },
  tokCount() { return this.tok ? this.tok.tokens.length + this.tok.env.length : 0; },
  /** A token that works */
  hasActiveTok() { return !!this.tok && !this.tok.broken && (this.tok.tokens.length > 0 || this.tok.env.some((e) => !e.off)); },
  /** A select shows what is saved; `_dep`, unused, is read by x-effect so
   *  that it runs again when that changes too (the options of the select) */
  syncValue(el, v, _dep) { this.$nextTick(() => { el.value = v; }); },

  /** Rights that change things: such a token names its servers when there are several */
  writes(scope) { return scope === 'write' || scope === 'raw'; },
  /** A token that writes, open to every server (made before 1.0) */
  tokWide(t) { return this.multiServer && this.writes(t.scope) && !t.servers; },
  /** New token: one that writes starts on the current server, not on all */
  fixNewServer() {
    if (this.multiServer && this.writes(this.newTok.scope) && !this.newTok.server) {
      this.newTok.server = (this.servers.find((s) => s.name === this.server) || this.servers[0]).name;
    }
  },
  isShown(t) { return !!this.shownTok && this.shownTok.id === t.id; },

  /** Commands for the token just made, or with a placeholder */
  mcpCommand() {
    const t = this.shownTok && this.shownTok.scope !== 'status' ? this.shownTok.token : '<jeton>';
    return `claude mcp add --transport http caddy ${location.origin}/mcp --header "Authorization: Bearer ${t}"`;
  },
  statusCommand() {
    const t = this.shownTok ? this.shownTok.token : '<jeton>';
    // A token of some servers: /api/status reads those (another's would be refused)
    const url = this.shownTok && this.shownTok.servers ? '/api/status' : this.statusUrl();
    return `curl -H "Authorization: Bearer ${t}" ${location.origin}${url}`;
  },
  madeCommand() { return this.shownTok && this.shownTok.scope !== 'status' ? this.mcpCommand() : this.statusCommand(); },

  async tokRun(fn, msg) {
    await fn();
    await this.loadTokens();
    this.toast(msg);
  },
  /** Errors of a change made without the confirmation dialog */
  tokTry(fn, msg) { return this.tokRun(fn, msg).catch((e) => this.toast(e.message, e)); },

  createToken() {
    const name = this.newTok.name.trim();
    const scope = this.newTok.scope;
    const servers = this.newTok.server ? [this.newTok.server] : null;
    if (!name) return;
    const make = async () => {
      const r = await api('POST', '/api/tokens', { name, scope, servers });
      this.shownTok = { id: r.id, name, scope, servers, token: r.token };
      this.newTok.name = '';
    };
    if (scope !== 'raw') return this.tokTry(make, 'Jeton créé');
    this.confirm = { title: 'Laisser cet agent écrire du Caddyfile ?', text: RAW_WARNING, ok: 'Créer le jeton', action: () => this.tokRun(make, 'Jeton créé') };
  },

  /** From the token's select: shown back as saved until the change is done */
  setScope(t, el) {
    const scope = el.value;
    el.value = t.scope;
    if (scope === t.scope) return;
    const put = async () => {
      await api('PUT', `/api/tokens/${encodeURIComponent(t.id)}`, { scope });
      if (this.shownTok && this.shownTok.id === t.id) this.shownTok.scope = scope;
    };
    const run = () => this.tokRun(put, `Droits de ${t.name} enregistrés`);
    if (scope !== 'raw') return this.tokTry(put, `Droits de ${t.name} enregistrés`);
    this.confirm = { title: 'Laisser cet agent écrire du Caddyfile ?', text: RAW_WARNING, ok: 'Autoriser', action: run };
  },

  /** A token's servers, for its select: '' all, a name, or '+' several */
  tokServer(t) {
    if (!t.servers) return '';
    const one = t.servers.length === 1 && this.servers.some((s) => s.name === t.servers[0]);
    return one ? t.servers[0] : '+';
  },
  tokServersText(t) { return t.servers ? t.servers.join(', ') : 'tous les serveurs'; },
  /** Servers a token names that the central no longer has */
  tokGone(t) { return (t.servers || []).filter((n) => !this.servers.some((s) => s.name === n)); },
  setTokServer(t, el) {
    const v = el.value;
    el.value = this.tokServer(t);
    if (v === this.tokServer(t) || v === '+') return;
    const label = v ? `Jeton ${t.name} limité à ${v}` : `Jeton ${t.name} ouvert à tous les serveurs`;
    const servers = v ? [v] : null;
    this.tokTry(async () => {
      await api('PUT', `/api/tokens/${encodeURIComponent(t.id)}`, { servers });
      if (this.shownTok && this.shownTok.id === t.id) this.shownTok.servers = servers;
    }, label);
  },

  revokeToken(t) {
    this.confirm = {
      title: `Révoquer « ${t.name} » ?`,
      text: 'Le jeton cesse de fonctionner tout de suite. Ce qui l’utilise devra en recevoir un nouveau.',
      ok: 'Révoquer',
      action: () => this.tokRun(async () => {
        await api('DELETE', `/api/tokens/${encodeURIComponent(t.id)}`);
        if (this.shownTok && this.shownTok.id === t.id) this.shownTok = null;
      }, `${t.name} révoqué`),
    };
  },

  envToggle(e) {
    const off = !e.off;
    const run = () => this.tokRun(() => api('PUT', `/api/tokens/env/${e.var}`, { off }), off ? `${e.var} désactivé` : `${e.var} réactivé`);
    if (!off && e.scope === 'raw') {
      this.confirm = { title: 'Laisser cet agent écrire du Caddyfile ?', text: RAW_WARNING, ok: 'Réactiver', action: run };
      return;
    }
    if (!off) return this.tokTry(() => api('PUT', `/api/tokens/env/${e.var}`, { off }), `${e.var} réactivé`);
    this.confirm = {
      title: `Désactiver ${e.var} ?`,
      text: 'Le jeton de la variable d’environnement ne fonctionne plus, jusqu’à ce que vous le réactiviez ici.',
      ok: 'Désactiver',
      action: run,
    };
  },

  copyText(text) {
    navigator.clipboard.writeText(text).then(() => this.toast('Copié'), (e) => this.toast('Copie impossible', e));
  },

  newSnipName() {
    const n = this.set.newSnip;
    if (n.auto || !n.text.trim()) {
      n.text = `(${n.name.trim()}) {\n\t\n}\n`;
      n.auto = true;
    }
  },

  createSnippet() {
    const n = this.set.newSnip;
    const name = n.name.trim();
    if (!name) return;
    return this.settingsRun(async () => {
      await api('PUT', `/api/snippets/${encodeURIComponent(name)}`, { text: n.text });
      this.set.newSnip = { name: '', text: '', auto: true };
    }, 'Snippet créé · Caddy rechargé');
  },
});
