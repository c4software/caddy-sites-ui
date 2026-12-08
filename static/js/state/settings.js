// Settings view: snippet of each form option, access restrictions, snippets.

import { ApiError, api } from '../lib/api.js';
import { store, stored } from '../lib/format.js';

export const ROLES = [
  { key: 'tls_no_hsts', title: 'Base', when: 'Dans chaque site', none: 'Les sites n’importent aucune base',
    help: 'Ce que tous les sites partagent : journal d’accès, en-têtes de sécurité, options TLS…' },
  { key: 'tls', title: 'Base avec HSTS', when: 'Case « HSTS » cochée', none: 'Le formulaire ajoute lui-même l’en-tête HSTS',
    help: 'Remplace la base quand HSTS est coché : la même chose, plus l’en-tête Strict-Transport-Security.' },
  { key: 'sso', title: 'Connexion obligatoire', when: 'Case « Connexion obligatoire » cochée', none: 'Option masquée dans le formulaire',
    help: 'Demande une connexion avant d’afficher le site : forward_auth vers Authelia, Authentik, oauth2-proxy… ou basic_auth.' },
  { key: 'public', title: 'Protection Internet', when: 'Case « Protection Internet » cochée', none: 'Option masquée dans le formulaire',
    help: 'Pour les sites ouverts sur Internet : CrowdSec, AppSec, rate_limit… Reçoit deux valeurs : un nom de zone et une limite de requêtes par minute et par IP.' },
];

/** What an agent may do through /mcp */
export const MCP_MODES = {
  off: 'lecture seule',
  on: 'modifie les sites (champs du formulaire) et les blocages',
  raw: 'modifie aussi le texte Caddyfile des sites',
};

/** Tabs of the settings page: id, label */
export const SETTINGS_TABS = [
  ['form', 'Formulaire'],
  ['acces', 'Accès'],
  ['snippets', 'Snippets'],
  ['mcp', 'MCP'],
  ['supervision', 'Supervision'],
  ['historique', 'Historique'],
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
    if (this.$refs.setBody) this.$refs.setBody.scrollTop = 0;
    this.$nextTick(() => this.centerTab(this.$refs.setTabs));
  },
  /** Arrows, Home and End move between the tabs */
  tabKey(e) {
    const n = SETTINGS_TABS.length;
    const i = SETTINGS_TABS.findIndex((x) => x[0] === this.setTab);
    const next = { ArrowRight: (i + 1) % n, ArrowLeft: (i - 1 + n) % n, Home: 0, End: n - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    this.openSetTab(SETTINGS_TABS[next][0]);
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
  /** MCP server as read, the mode chosen, and a new token (shown once) */
  mcp: null,
  mcpMode: 'off',
  mcpToken: '',
  /** Being edited */
  set: { roles: {}, access: [], snippets: [], newAccess: { name: '', label: '', ranges: '' }, newSnip: { name: '', text: '', auto: true } },

  async loadSettings() {
    const st = await api('GET', '/api/settings');
    this.settings = st;
    this.info.snippets = st.roles;
    const ranges = (name) => st.snippets.find((x) => x.name === name)?.ranges;
    this.set.roles = { tls: st.roles.tls, tls_no_hsts: st.roles.tls_no_hsts, sso: st.roles.sso, public: st.roles.public };
    this.set.access = st.roles.access.map((a) => {
      const r = ranges(a.snippet);
      const exists = st.snippets.some((x) => x.name === a.snippet);
      return { snippet: a.snippet, label: a.label, editable: !exists || !!r, ranges: (r || []).join('\n') };
    });
    this.set.snippets = st.snippets.map((x) => ({ ...x }));
  },

  async settingsEnter() {
    try {
      await this.ready;
    } catch {
      return; // server unreachable: already shown
    }
    this.loadSettings().catch((e) => this.toast('Réglages illisibles', e));
    this.mcpToken = '';
    this.loadMcp().catch((e) => this.toast('Réglages MCP illisibles', e));
    this.loadHistoryFiles();
  },

  roleLine(r, name) { return r.key === 'public' ? `import ${name} <zone> <requêtes/min>` : `import ${name}`; },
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

  async settingsRun(fn, done) {
    try {
      await fn();
      this.toast(done);
      await this.loadSettings();
      await this.refreshSites();
    } catch (e) {
      this.toast(e.message, e);
    }
  },

  /** Saved roles, with another access list (unsaved choices of the form stay aside) */
  rolesPayload(access) {
    const r = this.settings.roles;
    return { tls: r.tls, tls_no_hsts: r.tls_no_hsts, sso: r.sso, public: r.public, access };
  },

  saveRoles() {
    return this.settingsRun(() => api('PUT', '/api/settings', { ...this.set.roles, access: this.settings.roles.access }), 'Briques enregistrées');
  },

  saveAccess(a) {
    const label = a.label.trim();
    return this.settingsRun(() => (a.editable
      ? api('PUT', `/api/access/${encodeURIComponent(a.snippet)}`, { label, ranges: lines(a.ranges) })
      : api('PUT', '/api/settings', this.rolesPayload(this.settings.roles.access.map((x) => (x.snippet === a.snippet ? { ...x, label } : x))))),
    `${a.snippet} enregistré`);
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
    return this.settingsRun(() => api('PUT', `/api/snippets/${encodeURIComponent(x.name)}`, { text: x.body }), `${x.name} enregistré · Caddy rechargé`);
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
    this.mcp = await api('GET', '/api/mcp');
    this.mcpMode = this.mcp.write;
  },

  mcpState() {
    const m = this.mcp;
    if (!m) return '';
    return m.on ? `Actif · ${MCP_MODES[m.write]}` : 'Désactivé';
  },
  mcpSource() {
    const m = this.mcp;
    if (!m) return '';
    if (m.from_page) return m.env.on ? 'Réglé sur cette page, à la place de MCP_TOKEN et MCP_WRITE' : 'Réglé sur cette page';
    return m.env.on ? 'Réglé par MCP_TOKEN et MCP_WRITE' : '';
  },
  mcpModeChanged() { return !!this.mcp && this.mcpMode !== this.mcp.write; },
  mcpCommand() {
    return `claude mcp add --transport http caddy ${location.origin}/mcp --header "Authorization: Bearer ${this.mcpToken || '<jeton>'}"`;
  },

  statusCommand() {
    return `curl -H "Authorization: Bearer ${this.mcpToken || '<jeton>'}" ${location.origin}/api/status`;
  },

  async mcpRun(fn, msg) {
    await fn();
    await this.loadMcp();
    this.toast(msg);
  },
  /** Errors of a change made without the confirmation dialog */
  mcpTry(fn, msg) { return this.mcpRun(fn, msg).catch((e) => this.toast(e.message, e)); },

  saveMcpMode() {
    const write = this.mcpMode;
    const run = () => this.mcpRun(() => api('PUT', '/api/mcp', { write }), 'Droits MCP enregistrés');
    if (write !== 'raw') return this.mcpTry(() => api('PUT', '/api/mcp', { write }), 'Droits MCP enregistrés');
    this.confirm = {
      title: 'Laisser l’agent écrire du Caddyfile ?',
      text: 'Il pourra écrire n’importe quelle directive dans un site, avec autant de pouvoir que vous sur Caddy. Le trafic qu’il lit vient d’Internet et peut contenir des instructions qui lui sont destinées : à réserver à un agent dont vous relisez les changements.',
      ok: 'Autoriser',
      action: run,
    };
  },

  newMcpToken() {
    const make = async () => {
      const r = await api('POST', '/api/mcp/token');
      this.mcpToken = r.token;
    };
    if (!this.mcp?.on && this.mcp?.write !== 'raw') return this.mcpTry(make, 'Jeton créé · MCP actif');
    if (!this.mcp?.on) {
      this.confirm = {
        title: 'Activer le serveur MCP avec le texte Caddyfile ?',
        text: 'Les droits en place laissent l’agent écrire n’importe quelle directive dans un site. Choisissez un autre mode avant si ce n’est pas voulu.',
        ok: 'Créer le jeton',
        action: () => this.mcpRun(make, 'Jeton créé · MCP actif'),
      };
      return;
    }
    this.confirm = {
      title: 'Renouveler le jeton MCP ?',
      text: 'L’ancien jeton cesse de fonctionner tout de suite : les agents qui l’utilisent devront recevoir le nouveau.',
      ok: 'Renouveler',
      action: () => this.mcpRun(make, 'Nouveau jeton créé'),
    };
  },

  mcpOff() {
    this.confirm = {
      title: 'Désactiver le serveur MCP ?',
      text: 'Le jeton est oublié et /mcp ne répond plus, même avec MCP_TOKEN. Un nouveau jeton le réactive, en lecture seule.',
      ok: 'Désactiver',
      action: () => this.mcpRun(async () => {
        await api('DELETE', '/api/mcp/token');
        this.mcpToken = '';
      }, 'Serveur MCP désactivé'),
    };
  },

  mcpForget() {
    this.confirm = {
      title: 'Revenir à MCP_TOKEN et MCP_WRITE ?',
      text: 'Le jeton et les droits réglés ici sont oubliés ; ceux des variables d’environnement reprennent effet.',
      ok: 'Revenir',
      action: () => this.mcpRun(async () => {
        await api('DELETE', '/api/mcp');
        this.mcpToken = '';
      }, 'Réglages MCP de l’environnement repris'),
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
