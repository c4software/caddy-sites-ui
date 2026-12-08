// Settings view: snippet of each form option, access restrictions, snippets.

import { ApiError, api } from '../lib/api.js';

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

const lines = (t) => t.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

export const settings = () => ({
  ROLES,
  /** As read from the server */
  settings: null,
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
