// Site editor (dialog): form with preview rendered by the server, or Caddyfile text.

import { api } from '../lib/api.js';

/** What a form site does */
export const KINDS = [
  { key: 'proxy', label: 'Application', help: 'Relaie vers un conteneur ou un service' },
  { key: 'redirect', label: 'Redirection', help: 'Renvoie vers une autre adresse' },
  { key: 'static', label: 'Fichiers', help: "Sert les fichiers d'un dossier" },
];

/** Container suggestions shown at once */
const SUGGESTIONS = 8;

export const TOGGLES = [
  { key: 'hsts', label: 'HSTS', help: "Le navigateur n'utilisera plus que HTTPS pour ce domaine (2 ans)" },
  { key: 'streaming', label: 'Envoi immédiat (streaming)', help: 'Pour les flux, SSE et réponses longues : chaque morceau part tout de suite (flush_interval -1)' },
  { key: 'insecure_tls', label: 'Cible HTTPS non vérifiée', help: "L'application répond en HTTPS avec un certificat auto-signé" },
];

/** Keys of the path rows */
let locSeq = 0;

// Preview request: not shown, kept out of Alpine's reactivity
let previewTimer = 0;
let previewAbort = null;

export const editor = () => ({
  TOGGLES,
  KINDS,
  ed: null,
  /** Running containers from the server: null until asked, then { available, error?, containers } */
  dockers: null,

  openEditor(site) {
    if (!this.info) return;
    const sn = this.info.snippets;
    const spec = site?.spec
      ? JSON.parse(JSON.stringify(site.spec))
      : { kind: 'proxy', hosts: [], description: '', upstream: '', redirect_to: '', keep_path: true, temporary: false, root: '', browse: false, hsts: true, access: sn.access[0]?.snippet || '', sso: false, protect: null, streaming: false, insecure_tls: false, max_body: '', locations: [] };
    // Each row keyed for x-for; the key is not sent
    spec.locations = (spec.locations || []).map((l) => ({ path: l.path, upstream: l.upstream || '', access: l.access || null, _id: ++locSeq }));
    this.ed = {
      site: site || null,
      mode: site && !site.spec ? 'text' : 'form',
      name: '',
      nameTouched: !!site,
      hostTouched: !!site,
      hosts: spec.hosts.join(', '),
      spec,
      protectOn: !!spec.protect,
      rate: spec.protect?.rate || 600,
      zone: spec.protect?.zone || '',
      raw: site?.raw || '',
      preview: '',
      previewErr: false,
      error: '',
      detail: '',
      saving: false,
      // Open tab, and the one the last refusal points to
      tab: 'site',
      errTab: '',
    };
    this.previewSoon();
    this.loadContainers();
  },

  async loadContainers() {
    try {
      this.dockers = await api('GET', '/api/containers');
    } catch (e) {
      this.dockers = { available: false, error: e.message };
    }
  },

  /** One suggestion per container and port, filtered by what the target field holds */
  get suggestions() {
    const e = this.ed;
    if (!e || !this.dockers?.available) return [];
    const q = e.spec.upstream.trim().toLowerCase();
    const out = [];
    for (const c of this.dockers.containers) {
      const ports = c.ports.length ? c.ports : [null];
      for (const p of ports) {
        const target = p ? `${c.name}:${p}` : c.name;
        if (q && !`${target} ${c.service} ${c.project} ${c.image}`.toLowerCase().includes(q)) continue;
        if (target === e.spec.upstream.trim()) continue;
        out.push({ ...c, port: p, target });
      }
    }
    // Containers no site uses first
    out.sort((a, b) => (a.used_by.length > 0) - (b.used_by.length > 0));
    return out.slice(0, SUGGESTIONS);
  },

  /** Fills the target, and the name and domain while they are not typed */
  pickContainer(s) {
    const e = this.ed;
    e.spec.upstream = s.target;
    if (!e.site && !e.nameTouched) {
      e.name = (s.service || s.name).toLowerCase().replace(/[^a-z0-9_.-]/g, '-').replace(/^[^a-z0-9]+/, '');
      this.nameToHost();
    }
    this.previewSoon();
  },

  addLocation() {
    this.ed.spec.locations.push({ path: '', upstream: '', access: null, _id: ++locSeq });
  },
  /** Value of a path's access select: @site, @internet or a snippet */
  locMode(l) {
    if (!l.access) return '@site';
    return l.access.access || '@internet';
  },
  setLocAccess(l, v) {
    if (v === '@site') l.access = null;
    else l.access = { access: v === '@internet' ? '' : v, sso: l.access ? l.access.sso : false, protect: l.access ? l.access.protect : null };
    this.previewSoon();
  },
  setLocSso(l, on) {
    if (!l.access) return;
    l.access.sso = on;
    this.previewSoon();
  },
  /** Zone left empty: named from the site and the path when sent */
  toggleLocProtect(l, on) {
    if (!l.access) return;
    l.access.protect = on ? { zone: '', rate: 120 } : null;
    this.previewSoon();
  },
  locRate(l) { return l.access && l.access.protect ? l.access.protect.rate : ''; },
  /** A whole number; anything else left to the server's check */
  setLocRate(l, v) {
    if (!l.access || !l.access.protect) return;
    const n = Number(v);
    l.access.protect.rate = Number.isInteger(n) && n > 0 ? n : 0;
    this.previewSoon();
  },
  /** Rate limit zone of a path: the site's, then the path */
  locZone(l) {
    return `${this.defaultZone()}_${l.path.replace(/[^a-z0-9]+/gi, '_').replace(/^_+|_+$/g, '').toLowerCase() || 'path'}`.slice(0, 64);
  },
  /** Paths reachable from the Internet with neither protection nor login */
  openPaths() {
    const e = this.ed;
    if (!e || e.spec.kind !== 'proxy') return [];
    const sn = this.info.snippets;
    return e.spec.locations
      .filter((l) => l.path.trim() && l.access && !l.access.access && !(sn.sso && l.access.sso) && !(sn.public && l.access.protect))
      .map((l) => l.path.trim());
  },
  removeLocation(i) {
    this.ed.spec.locations.splice(i, 1);
    this.previewSoon();
  },

  setKind(k) {
    this.ed.spec.kind = k;
    if (!this.hasEdTab(this.ed.tab)) this.ed.tab = 'site';
    if (!this.hasEdTab(this.ed.errTab)) this.ed.errTab = '';
    this.previewSoon();
  },

  /** Tabs of the form: what the kind of site uses, the file generated on a phone */
  edTabs() {
    const e = this.ed;
    if (!e) return [];
    const kind = e.spec.kind;
    const tabs = [{ id: 'site', label: 'Site' }, { id: 'access', label: 'Accès' }];
    if (kind === 'proxy') tabs.push({ id: 'paths', label: 'Chemins', count: e.spec.locations.length });
    if (kind !== 'redirect') tabs.push({ id: 'options', label: 'Options' });
    tabs.push({ id: 'preview', label: 'Aperçu', err: e.previewErr && !e.errTab });
    for (const t of tabs) if (t.id === e.errTab) t.err = true;
    return tabs;
  },
  openEdTab(id) {
    this.ed.tab = id;
    this.$nextTick(() => this.centerTab(this.$refs.edTabs));
  },
  /** Arrows, Home and End between the tabs shown (Aperçu only on a phone) */
  edTabKey(ev) {
    const shown = [...ev.currentTarget.parentElement.querySelectorAll('[role="tab"]')].filter((b) => b.offsetParent);
    const i = shown.indexOf(ev.currentTarget);
    const n = shown.length;
    const next = { ArrowRight: (i + 1) % n, ArrowLeft: (i - 1 + n) % n, Home: 0, End: n - 1 }[ev.key];
    if (next === undefined) return;
    ev.preventDefault();
    this.openEdTab(shown[next].id.replace('edtab-', ''));
    this.$nextTick(() => shown[next].focus());
  },
  /** Tab of a refusal from the server, by how its wording starts (sites.rs):
   *  the values typed come after, and never decide */
  errorTab(msg) {
    const m = String(msg || '');
    const starts = (...p) => p.some((x) => m.startsWith(x));
    // A path's own errors start with it: « /mcp : accès inconnu »
    if (m.startsWith('/') || starts('chemin ', 'cible invalide pour ', 'les chemins ') || /^\d+ chemins /.test(m)) return 'paths';
    if (starts('taille invalide', 'streaming et ')) return 'options';
    if (starts('accès inconnu', 'aucun snippet ', 'nom de zone invalide', 'la limite doit ')) return 'access';
    if (starts('il faut au moins un domaine', 'domaine invalide', 'cible invalide', 'adresse de redirection invalide', '« garder le chemin »', 'dossier invalide')) return 'site';
    return '';
  },
  /** A tab the kind of site has */
  hasEdTab(id) { return !!id && this.edTabs().some((t) => t.id === id); },
  /** Back to a wide screen with Aperçu open: its tab is gone, the form's first is shown */
  edResize() {
    if (this.ed && this.ed.tab === 'preview' && window.matchMedia('(min-width: 1024px)').matches) this.ed.tab = 'site';
  },
  toggleLabel(k) { return TOGGLES.find((t) => t.key === k).label; },
  toggleHelp(k) { return TOGGLES.find((t) => t.key === k).help; },

  closeEditor() {
    if (!this.ed || this.ed.saving) return;
    previewAbort?.abort();
    clearTimeout(previewTimer);
    this.ed = null;
  },

  defaultZone() {
    const e = this.ed;
    return (e.name || e.site?.name || e.hosts.split(/[\s,.]+/)[0] || 'site').replace(/[^a-z0-9_-]/gi, '_').toLowerCase();
  },

  readSpec() {
    const e = this.ed;
    return {
      ...e.spec,
      hosts: e.hosts.split(/[\s,]+/).filter(Boolean),
      description: e.spec.description.trim(),
      upstream: e.spec.kind === 'proxy' ? e.spec.upstream.trim() : '',
      redirect_to: e.spec.kind === 'redirect' ? e.spec.redirect_to.trim() : '',
      root: e.spec.kind === 'static' ? e.spec.root.trim() : '',
      streaming: e.spec.kind === 'proxy' && e.spec.streaming,
      insecure_tls: e.spec.kind === 'proxy' && e.spec.insecure_tls,
      max_body: e.spec.kind === 'redirect' ? '' : e.spec.max_body.trim(),
      // Rows left blank are not paths
      locations: e.spec.kind === 'proxy'
        ? e.spec.locations
          .filter((l) => l.path.trim() || l.upstream.trim() || l.access)
          .map((l) => ({
            // /api/ and /api cover the same
            path: l.path.trim().replace(/(.)\/+$/, '$1'),
            upstream: l.upstream.trim(),
            ...(l.access ? { access: {
              access: l.access.access,
              sso: !!(this.info.snippets.sso && l.access.sso),
              protect: this.info.snippets.public && l.access.protect ? { zone: l.access.protect.zone || this.locZone(l), rate: l.access.protect.rate } : null,
            } } : {}),
          }))
        : [],
      sso: !!(this.info.snippets.sso && e.spec.sso),
      protect: this.info.snippets.public && e.protectOn ? { zone: e.zone.trim() || this.defaultZone(), rate: +e.rate || 600 } : null,
    };
  },

  /** The name typed: the host follows it until typed itself */
  nameInput() { this.ed.nameTouched = true; this.nameToHost(); this.previewSoon(); },
  hostInput() { this.ed.hostTouched = true; this.hostToName(); },

  nameToHost() {
    const e = this.ed;
    if (!e.hostTouched) {
      const n = e.name.trim().toLowerCase();
      e.hosts = n && this.info.base_domain ? `${n}.${this.info.base_domain}` : n;
    }
  },
  hostToName() {
    const e = this.ed;
    if (!e.nameTouched && !e.site) e.name = (e.hosts.split(/[\s,]+/)[0] || '').split('.')[0].toLowerCase().replace(/[^a-z0-9_.-]/g, '');
  },

  accessOptions() {
    const sn = this.info.snippets;
    const ranges = (name) => this.settings?.snippets.find((x) => x.name === name)?.ranges;
    return [
      ...sn.access.map((a) => {
        const r = ranges(a.snippet);
        return { value: a.snippet, label: a.label, help: r ? `Seulement ${r.map((x) => (x === 'private_ranges' ? 'réseaux privés' : x)).join(', ')}` : `Limité par import ${a.snippet}` };
      }),
      { value: '', label: 'Internet', help: 'Joignable par tout le monde' },
    ];
  },

  bricks() {
    const sn = this.info.snippets;
    return [sn.tls, sn.tls_no_hsts, ...sn.access.map((a) => a.snippet), sn.sso, sn.public && `${sn.public} <zone> <req/min>`].filter(Boolean);
  },

  previewSoon() {
    clearTimeout(previewTimer);
    previewTimer = setTimeout(() => this.renderPreview(), 150);
  },

  async renderPreview() {
    const e = this.ed;
    if (!e || e.mode !== 'form') return;
    previewAbort?.abort();
    const ctl = (previewAbort = new AbortController());
    try {
      const r = await api('POST', '/api/render', this.readSpec(), ctl.signal);
      if (this.ed !== e) return;
      e.preview = r.text;
      e.previewErr = false;
      e.errTab = '';
    } catch (err) {
      if (err.name === 'AbortError' || this.ed !== e) return;
      e.preview = err.message;
      e.previewErr = true;
      const tab = this.errorTab(err.message);
      e.errTab = this.hasEdTab(tab) ? tab : '';
    }
  },

  async editorMode(mode) {
    const e = this.ed;
    // The latest choice wins: a late answer for the text does not undo a return
    // to the form, even when the form was still shown
    const seq = (e.modeSeq = (e.modeSeq || 0) + 1);
    if (mode === e.mode) return;
    if (mode === 'text') {
      let text = null;
      try { text = (await api('POST', '/api/render', this.readSpec())).text; } catch { /* incomplete form: current text */ }
      if (this.ed !== e || e.modeSeq !== seq) return;
      if (text != null) e.raw = text;
      e.mode = 'text';
    } else {
      if (e.site && !e.site.spec) {
        e.error = 'Ce site utilise des directives que le formulaire ne gère pas : il reste en mode texte.';
        return;
      }
      // The edited text is not read back by the form: it starts again from its own values
      e.mode = 'form';
      this.previewSoon();
    }
  },

  async saveSite() {
    const e = this.ed;
    const body = e.mode === 'form' ? { spec: this.readSpec() } : { raw: e.raw };
    e.saving = true;
    e.error = '';
    e.detail = '';
    try {
      if (e.site) await api('PUT', `/api/sites/${encodeURIComponent(e.site.name)}`, body);
      else await api('POST', '/api/sites', { ...body, name: e.name.trim() });
      this.toast(`${e.site ? 'Site modifié' : 'Site créé'} · Caddy rechargé`);
      e.saving = false;
      if (this.ed === e) this.closeEditor();
      await this.refreshSites();
    } catch (err) {
      e.error = err.message;
      e.detail = err.detail;
      e.saving = false;
      // The field refused shown, wherever it is
      const tab = this.errorTab(err.message);
      if (e.mode === 'form' && this.hasEdTab(tab)) {
        e.errTab = tab;
        this.openEdTab(tab);
      }
    }
  },
});
