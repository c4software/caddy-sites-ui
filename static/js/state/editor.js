// Site editor (dialog): form with preview rendered by the server, or Caddyfile text.

import { api } from '../lib/api.js';

/** What a form site does */
export const KINDS = [
  { key: 'proxy', label: 'Application', help: 'Relaie vers un conteneur ou un service' },
  { key: 'redirect', label: 'Redirection', help: 'Renvoie vers une autre adresse' },
  { key: 'static', label: 'Fichiers', help: "Sert les fichiers d'un dossier" },
  { key: 'port', label: 'Port TCP/UDP', help: 'Relaie un port tel quel (SSH, base de données…)' },
];

/** Container suggestions shown at once */
const SUGGESTIONS = 8;

export const TOGGLES = [
  { key: 'hsts', label: 'HSTS', help: "Le navigateur n'utilisera plus que HTTPS pour ce domaine (2 ans)" },
  { key: 'streaming', label: 'Envoi immédiat (streaming)', help: 'Pour les flux, SSE et réponses longues : chaque morceau part tout de suite (flush_interval -1)' },
  { key: 'insecure_tls', label: 'Cible HTTPS non vérifiée', help: "L'application répond en HTTPS avec un certificat auto-signé" },
  { key: 'keep_host', label: 'Garder le nom demandé', help: "Transmet le domaine demandé à la cible (header_up Host {host}) : avec une cible HTTPS, Caddy envoie sinon l'adresse de la cible" },
  { key: 'alerts', label: 'Alertes', help: 'Désactivé : ni attaque, ni certificat, ni panne signalés pour ce site' },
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
    // A port relayed: its own fields, the target in spec.upstream (container suggestions)
    const port = site && site.port;
    if (port) site = null;
    const sn = this.info.snippets;
    const spec = site?.spec
      ? JSON.parse(JSON.stringify(site.spec))
      : { kind: 'proxy', hosts: [], description: '', upstream: '', redirect_to: '', keep_path: true, temporary: false, root: '', browse: false, hsts: true, access: sn.access[0]?.snippet || '', sso: false, protect: null, streaming: false, insecure_tls: false, keep_host: false, max_body: '', locations: [] };
    // Each row keyed for x-for; the key is not sent
    if (port) Object.assign(spec, { kind: 'port', upstream: port.target, description: port.description || '' });
    spec.locations = (spec.locations || []).map((l) => ({ path: l.path, upstream: l.upstream || '', access: l.access || null, _id: ++locSeq }));
    this.ed = {
      site: site || null,
      // Address or name of the site copied
      copyOf: '',
      mode: site && !site.spec ? 'text' : 'form',
      name: port ? port.name : '',
      nameTouched: !!(site || port),
      // Port relayed: the one changed (its name), and the fields of the kind
      portOld: port ? port.name : '',
      pf: port
        ? { port: String(port.port), udp: port.udp, crowdsec: port.crowdsec, allow: port.allow.join(' '), disabled: port.disabled, touched: true }
        : { port: '', udp: false, crowdsec: false, allow: '', disabled: false, touched: false },
      hostTouched: !!site,
      hosts: spec.hosts.join(', '),
      spec,
      protectOn: !!spec.protect,
      rate: spec.protect?.rate || 600,
      zone: spec.protect?.zone || '',
      /** Paths AppSec does not inspect, one per line */
      skip: (spec.protect?.appsec_skip || []).join('\n'),
      raw: site?.raw || '',
      // Alerts of the site, a setting of the central: as chosen, and the sites without (null: not read)
      alerts: true,
      muted: null,
      // As opened: what is typed since is not lost without asking
      formBase: '',
      rawBase: site?.raw || '',
      preview: '',
      previewErr: false,
      error: '',
      detail: '',
      saving: false,
      // Open tab, and the one the last refusal points to
      tab: 'site',
      errTab: '',
    };
    this.ed.formBase = this.edForm();
    this.previewSoon();
    this.loadContainers();
    if (!port) this.loadEdAlerts();
  },

  /** A new site from this one: its name and its addresses are left to type */
  copySite(s) {
    this.openEditor(s);
    const e = this.ed;
    if (!e) return;
    Object.assign(e, { site: null, copyOf: s.hosts[0] || s.name, nameTouched: false, hostTouched: false, hosts: '', zone: '' });
    // A site only known as text is copied as it is, its addresses in it
    if (s.spec) e.raw = e.rawBase = '';
    e.spec.hosts = [];
    // Each site its own zones: the limit of one does not count for the other
    for (const l of e.spec.locations) if (l.access?.protect) l.access.protect.zone = '';
    e.formBase = this.edForm();
  },

  async loadEdAlerts() {
    const e = this.ed;
    try {
      const a = await api('GET', '/api/alerts');
      if (this.ed !== e) return;
      const muted = (a.muted || {})[this.server] || [];
      e.alerts = !e.site || !muted.includes(e.site.name);
      e.muted = muted;
    } catch { /* not offered */ }
  },
  edAlertsChanged() {
    const e = this.ed;
    return !!e.muted && e.alerts === (!!e.site && e.muted.includes(e.site.name));
  },
  /** Once the site is saved: its alerts, when they change */
  async saveEdAlerts(e, site) {
    if (!e.muted || e.alerts !== e.muted.includes(site)) return;
    try {
      await api('PUT', '/api/alerts/site', { server: this.server, site, on: e.alerts });
    } catch (err) {
      this.toast(`Site enregistré, mais pas le réglage de ses alertes : ${err.message}`, err);
    }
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
      // A port's name: letters, digits and - only
      e.name = (s.service || s.name).toLowerCase().replace(this.edPort ? /[^a-z0-9-]/g : /[^a-z0-9_.-]/g, '-').replace(/^[^a-z0-9]+/, '').slice(0, 40);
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

  /** Kinds offered: all for a new site; a site stays a site, a port a port */
  edKinds() {
    const e = this.ed;
    if (!e) return [];
    if (e.portOld) return [];
    return e.site ? KINDS.filter((k) => k.key !== 'port') : KINDS;
  },
  get edPort() { return !!this.ed && this.ed.spec.kind === 'port'; },
  edTitle() {
    const e = this.ed;
    if (e.portOld) return 'Modifier ' + e.portOld;
    if (e.site) return 'Modifier ' + (e.site.hosts[0] || e.site.name);
    return this.edPort ? 'Nouveau port relayé' : e.copyOf ? 'Nouveau site, copie de ' + e.copyOf : 'Nouveau site';
  },
  /** The line for the port typed, in the ports: of Caddy's service */
  composeDraft() { const f = this.ed && this.ed.pf; return f && f.port ? this.composeLine({ port: f.port, udp: f.udp }) : ''; },
  /** Ports relayed not set up on this server: nothing can be saved */
  edPortsOff() { return this.edPort && !!this.pt && !this.pt.imported; },

  setKind(k) {
    this.ed.spec.kind = k;
    if (k === 'port') {
      if (!this.pt) this.loadPorts().then(() => this.portDefaults());
      else this.portDefaults();
    }
    if (!this.hasEdTab(this.ed.tab)) this.ed.tab = 'site';
    if (!this.hasEdTab(this.ed.errTab)) this.ed.errTab = '';
    this.previewSoon();
  },

  setUdp(on) {
    this.ed.pf.udp = on;
    this.previewSoon();
  },
  crowdsecTouched() { this.ed.pf.touched = true; },
  /** CrowdSec on a new port when the server has it */
  portDefaults() {
    const f = this.ed && this.ed.pf;
    if (f && !f.touched) f.crowdsec = !!(this.pt && this.pt.crowdsec);
    this.previewSoon();
  },

  /** Tabs of the form: what the kind of site uses, the file generated on a phone */
  edTabs() {
    const e = this.ed;
    if (!e) return [];
    const kind = e.spec.kind;
    const tabs = [{ id: 'site', label: kind === 'port' ? 'Port' : 'Site' }, { id: 'access', label: 'Accès' }];
    if (kind === 'proxy') tabs.push({ id: 'paths', label: 'Chemins', count: e.spec.locations.length });
    if (kind !== 'port') tabs.push({ id: 'options', label: 'Options' });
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
  /** Tab of a refusal from the server: the part of the form it names */
  errorTab(err) { return (err && err.section) || ''; },
  /** A tab the kind of site has */
  hasEdTab(id) { return !!id && this.edTabs().some((t) => t.id === id); },
  /** Back to a wide screen with Aperçu open: its tab is gone, the form's first is shown */
  edResize() {
    if (this.ed && this.ed.tab === 'preview' && window.matchMedia('(min-width: 1024px)').matches) this.ed.tab = 'site';
  },
  toggleLabel(k) { return TOGGLES.find((t) => t.key === k).label; },
  toggleHelp(k) { return TOGGLES.find((t) => t.key === k).help; },

  /** The fields as typed, to compare. Not typed: the kind picked on a new site, CrowdSec
   *  put on by itself, a path left blank */
  edForm() {
    const { spec, pf, name, hosts, protectOn, rate, zone, skip, site, portOld } = this.ed;
    return JSON.stringify([name, hosts, protectOn, rate, zone, skip, {
      ...spec,
      kind: site || portOld ? spec.kind : '',
      locations: spec.locations.filter((l) => l.path.trim() || l.upstream.trim() || l.access),
    }, { ...pf, crowdsec: pf.touched && pf.crowdsec, touched: false }]);
  },
  edTextChanged() { const e = this.ed; return e.mode === 'text' && e.raw !== e.rawBase; },

  /** Before the other dialogs hear of the key (capture): one of them above the editor closes alone */
  edEscape() {
    if (!this.hist && !this.confirm) this.closeEditor();
  },
  closeEditor() {
    const e = this.ed;
    if (!e || e.saving || this.confirm) return;
    if (!this.edTextChanged() && this.edForm() === e.formBase && !this.edAlertsChanged()) return this.dropEditor();
    this.edAsk('Abandonner la saisie ?', 'Vos modifications ne sont pas enregistrées.', 'Abandonner', () => this.dropEditor());
  },
  /** Asked once the key or the click is over: it would close the question too */
  edAsk(title, text, ok, action) {
    const e = this.ed;
    setTimeout(() => {
      if (this.ed === e && !e.saving && !this.confirm) this.confirm = { title, text, ok, cancel: 'Continuer la saisie', action: () => this.ed === e && action() };
    });
  },
  dropEditor() {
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
      keep_host: e.spec.kind === 'proxy' && e.spec.keep_host,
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
              protect: this.info.snippets.public && l.access.protect ? { zone: l.access.protect.zone || this.locZone(l), rate: l.access.protect.rate, appsec_skip: l.access.protect.appsec_skip || [] } : null,
            } } : {}),
          }))
        : [],
      sso: !!(this.info.snippets.sso && e.spec.sso),
      protect: this.info.snippets.public && e.protectOn ? { zone: e.zone.trim() || this.defaultZone(), rate: +e.rate || 600, appsec_skip: this.info.snippets.public_skip ? e.skip.split(/\s+/).filter(Boolean) : [] } : null,
    };
  },

  /** The port relayed, as the server takes it */
  readPort() {
    const e = this.ed;
    const f = e.pf;
    return {
      name: e.name.trim(),
      port: /^\d+$/.test(f.port.trim()) ? Number(f.port.trim()) : 0,
      udp: !!f.udp,
      target: e.spec.upstream.trim(),
      crowdsec: !!f.crowdsec,
      allow: f.allow.split(/[\s,]+/).filter(Boolean),
      disabled: !!f.disabled,
      description: e.spec.description.trim(),
    };
  },
  /** A port reachable from the whole Internet, with no filter */
  edExposed() {
    const e = this.ed;
    if (!e || e.mode !== 'form') return false;
    if (this.edPort) return !e.pf.crowdsec && !e.pf.allow.trim();
    return !(e.spec.access || e.protectOn || e.spec.sso);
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
      const r = this.edPort
        ? await api('POST', '/api/ports/render', this.readPort(), ctl.signal)
        : await api('POST', '/api/render', this.readSpec(), ctl.signal);
      if (this.ed !== e) return;
      e.preview = r.text;
      e.previewErr = false;
      e.errTab = '';
    } catch (err) {
      if (err.name === 'AbortError' || this.ed !== e) return;
      e.preview = err.message;
      e.previewErr = true;
      const tab = this.errorTab(err);
      e.errTab = this.hasEdTab(tab) ? tab : '';
    }
  },

  async editorMode(mode, sure = false) {
    const e = this.ed;
    if (!e || e.saving) return;
    // The latest choice wins: a late answer for the text does not undo a return
    // to the form, even when the form was still shown
    const seq = (e.modeSeq = (e.modeSeq || 0) + 1);
    if (mode === e.mode) return;
    if (mode === 'text') {
      let text = null;
      try { text = (await api('POST', '/api/render', this.readSpec())).text; } catch { /* incomplete form: current text */ }
      if (this.ed !== e || e.modeSeq !== seq) return;
      if (text != null) e.raw = text;
      e.rawBase = e.raw;
      e.mode = 'text';
    } else {
      if (e.site && !e.site.spec) {
        e.error = 'Ce site utilise des directives que le formulaire ne gère pas : il reste en mode texte.';
        return;
      }
      // The edited text is not read back by the form: it starts again from its own values
      if (!sure && this.edTextChanged()) {
        return this.edAsk('Revenir au formulaire ?', 'Le formulaire ne relit pas le texte : ce que vous y avez modifié sera perdu.', 'Revenir au formulaire', () => this.editorMode('form', true));
      }
      e.mode = 'form';
      this.previewSoon();
    }
  },

  async saveSite() {
    if (this.edPort) return this.savePort();
    const e = this.ed;
    const body = e.mode === 'form' ? { spec: this.readSpec() } : { raw: e.raw };
    e.saving = true;
    e.error = '';
    e.detail = '';
    try {
      if (e.site) await api('PUT', `/api/sites/${encodeURIComponent(e.site.name)}`, body);
      else await api('POST', '/api/sites', { ...body, name: e.name.trim() });
      await this.saveEdAlerts(e, e.site ? e.site.name : e.name.trim());
      this.toast(`${e.site ? 'Site modifié' : 'Site créé'} · Caddy rechargé`);
      e.saving = false;
      if (this.ed === e) this.dropEditor();
      await this.refreshSites();
    } catch (err) {
      e.error = err.message;
      e.detail = err.detail;
      e.saving = false;
      // The field refused shown, wherever it is
      const tab = this.errorTab(err);
      if (e.mode === 'form' && this.hasEdTab(tab)) {
        e.errTab = tab;
        this.openEdTab(tab);
      }
    }
  },

  async savePort() {
    const e = this.ed;
    const body = this.readPort();
    e.error = '';
    e.detail = '';
    if (!Number.isInteger(body.port) || body.port < 1 || body.port > 65535) {
      e.error = 'Port d’écoute invalide (1 à 65535)';
      e.errTab = 'site';
      return this.openEdTab('site');
    }
    e.saving = true;
    try {
      if (e.portOld) await api('PUT', '/api/ports/' + encodeURIComponent(e.portOld), body);
      else await api('POST', '/api/ports', body);
      this.toast(`${body.name} : port ${body.port}/${this.portProto(body)} enregistré · Caddy rechargé`);
      e.saving = false;
      if (this.ed === e) this.dropEditor();
      if (this.conn !== 'on') await this.loadPorts();
    } catch (err) {
      e.error = err.message;
      e.detail = err.detail;
      e.saving = false;
      const tab = this.errorTab(err);
      if (this.hasEdTab(tab)) {
        e.errTab = tab;
        this.openEdTab(tab);
      }
    }
  },
});
