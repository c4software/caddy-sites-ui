// Site editor (dialog): form with preview rendered by the server, or Caddyfile text.

import { api } from '../lib/api.js';

export const TOGGLES = [
  { key: 'hsts', label: 'HSTS', help: "Le navigateur n'utilisera plus que HTTPS pour ce domaine (2 ans)" },
  { key: 'streaming', label: 'Envoi immédiat (streaming)', help: 'Pour les flux, SSE et réponses longues : chaque morceau part tout de suite (flush_interval -1)' },
  { key: 'insecure_tls', label: 'Cible HTTPS non vérifiée', help: "L'application répond en HTTPS avec un certificat auto-signé" },
];

// Preview request: not shown, kept out of Alpine's reactivity
let previewTimer = 0;
let previewAbort = null;

export const editor = () => ({
  TOGGLES,
  ed: null,

  openEditor(site) {
    if (!this.info) return;
    const sn = this.info.snippets;
    const spec = site?.spec
      ? JSON.parse(JSON.stringify(site.spec))
      : { hosts: [], description: '', upstream: '', hsts: true, access: sn.access[0]?.snippet || '', sso: false, protect: null, streaming: false, insecure_tls: false, max_body: '' };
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
    };
    this.previewSoon();
  },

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
      upstream: e.spec.upstream.trim(),
      max_body: e.spec.max_body.trim(),
      sso: !!(this.info.snippets.sso && e.spec.sso),
      protect: this.info.snippets.public && e.protectOn ? { zone: e.zone.trim() || this.defaultZone(), rate: +e.rate || 600 } : null,
    };
  },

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
    } catch (err) {
      if (err.name === 'AbortError' || this.ed !== e) return;
      e.preview = err.message;
      e.previewErr = true;
    }
  },

  async editorMode(mode) {
    const e = this.ed;
    if (mode === e.mode) return;
    if (mode === 'text') {
      try { e.raw = (await api('POST', '/api/render', this.readSpec())).text; } catch { /* incomplete form: current text */ }
      if (this.ed !== e) return;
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
    }
  },
});
