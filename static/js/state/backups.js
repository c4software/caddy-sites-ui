// Backups: the central's git history of each server's configuration
// (versions, archives, restoring a whole server), backing up now, and the
// forge it is pushed to (settings tab « Sauvegarde »).

import { api, toLogin } from '../lib/api.js';

const q = (o) => Object.entries(o).filter((e) => e[1] !== undefined && e[1] !== null && e[1] !== '').map((e) => `${e[0]}=${encodeURIComponent(e[1])}`).join('&');

export const backups = () => ({
  /** Page: server shown, state of the backups, its versions and files */
  bk: { server: '', status: null, log: [], files: [], fileQ: '', sel: null, diff: '', diffLoading: false, loading: false, busy: '', seq: 0, diffSeq: 0 },
  /** Dialog: a whole server put back as a version holds it */
  bkRestore: null,
  /** Settings tab: the forge as read, the form, the last test */
  bkForge: null,
  bkForm: { url: '', branch: 'main', https_user: 'git', name: '', email: '', token: '', ca: '', tokenTouched: false, caTouched: false },
  bkTest: null,
  bkBusy: '',

  /** Something to look at: shown on the menu entry */
  get bkAlert() {
    const s = this.bk.status;
    return !!(s && (s.push_error || s.diverged || !s.git || s.servers.some((x) => x.error || x.outdated)));
  },

  async loadBackupStatus() {
    try {
      this.bk.status = await api('GET', '/api/backup/status');
    } catch {
      this.bk.status = null;
    }
  },

  async backupsEnter() {
    try {
      await this.ready;
    } catch {
      if (!this.servers.length) return;
    }
    if (!this.bk.server || !this.servers.some((s) => s.name === this.bk.server)) {
      this.bk.server = this.allMode ? (this.servers[0] || { name: '' }).name : this.server;
    }
    await Promise.all([this.loadBackupStatus(), this.bkLoad()]);
  },

  bkPick(ev) {
    this.bk.server = ev.target.value;
    this.bk.fileQ = '';
    this.bkLoad();
  },
  /** The selector shows the server of the page once known */
  syncBkServer(el) {
    void this.servers;
    void this.bk.server;
    this.$nextTick(() => { el.value = this.bk.server; });
  },

  /** Files with a history: the server's own, then its sites by name (filtered) */
  bkFileGroups() {
    const q = this.bk.fileQ.trim().toLowerCase();
    const conf = [];
    const sites = [];
    for (const f of this.bk.files) {
      const m = /^[^/]+\/(.+)\.caddy$/.exec(f.file);
      const row = { ...f, label: m ? m[1] : f.file };
      if (q && !row.label.toLowerCase().includes(q)) continue;
      (m ? sites : conf).push(row);
    }
    sites.sort((a, b) => a.label.localeCompare(b.label));
    return [['conf', 'Configuration', conf], ['sites', `Sites (${sites.length})`, sites]].filter((g) => g[2].length).map((g) => ({ id: g[0], title: g[1], files: g[2] }));
  },

  bkServerState() {
    const st = this.bk.status;
    return (st && st.servers.find((x) => x.server === this.bk.server)) || null;
  },

  bkReadOnly() {
    const s = this.servers.find((x) => x.name === this.bk.server);
    return !!(s && s.read_only);
  },

  async bkLoad() {
    const b = this.bk;
    const srv = b.server;
    if (!srv) return;
    // Only the last load counts (another server picked meanwhile)
    const seq = ++b.seq;
    b.loading = true;
    b.sel = null;
    b.diff = '';
    // A version being read is of the list replaced
    b.diffSeq++;
    b.diffLoading = false;
    try {
      const [log, files] = await Promise.all([api('GET', `/api/backup/log?${q({ server: srv })}`), api('GET', `/api/backup/files?${q({ server: srv })}`)]);
      if (b.seq !== seq) return;
      b.log = log.entries;
      b.files = files.files;
    } catch (e) {
      if (b.seq !== seq) return;
      b.log = [];
      b.files = [];
      this.toast('Historique illisible', e);
    } finally {
      if (b.seq === seq) b.loading = false;
    }
  },

  async bkSelect(e) {
    const b = this.bk;
    if (b.sel === e.sha) {
      b.sel = null;
      b.diffSeq++;
      b.diffLoading = false;
      return;
    }
    const seq = ++b.diffSeq;
    b.sel = e.sha;
    b.diff = '';
    b.diffLoading = true;
    try {
      const d = await api('GET', `/api/backup/diff?${q({ server: b.server, sha: e.sha })}`);
      if (b.diffSeq === seq) b.diff = d.diff;
    } catch (err) {
      if (b.diffSeq === seq) this.toast('Version illisible', err);
    } finally {
      if (b.diffSeq === seq) b.diffLoading = false;
    }
  },

  /** The server's files at a version, as a .tar.gz */
  async bkDownload(e) {
    const srv = this.bk.server;
    try {
      const r = await fetch(`/api/backup/archive?${q({ server: srv, sha: e.sha })}`, { headers: { 'x-requested-by': 'caddy-sites-ui' }, redirect: 'manual' });
      if (r.status === 401) return toLogin();
      if (r.type === 'opaqueredirect') throw new Error('Session expirée : rechargez la page');
      if (!r.ok) {
        const j = await r.json().catch(() => ({}));
        throw Object.assign(new Error(j.error || `${r.status} ${r.statusText}`), { detail: j.detail || '' });
      }
      const url = URL.createObjectURL(await r.blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = `caddy-${srv}-${e.sha.slice(0, 7)}.tar.gz`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (err) {
      this.toast('Téléchargement impossible', err);
    }
  },

  /** « Sauvegarder maintenant »: the server shown, or all of them */
  async bkRun(all) {
    if (this.bk.busy) return;
    const srv = this.bk.server;
    this.bk.busy = 'run';
    try {
      const r = await api('POST', '/api/backup/run', all ? {} : { server: srv });
      if (r.ok) this.toast(all ? 'Tous les serveurs sauvegardés' : `${srv} sauvegardé`);
      else this.toast('Sauvegarde incomplète', { message: r.errors.join('\n') });
    } catch (e) {
      this.toast(e.message, e);
    } finally {
      this.bk.busy = '';
    }
    await Promise.all([this.loadBackupStatus(), this.bkLoad()]);
  },

  /** The forge has commits this central has not: taken, ours on top */
  async bkCatchUp() {
    if (this.bk.busy) return;
    this.bk.busy = 'catchup';
    try {
      const r = await api('POST', '/api/backup/catch-up');
      this.toast(r.ok ? 'Forge rattrapée, sauvegardes envoyées' : 'Forge rattrapée, envoi en échec', r.ok ? undefined : { message: r.push_hint || r.push_error });
    } catch (e) {
      this.toast(e.message, e);
    } finally {
      this.bk.busy = '';
    }
    await Promise.all([this.loadBackupStatus(), this.bkLoad()]);
  },

  // ------------------------------------------------------ whole server restored

  bkOpenRestore(e) {
    if (this.bkReadOnly()) return;
    this.bkRestore = { server: this.bk.server, sha: e.sha, message: e.message, date: e.date, deleteAdded: false, preview: null, loading: true, busy: false, seq: 0 };
    this.bkPreview();
  },

  async bkPreview() {
    const r = this.bkRestore;
    if (!r) return;
    const seq = ++r.seq;
    r.loading = true;
    r.preview = null;
    try {
      const p = await api('POST', '/api/backup/restore/preview', { server: r.server, sha: r.sha, delete_added: r.deleteAdded });
      if (this.bkRestore === r && r.seq === seq) r.preview = p;
    } catch (e) {
      if (this.bkRestore !== r || r.seq !== seq) return;
      this.toast(e.message, e);
      this.bkRestore = null;
    } finally {
      if (r.seq === seq) r.loading = false;
    }
  },

  bkToggleDelete() {
    const r = this.bkRestore;
    if (!r || r.busy || r.loading) return;
    r.deleteAdded = !r.deleteAdded;
    this.bkPreview();
  },

  closeRestore() {
    if (!(this.bkRestore && this.bkRestore.busy)) this.bkRestore = null;
  },

  async bkApplyRestore() {
    const r = this.bkRestore;
    if (!r || r.busy || !r.preview || r.preview.empty || r.preview.read_only) return;
    r.busy = true;
    try {
      const d = await api('POST', '/api/backup/restore', { server: r.server, sha: r.sha, delete_added: r.deleteAdded });
      this.toast(`${r.server} : version ${r.sha.slice(0, 7)} restaurée (${d.written} écrit${d.written > 1 ? 's' : ''}, ${d.deleted} supprimé${d.deleted > 1 ? 's' : ''}) · Caddy rechargé`);
      if (d.commit_error) this.toast('Restauration faite, sauvegarde en retard', { message: d.commit_error });
      r.busy = false;
      this.bkRestore = null;
      if (r.server === this.server) await this.refreshSites();
      await this.bkLoad();
    } catch (e) {
      this.toast(e.code === 'restoring' ? 'Une restauration de ce serveur est déjà en cours' : e.message, e);
      r.busy = false;
    }
  },

  // ------------------------------------------------------------------ forge

  async bkForgeLoad() {
    try {
      const c = await api('GET', '/api/backup/config');
      this.bkForge = c;
      this.bkForm = { url: c.url, branch: c.branch, https_user: c.https_user, name: c.name, email: c.email, token: '', ca: '', tokenTouched: false, caTouched: false };
      this.bkTest = null;
    } catch (e) {
      this.toast('Réglage des sauvegardes illisible', e);
    }
    this.loadBackupStatus();
  },

  bkHttps() { return this.bkForm.url.trim().startsWith('https://'); },
  /** An authority in use, or a certificate pinned waiting for the setting */
  bkCaKept() { return !!(this.bkForge && (this.bkForge.ca.length || (this.bkForge.ca_pinned || []).length)); },
  /** A secret typed in: sent; untouched: the one saved is kept */
  bkTouch(what) { this.bkForm[what + 'Touched'] = true; },
  /** The secret saved taken away at the next save */
  bkClear(what) {
    this.bkForm[what] = '';
    this.bkTouch(what);
  },

  /** What the form changes: the secrets only when typed in */
  bkBody(adopt) {
    const f = this.bkForm;
    const body = { url: f.url.trim(), branch: f.branch, https_user: f.https_user, name: f.name, email: f.email };
    if (f.tokenTouched) body.token = f.token;
    if (f.caTouched) body.ca = f.ca;
    if (adopt) body.adopt_remote = true;
    return body;
  },

  async bkGenKey() {
    const make = async () => {
      const r = await api('POST', '/api/backup/key');
      this.bkForge.public_key = r.public_key;
      this.toast('Clé créée : ajoutez-la à la forge (clé de déploiement, en écriture)');
    };
    if (!(this.bkForge && this.bkForge.public_key)) {
      this.bkBusy = 'key';
      try {
        await make();
      } catch (e) {
        this.toast(e.message, e);
      } finally {
        this.bkBusy = '';
      }
      return;
    }
    this.confirm = { title: 'Remplacer la clé SSH ?', text: 'L’ancienne clé est effacée : la forge refusera les envois tant que la nouvelle n’y est pas ajoutée.', ok: 'Remplacer', action: make };
  },

  async bkTestForge() {
    this.bkBusy = 'test';
    try {
      await this.bkRunTest();
    } finally {
      this.bkBusy = '';
    }
  },
  /** The test, its answer kept with the address tested */
  async bkRunTest() {
    this.bkTest = null;
    const body = this.bkBody(false);
    try {
      this.bkTest = Object.assign(await api('POST', '/api/backup/test', body), { url: body.url });
    } catch (e) {
      this.bkTest = { ok: false, error: e.message, detail: e.detail, url: body.url };
    }
  },
  /** Another address: the last test is not about it */
  bkUrlInput() {
    if (this.bkTest && this.bkTest.url !== this.bkForm.url.trim()) this.bkTest = null;
  },

  /** Trusts the host key or the certificate a test or a saving showed (a key
   *  changed asked again first), then tests or saves again */
  async bkTrust(sure) {
    const t = this.bkTest;
    if (!t || !t.trust || !t.fingerprints || this.bkBusy) return;
    if (!sure && t.trust === 'changed') {
      this.confirm = {
        title: `Remplacer la clé connue de ${t.host} ?`,
        text: 'Les clés connues jusqu’ici (barrées) seront remplacées par celles affichées. Acceptez seulement si la forge a été réinstallée ou a changé de clés.',
        ok: 'Faire confiance',
        action: () => this.bkTrust(true),
      };
      return;
    }
    this.bkBusy = 'trust';
    let again = false;
    try {
      await api('POST', '/api/backup/trust', { url: t.url, fingerprints: t.fingerprints, confirmed: !!sure });
      this.toast(t.trust === 'certificate' ? 'Certificat de la forge épinglé' : 'Clé d’hôte de la forge enregistrée');
      // The authority pinned is the one kept: no other pasted over it
      if (t.trust === 'certificate') {
        this.bkForm.ca = '';
        this.bkForm.caTouched = false;
      }
      const c = await api('GET', '/api/backup/config');
      this.bkForge.known_hosts = c.known_hosts;
      this.bkForge.ca = c.ca;
      this.bkForge.ca_pinned = c.ca_pinned;
      this.bkForge.ca_pinned_for = c.ca_pinned_for;
      again = true;
    } catch (e) {
      // Confirmed too late: shown again, fresh
      if (e.code === 'expired') again = true;
      // A key replacing others, not shown as such here: asked
      else if (e.code === 'confirm') { this.bkTest = Object.assign({}, t, { trust: 'changed' }, e.data || {}); }
      else this.toast(e.message, e);
    } finally {
      this.bkBusy = '';
    }
    if (!again) return;
    if (t.from !== 'save') await this.bkTestForge();
    // The history taking replayed for the branch it was confirmed for only
    else if (this.bkForm.url.trim() === t.url) await this.bkSaveForge(!!t.adopt && this.bkBody(false).branch === t.branch);
    else this.bkTest = null;
  },

  async bkSaveForge(adopt) {
    this.bkBusy = 'save';
    // What a test or a saving showed is not about this one
    this.bkTest = null;
    const body = this.bkBody(adopt);
    try {
      const r = await api('PUT', '/api/backup/config', body);
      // A host trusted by itself on its first connection: shown, with its keys
      const h = r.trusted;
      this.toast(r.adopted ? 'Historique de la forge repris, serveurs sauvegardés' : 'Sauvegardes enregistrées');
      if (r.push_error) this.toast('Envoi vers la forge en échec', { message: r.push_hint || r.push_error });
      // (after the reload, which clears it)
      await this.bkForgeLoad();
      if (h && h.host) this.bkTest = { ok: true, auto: true, host: h.host, fingerprints: h.fingerprints, url: body.url };
    } catch (e) {
      if (e.code === 'remote_not_empty') {
        const n = (e.data && e.data.unpushed) || 0;
        this.confirm = {
          title: 'Reprendre l’historique de la forge ?',
          text: `${e.message}. Son historique remplacera celui de ce central${n ? ` : ${n > 1 ? `${n} versions d’ici, jamais envoyées, seront perdues` : 'une version d’ici, jamais envoyée, sera perdue'}` : ''}. L’état actuel des serveurs est ensuite sauvegardé par-dessus. Sinon, annulez et choisissez une autre branche.`,
          ok: 'Reprendre la forge',
          action: () => this.bkSaveForge(true),
        };
      } else if (e.code === 'untrusted' || e.code === 'need_ca') {
        // Shown here; the history taking, if confirmed, kept for saving again
        this.bkTest = Object.assign({}, e.data, { url: body.url, from: 'save', adopt: !!adopt, branch: body.branch });
      } else {
        this.toast(e.message, e);
      }
    } finally {
      this.bkBusy = '';
    }
  },
});
