// Backups: the central's git history of each server's configuration
// (versions, archives, restoring a whole server), backing up now, and the
// forge it is pushed to (settings tab « Sauvegarde »).

import { api, toLogin } from '../lib/api.js';

const q = (o) => Object.entries(o).filter((e) => e[1] !== undefined && e[1] !== null && e[1] !== '').map((e) => `${e[0]}=${encodeURIComponent(e[1])}`).join('&');

export const backups = () => ({
  /** Page: server shown, state of the backups, its versions and files */
  bk: { server: '', status: null, log: [], files: [], sel: null, diff: '', diffLoading: false, loading: false, busy: '' },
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
    return !!(s && (s.push_error || s.diverged || !s.git || s.servers.some((x) => x.error)));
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
      return;
    }
    if (!this.bk.server || !this.servers.some((s) => s.name === this.bk.server)) {
      this.bk.server = this.allMode ? (this.servers[0] || { name: '' }).name : this.server;
    }
    await Promise.all([this.loadBackupStatus(), this.bkLoad()]);
  },

  bkPick(ev) {
    this.bk.server = ev.target.value;
    this.bkLoad();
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
    b.loading = true;
    b.sel = null;
    b.diff = '';
    try {
      const [log, files] = await Promise.all([api('GET', `/api/backup/log?${q({ server: srv })}`), api('GET', `/api/backup/files?${q({ server: srv })}`)]);
      if (b.server !== srv) return;
      b.log = log.entries;
      b.files = files.files;
    } catch (e) {
      b.log = [];
      b.files = [];
      this.toast('Historique illisible', e);
    } finally {
      b.loading = false;
    }
  },

  async bkSelect(e) {
    const b = this.bk;
    if (b.sel === e.sha) {
      b.sel = null;
      return;
    }
    b.sel = e.sha;
    b.diff = '';
    b.diffLoading = true;
    try {
      const d = await api('GET', `/api/backup/diff?${q({ server: b.server, sha: e.sha })}`);
      if (b.sel === e.sha) b.diff = d.diff;
    } catch (err) {
      this.toast('Version illisible', err);
    } finally {
      if (b.sel === e.sha) b.diffLoading = false;
    }
  },

  /** The server's files at a version, as a .tar.gz */
  async bkDownload(e) {
    try {
      const r = await fetch(`/api/backup/archive?${q({ server: this.bk.server, sha: e.sha })}`, { headers: { 'x-requested-by': 'caddy-sites-ui' }, redirect: 'manual' });
      if (r.status === 401) return toLogin();
      if (!r.ok) {
        const j = await r.json().catch(() => ({}));
        throw Object.assign(new Error(j.error || `${r.status} ${r.statusText}`), { detail: j.detail || '' });
      }
      const url = URL.createObjectURL(await r.blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = `caddy-${this.bk.server}-${e.sha.slice(0, 7)}.tar.gz`;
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
    this.bk.busy = 'run';
    try {
      const r = await api('POST', '/api/backup/run', all ? {} : { server: this.bk.server });
      if (r.ok) this.toast(all ? 'Tous les serveurs sauvegardés' : `${this.bk.server} sauvegardé`);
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
      this.toast(r.ok ? 'Forge rattrapée, sauvegardes envoyées' : 'Forge rattrapée, envoi en échec', r.ok ? undefined : { message: r.push_error });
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
    this.bkRestore = { server: this.bk.server, sha: e.sha, message: e.message, date: e.date, deleteAdded: false, preview: null, loading: true, busy: false };
    this.bkPreview();
  },

  async bkPreview() {
    const r = this.bkRestore;
    if (!r) return;
    r.loading = true;
    r.preview = null;
    try {
      const p = await api('POST', '/api/backup/restore/preview', { server: r.server, sha: r.sha, delete_added: r.deleteAdded });
      if (this.bkRestore === r) r.preview = p;
    } catch (e) {
      this.toast(e.message, e);
      if (this.bkRestore === r) this.bkRestore = null;
    } finally {
      r.loading = false;
    }
  },

  bkToggleDelete() {
    const r = this.bkRestore;
    if (!r || r.busy) return;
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
    this.bkTest = null;
    try {
      this.bkTest = await api('POST', '/api/backup/test', this.bkBody(false));
    } catch (e) {
      this.bkTest = { ok: false, error: e.message, detail: e.detail };
    } finally {
      this.bkBusy = '';
    }
  },

  /** Trusts the host key or the certificate the test showed */
  async bkTrust() {
    const t = this.bkTest;
    if (!t || !t.fingerprints) return;
    this.bkBusy = 'trust';
    try {
      await api('POST', '/api/backup/trust', { url: this.bkForm.url.trim(), fingerprints: t.fingerprints });
      this.toast(t.trust === 'certificate' ? 'Certificat de la forge épinglé' : 'Clé d’hôte de la forge enregistrée');
      this.bkBusy = '';
      await this.bkTestForge();
      const c = await api('GET', '/api/backup/config');
      this.bkForge.known_hosts = c.known_hosts;
      this.bkForge.ca = c.ca;
    } catch (e) {
      this.toast(e.message, e);
    } finally {
      this.bkBusy = '';
    }
  },

  async bkSaveForge(adopt) {
    this.bkBusy = 'save';
    try {
      const r = await api('PUT', '/api/backup/config', this.bkBody(adopt));
      this.toast(r.adopted ? 'Historique de la forge repris, serveurs sauvegardés' : 'Sauvegardes enregistrées');
      if (r.push_error) this.toast('Envoi vers la forge en échec', { message: r.push_error });
      await this.bkForgeLoad();
    } catch (e) {
      if (e.code === 'remote_not_empty') {
        const n = (e.data && e.data.unpushed) || 0;
        this.confirm = {
          title: 'Reprendre l’historique de la forge ?',
          text: `${e.message}. Son historique remplacera celui de ce central${n ? ` : ${n} version${n > 1 ? 's' : ''} d’ici, jamais envoyée${n > 1 ? 's' : ''}, sera perdue${n > 1 ? 's' : ''}` : ''}. L’état actuel des serveurs est ensuite sauvegardé par-dessus. Sinon, annulez et choisissez une autre branche.`,
          ok: 'Reprendre la forge',
          action: () => this.bkSaveForge(true),
        };
      } else {
        this.toast(e.message, e);
      }
    } finally {
      this.bkBusy = '';
    }
  },
});
