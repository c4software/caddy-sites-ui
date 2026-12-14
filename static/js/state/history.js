// Versions of a configuration file (dialog), from the central's git
// history: list, difference with the file as it is now, restoration.

import { api } from '../lib/api.js';

const q = (o) => Object.entries(o).filter((e) => e[1] !== undefined && e[1] !== null).map((e) => `${e[0]}=${encodeURIComponent(e[1])}`).join('&');

export const history = () => ({
  /** Dialog: server, file, title, versions, selected version and its difference */
  hist: null,

  /** A site's file, as its server names it */
  siteKey(s) { return `${this.infoOf(s).sites_subdir}/${s.name}.caddy`; },

  /** `server`: the file's (all servers: the site's own) */
  async openHistory(file, title, server) {
    const srv = server || this.server;
    this.hist = { server: srv, file, title: title || file, versions: [], sel: null, diff: '', gone: false, diffLoading: false, loading: true, busy: false };
    // The reactive copy: compared with this.hist later, and its changes are shown
    const h = this.hist;
    try {
      const d = await api('GET', `/api/backup/log?${q({ server: srv, path: file })}`);
      if (this.hist !== h) return;
      h.versions = d.entries;
      // The newest version is the file as it is: show the one before
      const first = d.entries[1] || d.entries[0];
      if (first) await this.selectVersion(first);
    } catch (e) {
      this.toast('Historique illisible', e);
    } finally {
      h.loading = false;
    }
  },

  closeHistory() {
    if (!this.hist?.busy) this.hist = null;
  },

  /** A version: what restoring it would change in the file as it is now */
  async selectVersion(v) {
    const h = this.hist;
    h.sel = v.sha;
    h.diff = '';
    // Taken away by that version: nothing to put back
    h.gone = v.deleted;
    h.diffLoading = false;
    if (v.deleted) return;
    h.diffLoading = true;
    try {
      const d = await api('GET', `/api/backup/diff?${q({ server: h.server, sha: v.sha, path: h.file, against: 'current' })}`);
      if (this.hist !== h || h.sel !== v.sha) return;
      h.diff = d.diff;
    } catch (e) {
      if (this.hist === h && h.sel === v.sha) h.sel = null;
      this.toast('Version illisible', e);
    } finally {
      if (this.hist === h && (h.sel === v.sha || h.sel === null)) h.diffLoading = false;
    }
  },

  /** Lines of the difference, with their kind for colouring */
  diffLines(text) {
    return (text || '').split('\n').filter((l, i, a) => i < a.length - 1 || l).map((l, i) => {
      const kind = l.startsWith('@@') ? 'hunk' : l.startsWith('+++') || l.startsWith('---') ? 'head' : l[0] === '+' ? 'add' : l[0] === '-' ? 'del' : 'same';
      return { i, l, kind };
    });
  },

  /** Short id of a version */
  short(sha) { return (sha || '').slice(0, 7); },

  histReadOnly() {
    const s = this.servers.find((x) => x.name === (this.hist && this.hist.server));
    return !!(s && s.read_only);
  },

  async restoreVersion() {
    const h = this.hist;
    const v = h && h.versions.find((x) => x.sha === h.sel);
    if (!v || v.deleted || h.busy || this.histReadOnly()) return;
    h.busy = true;
    try {
      const r = await api('POST', '/api/backup/restore', { server: h.server, sha: v.sha, path: h.file });
      this.toast(`${h.title} : version ${this.short(v.sha)} restaurée · Caddy rechargé`);
      if (r.commit_error) this.toast('Restauration faite, sauvegarde en retard', { message: r.commit_error });
      h.busy = false;
      this.hist = null;
      // The editor under it holds the file as it was: closed, to be opened again
      this.closeEditor();
      if (h.server === this.server) await this.refreshSites();
      if (this.view === 'reglages') this.settingsEnter();
      if (this.view === 'sauvegardes') await Promise.all([this.loadBackupStatus(), this.bkLoad()]);
    } catch (e) {
      this.toast(e.message, e);
      h.busy = false;
    }
  },
});
