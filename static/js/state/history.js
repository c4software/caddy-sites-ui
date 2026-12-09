// Versions of a configuration file (dialog): list, difference with the
// current file, restoration.

import { api } from '../lib/api.js';

export const SOURCES = {
  initial: ['avant la première modification', 'bg-neutral-800 text-neutral-300 border-neutral-700'],
  ui: ['depuis cette page', 'bg-emerald-950 text-emerald-300 border-emerald-800'],
  external: ['modifié à la main', 'bg-violet-950 text-violet-300 border-violet-900'],
};

export const history = () => ({
  SOURCES,
  /** Dialog: file, title, versions, selected version and its difference */
  hist: null,
  /** Files with a history (settings page) */
  histFiles: [],

  siteKey(s) { return `${this.info.sites_subdir}/${s.name}.caddy`; },

  async openHistory(file, title) {
    this.hist = { file, title: title || file, versions: [], exists: true, sel: null, diff: '', content: null, loading: true, busy: false };
    // The reactive copy: compared with this.hist later, and its changes are shown
    const h = this.hist;
    try {
      const d = await api('GET', `/api/history?file=${encodeURIComponent(file)}`);
      if (this.hist !== h) return;
      h.versions = d.versions;
      h.exists = d.exists;
      // The newest version is the current file: show the one before
      const first = d.versions[d.exists ? 1 : 0] || d.versions[0];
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

  async selectVersion(v) {
    const h = this.hist;
    h.sel = v.id;
    h.diff = '';
    h.content = null;
    h.diffLoading = true;
    try {
      const d = await api('GET', `/api/history/version?file=${encodeURIComponent(h.file)}&id=${v.id}`);
      if (this.hist !== h || h.sel !== v.id) return;
      h.diff = d.diff;
      h.content = d.content;
    } catch (e) {
      if (this.hist === h && h.sel === v.id) h.sel = null;
      this.toast('Version illisible', e);
    } finally {
      if (this.hist === h && (h.sel === v.id || h.sel === null)) h.diffLoading = false;
    }
  },

  /** Lines of the difference, with their kind for colouring */
  diffLines(text) {
    return (text || '').split('\n').filter((l, i, a) => i < a.length - 1 || l).map((l, i) => {
      const kind = l.startsWith('@@') ? 'hunk' : l.startsWith('+++') || l.startsWith('---') ? 'head' : l[0] === '+' ? 'add' : l[0] === '-' ? 'del' : 'same';
      return { i, l, kind };
    });
  },

  async restoreVersion() {
    if (this.noWrite) return this.needServer();
    const h = this.hist;
    const v = h.versions.find((x) => x.id === h.sel);
    if (!v || h.busy) return;
    h.busy = true;
    try {
      await api('POST', '/api/history/restore', { file: h.file, id: v.id });
      this.toast(`${h.title} : version du ${this.dateTime(v.id / 1000)} ${v.deleted ? 'appliquée (fichier supprimé)' : 'restaurée'} · Caddy rechargé`);
      h.busy = false;
      this.hist = null;
      // The editor under it holds the file as it was: closed, to be opened again
      this.closeEditor();
      await this.refreshSites();
      if (this.view === 'reglages') this.settingsEnter();
    } catch (e) {
      this.toast(e.message, e);
      h.busy = false;
    }
  },

  async loadHistoryFiles() {
    try {
      this.histFiles = (await api('GET', '/api/history')).files;
    } catch {
      this.histFiles = [];
    }
  },
});
