// The server of the page does not answer when it opens: asked again until it
// does, its backups read meanwhile (the central keeps them).

import { api, apiAll } from '../lib/api.js';
import { retrier } from '../lib/retry.js';
import { navigate } from './core.js';

export const offline = () => ({
  /** The server does not answer: asked again, less and less often; the page starts again once it does */
  waitBack() {
    const over = new AbortController();
    const again = retrier(async (signal) => {
      const limit = AbortSignal.any([AbortSignal.timeout(20000), signal]);
      const unknown = !this.servers.length;
      await this.loadServers(limit);
      // Not even the central answered: no page was filled, its backups neither
      if (unknown) return location.reload();
      // It answers, and is not only seen by the central: the page would start again for nothing
      if (this.allMode) {
        const all = await apiAll('/api/info', this.serverNames(), { signal });
        if (!all.some((r) => r.ok)) throw new Error('Aucun serveur ne répond');
      } else if (this.server) await api('GET', '/api/info', undefined, limit);
      over.abort();
      // The backups may be being read: they stay shown while the page starts under them
      if (this.view !== 'sauvegardes') return location.reload();
      this.ready = this.start();
      // Down again meanwhile: waited for anew
      this.ready.then(() => {
        if (this.view !== 'sauvegardes') location.reload();
        else this.fatal = '';
      }, () => {});
    });
    again.later();
    document.addEventListener('visibilitychange', () => { if (!document.hidden) again.now(); }, { signal: over.signal });
  },
  /** Its server down, the backups are read all the same: the central keeps them */
  backupsOnly() { return !!this.fatal && this.view === 'sauvegardes' && this.servers.length > 0; },
  openBackups() { navigate('/sauvegardes'); },
});
