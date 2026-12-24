// Certificates view: expiry of each certificate and the sites it serves.

import { api, apiAll } from '../lib/api.js';
import { mergeCerts } from '../lib/merge.js';
import { ago } from '../lib/format.js';

/** State computed by the server: label, colour of the text and of the bar (class names whole: Tailwind reads them here) */
const STATES = {
  ok: ['valide', 'text-emerald-400', 'bg-emerald-400'],
  renew: ['renouvellement en retard', 'text-amber-400', 'bg-amber-400'],
  expiring: ['expire bientôt', 'text-rose-400', 'bg-rose-400'],
  expired: ['expiré', 'text-rose-400', 'bg-rose-400'],
};

const DAY = 86400;

/** Short name of Caddy's issuer directory */
export function sourceLabel(source) {
  if (source === 'local') return 'CA interne de Caddy';
  if (source.includes('letsencrypt')) return source.includes('staging') ? "Let's Encrypt (test)" : "Let's Encrypt";
  if (source.includes('zerossl')) return 'ZeroSSL';
  return source;
}

export const certs = () => ({
  certs: null,
  certsUnused: false,

  async certsEnter() {
    try {
      await this.ready;
    } catch {
      return;
    }
    try {
      this.certs = this.allMode ? mergeCerts(await apiAll('/api/certs', this.serverNames())) : await api('GET', '/api/certs');
      for (const f of (this.certs && this.certs.failed) || []) this.toast(`Certificats de ${f.server} illisibles`, new Error(f.error));
    } catch (e) {
      this.toast('Certificats illisibles', e);
    }
  },

  /** Cards whose full list of sites is shown */
  certOpen: {},
  get certList() {
    const list = this.certs?.certs || [];
    return list.filter((c) => this.certsUnused || c.used.length).slice().sort((a, b) => a.not_after - b.not_after);
  },
  /** Hosts without a certificate: those Caddy fails to obtain, with why, and the others */
  get certMissingFailing() { return (this.certs?.missing || []).filter((m) => m.failure); },
  // Without Caddy's data directory every host is "missing": not listed then
  get certMissingOther() { return this.certs?.readable ? (this.certs.missing || []).filter((m) => !m.failure) : []; },
  get certUnusedCount() { return (this.certs?.certs || []).filter((c) => !c.used.length).length; },

  /** Time left, in days, or hours for short-lived certificates */
  certLeft(c) {
    const s = c.not_after - Date.now() / 1000;
    if (s <= 0) return 'expiré';
    return s < 2 * DAY ? `${Math.floor(s / 3600)} h` : `${Math.floor(s / DAY)} j`;
  },
  certState(c) { return STATES[c.state] || STATES.ok; },
  /** Dates of the validity, with the time for short-lived certificates */
  certDate(ts, c) {
    const short = c && c.not_after - c.not_before < 2 * DAY;
    return new Date(ts * 1000).toLocaleString('fr-FR', short ? { dateStyle: 'short', timeStyle: 'short' } : { dateStyle: 'medium' });
  },
  certSource: sourceLabel,
  /** Part of the validity used: bar of the lifetime */
  certLife(c) {
    const span = c.not_after - c.not_before;
    return span > 0 ? Math.min(100, Math.max(0, ((Date.now() / 1000 - c.not_before) / span) * 100)) : 100;
  },
  /** A site using a certificate: its page, on the certificate's server */
  openCertSite(c, u) { this.openOn({ server: c.server || '' }, '/site/' + encodeURIComponent(u.site)); },
  certKey(c) { return `${c.server || ''}|${c.names[0]}|${c.not_after}`; },

  /** Why Caddy fails to obtain a certificate: the cause recognised, else its error */
  failText(f) { return f ? f.hint || f.error : ''; },
  /** Since when it fails, how many attempts, the next one */
  failMeta(f) {
    if (!f) return '';
    const parts = [`échoue depuis ${ago(f.since).replace('il y a ', '')}`, `${f.attempts} essai${f.attempts > 1 ? 's' : ''}`];
    if (f.fallback) parts.unshift('certificat provisoire de l’autorité interne servi en attendant (non reconnu par les navigateurs)');
    if (f.retry && f.retry > Date.now() / 1000) parts.push(`prochain à ${new Date(f.retry * 1000).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' })}`);
    return parts.join(' · ');
  },
  /** Caddy's own error, under the cause when one was recognised */
  failDetail(f) { return f && f.hint ? f.error : ''; },
  /** The certificates of the page read again: Caddy's log said something new */
  certsChanged() {
    if (this.view === 'certificats') this.certsEnter();
    else if (this.view === 'site') this.loadSiteCerts();
    else if (this.view === 'reglages' && this.setTab === 'acme') this.loadAcme();
  },
});
