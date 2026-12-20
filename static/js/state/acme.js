// Settings, Certificats tab: how Caddy obtains certificates, as its
// configuration says, and how it goes. Read-only: the options are changed
// in the snippets or the Caddyfile; variables are named, never read.

import { api } from '../lib/api.js';
import { sourceLabel } from './certs.js';

/** What a `tls` directive does, in a few words */
function kindLabel(t) {
  if (t.kind === 'internal') return 'Autorité interne de Caddy (navigateurs : non reconnue)';
  if (t.kind === 'files') return 'Certificat chargé depuis des fichiers';
  const then = t.internal_fallback ? ', puis autorité interne de Caddy en secours' : '';
  if (t.dns) return `ACME, défi DNS par ${t.dns}${then}`;
  return `ACME, défi HTTP-01 / TLS-ALPN (ports 80 et 443 joignables depuis Internet)${then}`;
}

export const acme = () => ({
  acme: null,
  acmeError: '',

  async loadAcme() {
    if (this.allMode) return;
    try {
      this.acme = await api('GET', '/api/acme');
      this.acmeError = '';
    } catch (e) {
      this.acme = null;
      this.acmeError = e.message;
    }
  },

  acmeKind: kindLabel,
  /** The authority asked, as the global options say */
  get acmeAuthority() {
    const g = this.acme?.global;
    if (!g) return '';
    if (g.local_certs) return 'Autorité interne de Caddy pour tous les sites (local_certs)';
    if (g.cert_issuer.length) return `Émetteurs : ${g.cert_issuer.join(', ')}`;
    if (g.acme_ca) return g.acme_ca;
    return 'Let’s Encrypt, puis ZeroSSL en secours (par défaut)';
  },
  /** What the sites without a `tls` of their own get */
  get acmeDefaultsText() {
    const a = this.acme;
    if (!a || !a.defaults.length) return '';
    const n = a.defaults.length;
    const what = a.global.local_certs ? 'l’autorité interne de Caddy'
      : a.global.acme_dns ? `le défi DNS global (${a.global.acme_dns})`
      : 'les réglages par défaut de Caddy : défi HTTP-01 / TLS-ALPN, ports 80 et 443 joignables depuis Internet';
    return `${n} site${n > 1 ? 's' : ''} sans directive tls : ${what}`;
  },
  /** A DNS provider the Caddy binary lacks (the check would refuse the change) */
  acmeMissing(dns) {
    const list = this.acme?.dns_providers;
    return !!dns && Array.isArray(list) && !list.includes(dns);
  },
  acmeWhere(p) {
    if (p.where === 'snippet') return `(${p.name})`;
    return p.name;
  },
  acmeWhereLabel(p) { return { snippet: 'snippet', site: 'site', block: 'bloc du Caddyfile' }[p.where] || p.where; },
  acmeSites(p) {
    const n = p.sites.length;
    if (!n) return p.where === 'block' ? '' : 'aucun site actif';
    const shown = p.sites.slice(0, 6).join(', ');
    return `${n} site${n > 1 ? 's' : ''} : ${shown}${n > 6 ? '…' : ''}`;
  },
  /** Certificates in use, by authority */
  get acmeSources() {
    const s = this.acme?.certs?.sources || {};
    return Object.entries(s).map(([k, n]) => ({ key: k, label: sourceLabel(k), n }));
  },
  /** A rule's place: the snippet in the Snippets tab, the site's page */
  acmeOpen(p) {
    if (p.where === 'snippet') this.openSetTab('snippets');
    else if (p.where === 'site') this.openOn({ server: this.server }, '/site/' + encodeURIComponent(p.name));
  },
});
