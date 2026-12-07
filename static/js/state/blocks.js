// Blocked addresses: the /blocages page, and the dialog opened from the
// feed, the map or the statistics to block one address.

import { api } from '../lib/api.js';

/** Durations offered, in hours (0: no limit) */
export const BLOCK_DURATIONS = [
  [1, '1 heure'],
  [24, '24 heures'],
  [24 * 7, '7 jours'],
  [24 * 30, '30 jours'],
  [0, 'Sans limite'],
];

/** IPv4 as a number, or null */
function v4(ip) {
  const p = ip.split('.');
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || +x > 255)) return null;
  return p.reduce((a, x) => a * 256 + +x, 0);
}

/** Whether an entry (address or IPv4 range) covers an address */
function covers(entry, ip) {
  if (entry === ip) return true;
  const [base, bits] = entry.split('/');
  const a = v4(base);
  const b = v4(ip);
  if (a == null || b == null || bits == null) return false;
  const size = 2 ** (32 - +bits);
  return Math.floor(a / size) === Math.floor(b / size);
}

export const blocks = () => ({
  BLOCK_DURATIONS,
  /** Server state: { entries, snippet, exists, order_first, bases, sites, ready } */
  bl: null,
  /** Block dialog: { ip, kind, hours, reason, busy, error } */
  blk: null,
  /** Address typed on the page */
  blNew: '',

  async loadBlocks() {
    try {
      this.bl = await api('GET', '/api/blocks');
    } catch (e) {
      this.toast('Blocages illisibles', e);
    }
  },
  blocksEnter() {
    this.loadBlocks();
  },

  blockedBy(ip) { return ip && this.bl?.entries.find((e) => covers(e.ip, ip)); },

  askBlock(ip, kind = 'public') {
    if (!this.bl) this.loadBlocks();
    this.blk = { ip, kind, hours: 24, reason: '', busy: false, error: '' };
  },

  async doBlock() {
    const b = this.blk;
    b.busy = true;
    b.error = '';
    try {
      await api('POST', '/api/blocks', { ip: b.ip, hours: b.hours, reason: b.reason });
      this.toast(`${b.ip} bloquée · Caddy rechargé`);
      if (this.blk === b) this.blk = null;
      this.blNew = '';
      if (this.conn !== 'on') await this.loadBlocks();
    } catch (e) {
      b.error = e.message;
      b.busy = false;
      // Dialog closed meanwhile: said elsewhere
      if (this.blk !== b) this.toast(e.message, e);
    }
  },

  askUnblock(e) {
    this.confirm = {
      title: `Débloquer ${e.ip} ?`,
      text: 'Cette adresse pourra de nouveau joindre tous les sites.',
      ok: 'Débloquer',
      action: async () => {
        await api('POST', '/api/blocks/remove', { ip: e.ip });
        this.toast(`${e.ip} débloquée · Caddy rechargé`);
        if (this.conn !== 'on') await this.loadBlocks();
      },
    };
  },

  askSetup() {
    const b = this.bl;
    const steps = [];
    if (!b.exists) steps.push(`créer le snippet (${b.snippet})`);
    const missing = b.bases.filter((x) => !x.imports).map((x) => x.name);
    if (missing.length) steps.push(`l'importer dans ${missing.map((m) => `(${m})`).join(', ')}`);
    if (!b.order_first) steps.push('ajouter « order abort first » aux options globales du Caddyfile, pour couper avant les redirections et la connexion SSO');
    this.confirm = {
      title: 'Activer le blocage sur tous les sites ?',
      text: `Modifications : ${steps.join(' ; ')}. Le tout est vérifié par Caddy avant d'être appliqué, et visible dans l'historique.`,
      ok: 'Activer',
      action: async () => {
        await api('POST', '/api/blocks/setup');
        this.toast('Blocage activé · Caddy rechargé');
        await this.loadBlocks();
      },
    };
  },

  untilText(e) {
    if (!e.until) return 'sans limite';
    const left = e.until - Date.now() / 1000;
    if (left < 3600) return `encore ${Math.max(1, Math.round(left / 60))} min`;
    if (left < 86400 * 2) return `encore ${Math.round(left / 3600)} h`;
    return `jusqu'au ${new Date(e.until * 1000).toLocaleDateString('fr-FR', { day: 'numeric', month: 'short' })}`;
  },
});
