// Blocked addresses: the /blocages page, and the dialog opened from the
// feed, the map or the statistics to block one address.

import { api } from '../lib/api.js';
import { navigate } from './core.js';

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

/** IPv6 address as a BigInt, or null */
function v6(ip) {
  if (!ip.includes(':')) return null;
  let [head, tail] = ip.split('::');
  if (ip.split('::').length > 2) return null;
  // An IPv4 tail (::ffff:1.2.3.4) as two groups
  const last = (tail ?? head).split(':').at(-1);
  const four = v4(last);
  const fix = (s) => {
    if (!s) return [];
    const g = s.split(':');
    if (four != null && g.at(-1) === last) g.splice(-1, 1, (four >>> 16).toString(16), (four & 0xffff).toString(16));
    return g;
  };
  const h = tail === undefined ? [] : fix(head);
  const t = tail === undefined ? fix(head) : fix(tail);
  if (tail !== undefined && h.length + t.length >= 8) return null;
  const groups = tail === undefined ? t : [...h, ...new Array(8 - h.length - t.length).fill('0'), ...t];
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  return groups.reduce((a, g) => (a << 16n) + BigInt(parseInt(g, 16)), 0n);
}

/** Whether an entry (address or range, IPv4 or IPv6) covers an address */
export function covers(entry, ip) {
  if (entry === ip) return true;
  const [base, bits] = entry.split('/');
  if (bits == null || !/^\d{1,3}$/.test(bits)) return false;
  const a = v4(base);
  const b = v4(ip);
  if (a != null && b != null) {
    if (+bits > 32) return false;
    const size = 2 ** (32 - +bits);
    return Math.floor(a / size) === Math.floor(b / size);
  }
  const x = v6(base);
  const y = v6(ip);
  if (x == null || y == null || +bits > 128) return false;
  const shift = BigInt(128 - +bits);
  return x >> shift === y >> shift;
}

export const blocks = () => ({
  BLOCK_DURATIONS,
  /** Server state: { entries, snippet, exists, order_first, bases, sites, ready } */
  bl: null,
  /** Block dialog: { ip, kind, hours, reason, busy, error } */
  blk: null,
  /** Address typed on the page */
  blNew: '',
  /** CrowdSec's bans: { configured, error, bans } */
  cs: null,
  /** CrowdSec's allowlists (read only): { configured, error, lists } */
  al: null,
  /** Address whose bans are to be lifted */
  csIp: '',
  /** Address (and why) to allowlist: the command to run is shown */
  alIp: '',
  alWhy: '',

  async loadBlocks() {
    if (this.allMode) return;
    try {
      this.bl = await api('GET', '/api/blocks');
    } catch (e) {
      this.toast('Blocages illisibles', e);
    }
  },
  /** Bases that do not import the block snippet yet */
  basesWithout() { return ((this.bl && this.bl.bases) || []).filter((x) => !x.imports); },

  async blocksEnter() {
    // Blocks are a server's: all servers, the dashboard
    if (this.allMode) return navigate('/');
    try {
      await this.ready;
    } catch {
      return; // server unreachable: already shown
    }
    this.loadBlocks();
    this.loadCrowdsec();
  },

  /** CrowdSec's bans and allowlists, through the agent's machine account */
  async loadCrowdsec() {
    if (this.allMode) return;
    const [b, a] = await Promise.allSettled([api('GET', '/api/crowdsec/bans'), api('GET', '/api/crowdsec/allowlists')]);
    this.cs = b.status === 'fulfilled' ? b.value : { configured: true, error: b.reason.message, bans: [] };
    this.al = a.status === 'fulfilled' ? a.value : { configured: true, error: a.reason.message, lists: [] };
  },
  /** Every allowlisted address, with its list */
  get alItems() { return ((this.al && this.al.lists) || []).flatMap((l) => l.items.map((i) => ({ ...i, list: l.name, key: l.name + ' ' + i.value }))); },
  allowlistedBy(ip) { return ip && this.alItems.find((i) => covers(i.value, ip)); },
  /** The list an address goes to: the first one there is, or a new one */
  alList() { const l = this.al && this.al.lists.find((x) => !x.console); return l ? l.name : 'caddy-sites-ui'; },
  /** cscli commands (run in CrowdSec's container) for the address typed */
  alCommand() {
    const ip = this.alIp.trim();
    if (!ip) return '';
    const list = this.alList();
    const quote = (s) => "'" + s.replace(/'/g, "'\\''") + "'";
    const why = this.alWhy.trim();
    const out = [];
    if (!(this.al && this.al.lists.some((x) => x.name === list))) out.push(`docker exec crowdsec cscli allowlists create ${list} -d ${quote('Adresses de confiance')}`);
    out.push(`docker exec crowdsec cscli allowlists add ${list} ${quote(ip)}${why ? ' -d ' + quote(why) : ''}`);
    return out.join('\n');
  },
  /** A banned address to allowlist: the command filled in */
  allowBan(b) {
    this.alIp = b.value;
    this.alWhy = `Ban levé (${this.banScenario(b)})`;
    this.$nextTick(() => document.getElementById('allowlist')?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
  },
  alExpires(i) { return i.expires ? 'jusqu’au ' + new Date(i.expires).toLocaleDateString('fr-FR', { day: 'numeric', month: 'short', year: 'numeric' }) : 'sans limite'; },
  banLeft(b) {
    if (b.left == null) return '—';
    if (b.left < 3600) return `${Math.max(1, Math.round(b.left / 60))} min`;
    if (b.left < 86400 * 2) return `${Math.round(b.left / 3600)} h`;
    return `${Math.round(b.left / 86400)} j`;
  },
  /** Decisions on the address (banned again each time the scenario fired) */
  banCount(b) { return (b.ids && b.ids.length) || 1; },
  banCountText(b) { return this.banCount(b) > 1 ? `× ${this.banCount(b)}` : ''; },
  banWhere(b) { return [b.country, b.as_name].filter(Boolean).join(' · ') || '—'; },
  banScenario(b) { return (b.scenario || '').replace(/^crowdsecurity\//, '') || b.origin; },
  askLift(b) {
    if (this.noWrite) return this.needServer();
    this.confirm = {
      title: `Lever le ban de ${b.value} ?`,
      server: this.onServer,
      text: `${this.banCount(b) > 1 ? `${this.banCount(b)} décisions` : 'Décision'} de CrowdSec (${this.banScenario(b)}). Caddy ${this.banCount(b) > 1 ? 'les' : 'la'} retire à sa prochaine mise à jour (moins d'une minute) ; CrowdSec pourra de nouveau bannir l'adresse si elle recommence, sauf si elle est en liste blanche.`,
      ok: 'Lever',
      action: async () => {
        const r = await api('POST', '/api/crowdsec/unban', this.banCount(b) > 1 ? { ids: b.ids } : { id: b.id });
        this.toast(r.deleted ? `Ban de ${b.value} levé` : `Ban de ${b.value} déjà terminé`);
        await this.loadCrowdsec();
      },
    };
  },
  askLiftIp() {
    if (this.noWrite) return this.needServer();
    const ip = this.csIp.trim();
    if (!ip) return;
    this.confirm = {
      title: `Lever tous les bans de ${ip} ?`,
      server: this.onServer,
      text: 'Toutes les décisions CrowdSec sur cette adresse, listes communautaires comprises. Caddy les retire à sa prochaine mise à jour.',
      ok: 'Lever',
      action: async () => {
        const r = await api('POST', '/api/crowdsec/unban', { ip });
        this.toast(r.deleted ? `${r.deleted} décision${r.deleted > 1 ? 's' : ''} levée${r.deleted > 1 ? 's' : ''} pour ${ip}` : `Aucun ban en cours pour ${ip}`);
        this.csIp = '';
        await this.loadCrowdsec();
      },
    };
  },

  blockedBy(ip) { return ip && this.bl?.entries.find((e) => covers(e.ip, ip)); },

  askBlock(ip, kind = 'public') {
    if (this.noWrite) return this.needServer();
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
    if (this.noWrite) return this.needServer();
    this.confirm = {
      title: `Débloquer ${e.ip} ?`,
      server: this.onServer,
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
    if (this.noWrite) return this.needServer();
    const b = this.bl;
    const steps = [];
    if (!b.exists) steps.push(`créer le snippet (${b.snippet})`);
    const missing = b.bases.filter((x) => !x.imports).map((x) => x.name);
    if (missing.length) steps.push(`l'importer dans ${missing.map((m) => `(${m})`).join(', ')}`);
    if (!b.order_first) steps.push('ajouter « order abort first » aux options globales du Caddyfile, pour couper avant les redirections et la connexion SSO');
    this.confirm = {
      title: 'Activer le blocage sur tous les sites ?',
      server: this.onServer,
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
