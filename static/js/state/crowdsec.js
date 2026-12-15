// The /crowdsec page: CrowdSec's bans (and lifting them), the requests
// AppSec refused, its allowlist. Read through the agent's machine account
// on CrowdSec's local API.

import { api } from '../lib/api.js';
import { covers } from './blocks.js';
import { navigate } from './core.js';

/** Tabs: id, label */
export const CROWDSEC_TABS = [
  ['bans', 'Bans'],
  ['appsec', 'Requêtes bloquées (AppSec)'],
  ['liste', 'Liste blanche'],
];

/** Periods of AppSec alerts: hours, label (CrowdSec keeps 7 days) */
export const WAF_PERIODS = [
  [24, '24 h'],
  [168, '7 jours'],
];

/** A rule or scenario's page on CrowdSec's public hub (`author/name`), or '' */
export function hubUrl(kind, name) {
  const m = /^([a-z0-9_-]+)\/([a-z0-9_.-]+)$/i.exec(name || '');
  if (!m || /^\.+$/.test(m[2])) return '';
  return `https://app.crowdsec.net/hub/author/${m[1]}/${kind}/${m[2]}`;
}

export const crowdsec = () => ({
  CROWDSEC_TABS,
  WAF_PERIODS,
  csTab: 'bans',
  /** CrowdSec's bans: { configured, error, bans } */
  cs: null,
  /** CrowdSec's allowlists (read only): { configured, error, lists } */
  al: null,
  /** AppSec's requests: { configured, error, hours, limit, full, blocks, rules } */
  waf: null,
  wafHours: 24,
  /** Only one address's requests (typed, or from a ban) */
  wafIp: '',
  wafBusy: false,
  /** Reads started: only the last one's answer is shown */
  wafSeq: 0,
  /** Address whose bans are to be lifted */
  csIp: '',
  /** Address (and why) to allowlist: the command to run is shown */
  alIp: '',
  alWhy: '',

  async crowdsecEnter() {
    // CrowdSec is a server's: all servers, the dashboard
    if (this.allMode) return navigate('/');
    try {
      await this.ready;
    } catch {
      return; // server unreachable: already shown
    }
    this.loadCrowdsec();
    this.loadWaf();
  },
  openCsTab(id) {
    this.csTab = id;
    this.$nextTick(() => this.centerTab(this.$refs.csTabs));
  },
  /** Arrows, Home and End move between the tabs */
  csTabKey(e) {
    const n = CROWDSEC_TABS.length;
    const i = CROWDSEC_TABS.findIndex((x) => x[0] === this.csTab);
    const next = { ArrowRight: (i + 1) % n, ArrowLeft: (i - 1 + n) % n, Home: 0, End: n - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    this.openCsTab(CROWDSEC_TABS[next][0]);
    this.$nextTick(() => this.$refs.csTabs?.querySelector('[aria-selected="true"]')?.focus());
  },

  /** The requests AppSec saw over the period chosen */
  async loadWaf() {
    if (this.allMode) return;
    const seq = ++this.wafSeq;
    this.wafBusy = true;
    const q = new URLSearchParams({ hours: this.wafHours, limit: 500 });
    const ip = this.wafIp.trim();
    if (ip) q.set('ip', ip);
    let waf;
    try {
      waf = await api('GET', '/api/crowdsec/waf?' + q);
    } catch (e) {
      waf = { configured: true, error: e.message, blocks: [], rules: [] };
    }
    if (seq !== this.wafSeq) return;
    this.waf = waf;
    this.wafBusy = false;
  },
  setWafHours(h) {
    this.wafHours = h;
    this.loadWaf();
  },
  /** One address's requests (from a ban, a typed address) */
  wafOf(ip) {
    this.wafIp = ip;
    this.openCsTab('appsec');
    this.loadWaf();
  },
  clearWafIp() {
    this.wafIp = '';
    this.loadWaf();
  },
  get wafRefused() { return ((this.waf && this.waf.blocks) || []).filter((b) => b.inband).length; },
  get wafSeen() { return ((this.waf && this.waf.blocks) || []).filter((b) => !b.inband).length; },
  wafSummary() {
    const w = this.waf;
    if (!w || w.error) return '';
    const p = (n, one, many) => `${n} ${n > 1 ? many : one}`;
    let s = p(this.wafRefused, 'requête refusée', 'requêtes refusées');
    if (this.wafSeen) s += ` · ${p(this.wafSeen, 'observée', 'observées')}`;
    return s + (w.full ? ` (les ${w.blocks.length} plus récentes)` : '');
  },
  /** A rule's short name (the author left out when it is CrowdSec's) */
  ruleName(r) { return (r || '').replace(/^crowdsecurity\//, ''); },
  ruleHub(r) { return hubUrl('waf-rules', r); },
  scenarioHub(s) { return hubUrl('scenarios', s); },
  wafWhen(b) {
    const d = new Date(b.at);
    return isNaN(d) ? b.at : d.toLocaleString('fr-FR', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  },
  wafWhere(b) { return (b.method ? b.method + ' ' : '') + (b.host || '') + (b.path || ''); },
  wafZones(b) { return (b.zones || []).join(', '); },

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
    this.openCsTab('liste');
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
});
