// The CrowdSec tabs of the /blocages page: its bans (and lifting them), the
// requests AppSec refused, its allowlist. Read through the agent's machine
// account on CrowdSec's local API.

import { api } from '../lib/api.js';
import { covers } from './blocks.js';

/** Tabs of the /blocages page: id, label (all but the first are CrowdSec's) */
export const BLOCK_TABS = [
  ['manuel', 'Mes blocages'],
  ['bans', 'Bans CrowdSec'],
  ['appsec', 'Requêtes AppSec'],
  ['regles', 'Règles'],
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
  WAF_PERIODS,
  blTab: 'manuel',
  /** CrowdSec's bans: { configured, error, bans } */
  cs: null,
  /** The last reading of CrowdSec asked (an older answer is dropped) */
  csSeq: 0,
  /** A reading of the bans under way also reads AppSec's requests again */
  csWithWaf: false,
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
  /** An alert in detail: { id, loading, error, d } (d: the agent's answer) */
  csAlert: null,
  /** Reads of an alert started: only the last one's answer is shown */
  alertSeq: 0,
  /** What had the focus when it opened */
  alertFrom: null,
  /** Address whose bans are to be lifted */
  csIp: '',
  /** Address (and why) to allowlist: the command to run is shown */
  alIp: '',
  alWhy: '',

  /** The agent reaches CrowdSec's local API */
  csUp() { return !!(this.cs && this.cs.configured && !this.cs.error); },
  /** Configured, but CrowdSec does not answer (stopped, password changed…) */
  csDown() { return !!(this.cs && this.cs.configured && this.cs.error); },
  csRetry() { this.loadCrowdsec(true); },
  /** CrowdSec's tabs while it answers; its rules alone when only its files are read */
  blTabs() {
    if (this.csUp()) return BLOCK_TABS;
    const files = !!(this.cs && this.cs.files);
    return BLOCK_TABS.filter((t) => t[0] === 'manuel' || (files && t[0] === 'regles'));
  },
  openBlTab(id) {
    this.blTab = id;
    if (id === 'regles') this.rulesTab();
    this.$nextTick(() => this.centerTab(this.$refs.blTabs));
  },
  /** Arrows, Home and End move between the tabs */
  blTabKey(e) {
    const tabs = this.blTabs();
    const n = tabs.length;
    const i = tabs.findIndex((x) => x[0] === this.blTab);
    const next = { ArrowRight: (i + 1) % n, ArrowLeft: (i - 1 + n) % n, Home: 0, End: n - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    this.openBlTab(tabs[next][0]);
    this.$nextTick(() => this.$refs.blTabs?.querySelector('[aria-selected="true"]')?.focus());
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
    // A choice left with nothing to show (another period, another address): all again
    if (this.wafRule && !this.wafOfRule().length) this.wafRule = '';
    if (this.wafShow && !this.wafRows().length) this.wafShow = '';
    this.wafBusy = false;
    // Failed: CrowdSec may have stopped, its tabs then go
    if (waf.error) this.loadCrowdsec();
  },
  setWafHours(h) {
    this.wafHours = h;
    this.loadWaf();
  },
  /** One address's requests (from a ban, a typed address) */
  wafOf(ip) {
    this.wafIp = ip;
    this.wafShow = '';
    this.wafRule = '';
    this.wafAllRules = false;
    this.openBlTab('appsec');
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
    if (this.wafSeen) s += ` · ${p(this.wafSeen, 'laissée passer', 'laissées passer')}`;
    return s + (w.full ? ` (les ${(w.blocks || []).length} plus récentes)` : '');
  },
  /** A rule's short name: the author left out when it is CrowdSec's, and an
   *  OWASP CRS rule (`native_rule:920540`) said as such */
  ruleName(r) { return (r || '').replace(/^crowdsecurity\//, '').replace(/^native_rule:(\d+)$/, 'CRS $1'); },
  /** A rule with a card: a file of the hub or a local one, not a CRS rule inside a configuration */
  ruleOpenable(r) { return !!r && !/^native_rule:/.test(r); },
  /** The alert names CRS rules: they have no card, said under them */
  alertHasCrs() { const d = this.alertD(); return !!d && d.rules.some((r) => !this.ruleOpenable(r)); },
  /** Its rules listed: several, or only seen (a refused request's one rule is its title) */
  alertShowRules() {
    const d = this.alertD();
    return !!d && d.rules.length > 0 && (d.kind !== 'waf' || this.alertOob() || d.rules.length > 1);
  },
  ruleHub(r) { return hubUrl('waf-rules', r); },
  scenarioHub(s) { return hubUrl('scenarios', s); },
  wafWhen(b) {
    const d = new Date(b.at);
    return isNaN(d) ? b.at : d.toLocaleString('fr-FR', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  },
  wafWhere(b) { return (b.method ? b.method + ' ' : '') + (b.host || '') + (b.path || ''); },

  /** Why: the alert of a ban, or of a request AppSec saw */
  async openAlert(id) {
    if (!id) return;
    const seq = ++this.alertSeq;
    // Focus goes back where it was when the dialog closes
    this.alertFrom = document.activeElement;
    this.csAlert = { id, loading: true, error: '', d: null };
    this.$nextTick(() => this.$refs.alertClose && this.$refs.alertClose.focus());
    let d = null;
    let error = '';
    try {
      d = await api('GET', `/api/crowdsec/alerts/${encodeURIComponent(id)}`);
    } catch (e) {
      if (e.code === 'alert_gone') error = 'CrowdSec n’a plus cette alerte : il ne les garde que quelques jours.';
      else if (e.status === 404 && !e.code) error = 'Agent trop ancien pour ce détail : mettez-le à jour.';
      else error = e.message;
    }
    // Closed, or another one opened meanwhile: left as is
    if (seq !== this.alertSeq) return;
    this.csAlert = { id, loading: false, error, d };
  },
  closeAlert() {
    if (!this.csAlert) return;
    this.alertSeq++;
    this.csAlert = null;
    const from = this.alertFrom;
    this.alertFrom = null;
    if (from && from.isConnected && from.offsetParent) from.focus();
    else this.csFocus();
  },
  /** Escape closes it, unless a dialog above it is open */
  alertEscape(e) { if (!e.csDone && !this.confirm && !this.pal && !this.csRule) this.closeAlert(); },
  alertD() { return (this.csAlert && this.csAlert.d) || null; },
  /** Out of band: only seen, the scenario is a score and the rules say more */
  alertOob() { const d = this.alertD(); return !!d && d.kind === 'waf' && !d.inband; },
  alertName() {
    const d = this.alertD();
    if (!d) return '';
    return this.alertOob() && d.rules.length ? d.rules.map((r) => this.ruleName(r)).join(', ') : this.ruleName(d.scenario);
  },
  /** What fired: a scenario (bans), an AppSec rule (refuses), out of band (only seen) */
  alertKind() {
    const d = this.alertD();
    if (!d) return 'Alerte CrowdSec';
    if (d.kind === 'waf') return d.inband ? 'Règle AppSec · requête refusée' : 'AppSec hors bande · requête laissée passer';
    if (d.kind === 'crowdsec') return 'Scénario CrowdSec · ban';
    return d.kind ? `Alerte CrowdSec · ${d.kind}` : 'Alerte CrowdSec';
  },
  alertWhat() {
    const d = this.alertD();
    if (!d) return '';
    if (this.alertOob()) return `Une règle hors bande a signalé cette requête : elle a été laissée passer, pas refusée (${d.scenario.replace(/[,\s]+$/, '')}).`;
    if (d.kind === 'waf') return 'Une règle du pare-feu applicatif a correspondu à cette requête : elle a été refusée (403), sans que l’adresse soit bannie.';
    if (d.kind !== 'crowdsec') return 'Décision prise hors des scénarios (cscli, console ou liste importée).';
    const rules = d.rules.length ? ' Ses événements viennent du pare-feu applicatif : les règles en cause sont listées ci-dessous.' : '';
    return `Ce scénario a vu assez d’événements de cette adresse pour la bannir.${rules}`;
  },
  alertWhen() {
    const d = this.alertD();
    if (!d) return '';
    const a = this.alertTime(d.start);
    const b = this.alertTime(d.stop);
    const n = d.events_count;
    const range = a && b && a !== b ? `${a} → ${b}` : a || b;
    return [range, n ? `${n} événement${n > 1 ? 's' : ''}` : ''].filter(Boolean).join(' · ');
  },
  alertThreshold() {
    const d = this.alertD();
    if (!d || !d.capacity) return '';
    return `se déclenche au-delà de ${d.capacity} événement${d.capacity > 1 ? 's' : ''}` + (d.leakspeed ? `, un s’effaçant toutes les ${d.leakspeed}` : '');
  },
  /** A card to open: the scenario, or the rule (an out-of-band match: its rules) */
  alertCanOpen() {
    const d = this.alertD();
    if (!d || !d.scenario) return false;
    if (d.kind === 'waf') return this.alertOob() ? d.rules.some((r) => this.ruleOpenable(r)) : this.ruleOpenable(d.scenario);
    return d.kind === 'crowdsec';
  },
  /** The rule's page (AppSec) or the scenario's on the hub */
  alertHub() {
    const d = this.alertD();
    if (!d) return '';
    return d.kind === 'waf' ? hubUrl('waf-rules', d.scenario) : hubUrl('scenarios', d.scenario);
  },
  alertShowIp() {
    const d = this.alertD();
    if (!d) return;
    this.closeAlert();
    this.showIp(d.ip);
  },
  alertEventsTitle() {
    const d = this.alertD();
    if (!d) return '';
    const n = d.events.length;
    if (!n) return 'Aucun détail de requête dans cette alerte';
    return d.events_count > n ? `Les ${n} premières requêtes sur ${d.events_count}` : `Requête${n > 1 ? 's' : ''} en cause`;
  },
  alertTime(at) {
    const s = String(at || '');
    // Go's zero time: none
    if (!s || s.startsWith('0001-')) return '';
    // CrowdSec writes some as « 2026-12-15 20:14:43 +0000 UTC »
    const d = new Date(s.replace(/ ([+-]\d{2})(\d{2})(?: [A-Za-z]+)?$/, '$1:$2').replace(' ', 'T'));
    return isNaN(d) ? s : d.toLocaleString('fr-FR', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  },
  eventRule(e) { return [...e.rules.map((r) => this.ruleName(r)), ...e.zones].join(' · ') || '—'; },

  /** CrowdSec's bans and allowlists, through the agent's machine account */
  /** withWaf: AppSec's requests read again too (entering the page, Retry); else
   *  only when there are none yet (a failed reading stays: no loop with loadWaf) */
  async loadCrowdsec(withWaf = false) {
    if (this.allMode) return;
    const seq = ++this.csSeq;
    // Actualiser shows it at once: the requests are read after the bans,
    // also when a later reading of the bans takes over
    if (withWaf) {
      this.wafBusy = true;
      this.csWithWaf = true;
    }
    const [b, a] = await Promise.allSettled([api('GET', '/api/crowdsec/bans'), api('GET', '/api/crowdsec/allowlists')]);
    if (seq !== this.csSeq) return;
    // An agent older than these routes: nothing of CrowdSec, rather than « it does not answer »
    const gone = (r) => r.status === 'rejected' && r.reason && r.reason.status === 404;
    this.cs = b.status === 'fulfilled' ? b.value : gone(b) ? null : { configured: true, error: b.reason.message, bans: [] };
    this.al = a.status === 'fulfilled' ? a.value : gone(a) ? null : { configured: true, error: a.reason.message, lists: [] };
    if (!this.blTabs().some((t) => t[0] === this.blTab)) {
      // The tab shown is gone (CrowdSec stopped): back to the first, the focus with it
      this.blTab = 'manuel';
      // Not from under an open dialog: closing it moves the focus
      this.$nextTick(() => { if (!this.dialogOpen && !this.pal) this.csFocus(); });
    }
    // AppSec's requests come from the same API: read once it answers, forgotten when it stops
    if (!this.csUp()) {
      // A reading under way is dropped too
      this.wafSeq++;
      this.wafBusy = false;
      this.waf = null;
      this.csWithWaf = false;
    } else if (this.csWithWaf || !this.waf) {
      this.csWithWaf = false;
      this.loadWaf();
    }
  },
  /** Where the focus goes when what held it is gone: the tab shown, else Retry */
  csFocus() {
    const tab = document.getElementById('tab-' + this.blTab);
    const el = tab && tab.offsetParent ? tab : document.getElementById('cs-retry');
    if (el && el.offsetParent) el.focus();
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
    // Every value quoted (a list's name comes from CrowdSec), options before `--`:
    // an address typed with a leading dash is not read as an option
    if (!(this.al && this.al.lists.some((x) => x.name === list))) out.push(`docker exec crowdsec cscli allowlists create -d ${quote('Adresses de confiance')} -- ${quote(list)}`);
    out.push(`docker exec crowdsec cscli allowlists add${why ? ' -d ' + quote(why) : ''} -- ${quote(list)} ${quote(ip)}`);
    return out.join('\n');
  },
  /** A banned address to allowlist: the command filled in */
  allowBan(b) {
    this.alIp = b.value;
    this.alWhy = `Ban levé (${this.banScenario(b)})`;
    this.openBlTab('liste');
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
