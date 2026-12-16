// The AppSec tab of Blocages, as read: what was refused, what was only
// reported and let through, and by which rules (the reading is in crowdsec.js).

import { covers } from './blocks.js';

/** Which requests the table shows: id, label */
export const WAF_SHOW = [
  ['', 'Toutes'],
  ['refused', 'Refusées'],
  ['seen', 'Laissées passer'],
];

/** Bans by address, per reading of them (the table asks once a line) */
const BAN_INDEX = new WeakMap();

/** Rules shown on a request's line; the others are counted, and in its detail */
const LINE_RULES = 2;
/** Rules ranked in each group above the table until all are asked for */
const TOP_RULES = 5;

export const appsec = () => ({
  WAF_SHOW,
  /** '' all, 'refused' (in band, 403), 'seen' (out of band, let through) */
  wafShow: '',
  /** Every rule ranked above the table, not only the first of each group */
  wafAllRules: false,
  /** The rule whose requests the table shows, '' for all */
  wafRule: '',

  wafBlocks() { return (this.waf && this.waf.blocks) || []; },
  /** The requests of the rule picked, before the refused / let through choice */
  wafOfRule() {
    const rule = this.wafRule;
    return this.wafBlocks().filter((b) => !rule || (b.rules || []).includes(rule));
  },
  wafRows() {
    const show = this.wafShow;
    return this.wafOfRule().filter((b) => !show || (show === 'refused') === !!b.inband);
  },
  wafShowLabel(id, label) {
    const all = this.wafOfRule();
    const n = id ? all.filter((b) => (id === 'refused') === !!b.inband).length : all.length;
    return `${label} (${n})`;
  },
  /** Rules that refused requests, and rules that only reported some */
  wafRulesRefusing() { return ((this.waf && this.waf.rules) || []).filter((r) => r.inband); },
  wafRulesReporting() { return ((this.waf && this.waf.rules) || []).filter((r) => !r.inband); },
  /** A group's first rules, or all of them; the rule picked always stays in view */
  wafTop(list) { return this.wafAllRules ? list : this.wafCollapsed(list); },
  /** What a group shows folded: its first rules, and the one picked */
  wafCollapsed(list) {
    const top = list.slice(0, TOP_RULES);
    const picked = list.find((r) => r.rule === this.wafRule);
    return picked && !top.includes(picked) ? [...top, picked] : top;
  },
  /** A rule's bar: its share of the group's first, in percent (at least a sliver) */
  wafBar(r, list) {
    const max = list.reduce((m, x) => Math.max(m, x.count), 0) || 1;
    return Math.max(2, Math.round((r.count / max) * 100));
  },
  /** How many rules the two groups leave out when folded */
  wafRulesHidden() {
    const more = (list) => list.length - this.wafCollapsed(list).length;
    return more(this.wafRulesRefusing()) + more(this.wafRulesReporting());
  },
  wafRulesToggle() {
    if (this.wafAllRules) return 'Moins de règles';
    const n = this.wafRulesHidden();
    return `Voir ${n > 1 ? `les ${n} autres règles` : 'l’autre règle'}`;
  },
  /** The table narrowed to a rule's requests, or back to all */
  wafPick(rule) {
    this.wafRule = this.wafRule === rule ? '' : rule;
    // Refused or let through left with nothing for this rule: all again
    if (this.wafShow && !this.wafRows().length) this.wafShow = '';
  },
  wafNone() {
    const what = this.wafShow === 'refused' ? 'refusée' : 'laissée passer';
    return this.wafRule ? `Aucune requête ${what} pour cette règle sur la période.` : `Aucune requête ${what} sur la période.`;
  },

  wafResult(b) { return b.inband ? 'Refusée (403)' : 'Laissée passer'; },
  wafResultClass(b) { return b.inband ? 'bg-rose-950/60 text-rose-300' : 'bg-amber-950/60 text-amber-300/90'; },
  wafResultTitle(b) {
    return b.inband
      ? 'Une règle en ligne a arrêté la requête : le site ne l’a pas reçue. L’adresse n’est pas bannie.'
      : 'Une règle hors bande l’a seulement signalée : le site l’a reçue. Répétées, ces requêtes peuvent faire bannir l’adresse.';
  },
  /** The first rules of a request, and how many more its detail lists */
  wafLineRules(b) { return (b.rules || []).slice(0, LINE_RULES); },
  wafMore(b) {
    const n = (b.rules || []).length - LINE_RULES;
    return n > 0 ? `+${n} autre${n > 1 ? 's' : ''}` : '';
  },
  /** The ban under way on an address, if any: on it, or on a range holding it */
  wafBan(ip) {
    const bans = this.cs && this.cs.bans;
    if (!ip || !bans) return null;
    let idx = BAN_INDEX.get(bans);
    if (!idx) {
      idx = { ips: new Map(), ranges: [], seen: new Map() };
      for (const x of bans) {
        if (x.kind !== 'ban') continue;
        if (x.value.includes('/')) idx.ranges.push(x);
        else if (!idx.ips.has(x.value)) idx.ips.set(x.value, x);
      }
      BAN_INDEX.set(bans, idx);
    }
    if (!idx.seen.has(ip)) idx.seen.set(ip, idx.ips.get(ip) || idx.ranges.find((x) => covers(x.value, ip)) || null);
    return idx.seen.get(ip);
  },
  /** The alert that banned it (0: none to open, a ban typed by hand) */
  wafBanAlert(ip) { const b = this.wafBan(ip); return (b && b.alert_id) || 0; },
  wafBanTitle(ip) {
    const b = this.wafBan(ip);
    if (!b) return '';
    const left = b.left == null ? '' : `, encore ${this.banLeft(b)}`;
    return `Bannie par CrowdSec (${this.banScenario(b)})${left}` + (b.alert_id ? ' : pourquoi' : '');
  },
});
