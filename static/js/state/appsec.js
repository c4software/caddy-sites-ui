// The AppSec tab of Blocages, as read: what was refused, what was only
// reported and let through, and by which rules (the reading is in crowdsec.js).

/** Which requests the table shows: id, label */
export const WAF_SHOW = [
  ['', 'Toutes'],
  ['refused', 'Refusées'],
  ['seen', 'Laissées passer'],
];

/** Rules shown on a request's line; the others are counted, and in its detail */
const LINE_RULES = 2;

export const appsec = () => ({
  WAF_SHOW,
  /** '' all, 'refused' (in band, 403), 'seen' (out of band, let through) */
  wafShow: '',

  wafBlocks() { return (this.waf && this.waf.blocks) || []; },
  wafRows() {
    const show = this.wafShow;
    return this.wafBlocks().filter((b) => !show || (show === 'refused') === !!b.inband);
  },
  wafShowLabel(id, label) {
    if (!id) return `${label} (${this.wafBlocks().length})`;
    return `${label} (${id === 'refused' ? this.wafRefused : this.wafSeen})`;
  },
  /** Rules that refused requests, and rules that only reported some */
  wafRulesRefusing() { return ((this.waf && this.waf.rules) || []).filter((r) => r.inband); },
  wafRulesReporting() { return ((this.waf && this.waf.rules) || []).filter((r) => !r.inband); },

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
});
