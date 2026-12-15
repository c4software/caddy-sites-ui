// CrowdSec's rules on the /blocages page: the AppSec rules and scenarios
// installed, how each runs, and one rule's card (from the files mounted in
// the agent, CROWDSEC_CONFIG_DIR).

import { api } from '../lib/api.js';
import { hubUrl } from './crowdsec.js';

/** Groups of the list: id, label */
export const RULE_GROUPS = [
  ['', 'Toutes'],
  ['inband', 'AppSec · refusent'],
  ['outofband', 'AppSec · signalent'],
  ['scenario', 'Scénarios · bannissent'],
  ['unused', 'Installées, non chargées'],
];

/** Rows shown at most at once (the filter narrows them) */
const MAX_ROWS = 400;

export const rules = () => ({
  RULE_GROUPS,
  /** { configured, code, configs, rules, skipped } */
  rl: null,
  rlBusy: false,
  rlQ: '',
  rlGroup: '',
  /** A rule's card: { kind, name, loading, error, code, rule, content } */
  csRule: null,
  ruleSeq: 0,
  ruleFrom: null,

  async loadRules() {
    if (this.allMode) return;
    this.rlBusy = true;
    try {
      const v = await api('GET', '/api/crowdsec/rules');
      // What the filter searches, made once
      v.rules.forEach((x) => { x.search = [x.name, x.description, x.label, ...x.cves].join(' ').toLowerCase(); });
      this.rl = v;
    } catch (e) {
      this.rl = { configured: true, error: e.message, configs: [], rules: [] };
    } finally {
      this.rlBusy = false;
    }
  },
  /** Loaded the first time the tab opens */
  rulesTab() { if (!this.rl && !this.rlBusy) this.loadRules(); },
  rlProblem() {
    const r = this.rl;
    if (!r || !r.code) return '';
    return r.code === 'unreadable'
      ? 'Les fichiers de CrowdSec sont montés mais l’agent ne peut pas les lire : ceux du hub n’appartiennent qu’à root (mode 600), l’agent doit tourner en root.'
      : 'Le dossier indiqué par CROWDSEC_CONFIG_DIR ne contient ni appsec-rules, ni appsec-configs, ni scenarios : vérifiez les montages.';
  },
  /** Requests each AppSec rule matched, from the AppSec tab's reading */
  ruleHits(r) {
    if (r.kind === 'scenario') return ((this.cs && this.cs.bans) || []).filter((b) => b.scenario === r.name).length;
    return ((this.waf && this.waf.rules) || []).filter((x) => x.rule === r.name).reduce((n, x) => n + x.count, 0);
  },
  rlRows() {
    const all = (this.rl && this.rl.rules) || [];
    const words = this.rlQ.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return all.filter((r) => {
      if (this.rlGroup && r.mode !== this.rlGroup) return false;
      if (!words.length) return true;
      return words.every((w) => r.search.includes(w));
    });
  },
  rlShown() { return this.rlRows().slice(0, MAX_ROWS); },
  rlCount(mode) { return ((this.rl && this.rl.rules) || []).filter((r) => !mode || r.mode === mode).length; },
  rlSummary() {
    const n = this.rlRows().length;
    const shown = Math.min(n, MAX_ROWS);
    return `${n} règle${n > 1 ? 's' : ''}` + (shown < n ? ` (${shown} affichées : affinez le filtre)` : '');
  },
  rlConfigs() { return (this.rl && this.rl.configs) || []; },
  modeLabel(m) { return { inband: 'refuse', outofband: 'signale', scenario: 'bannit', unused: 'non chargée' }[m] || m; },
  modeClass(m) {
    return {
      inband: 'bg-rose-950/60 text-rose-300',
      outofband: 'bg-amber-950/60 text-amber-300/90',
      scenario: 'bg-sky-950/60 text-sky-300',
      unused: 'bg-neutral-800 text-neutral-400',
    }[m] || 'bg-neutral-800 text-neutral-400';
  },

  /** A rule's card: the list's entry and its file */
  async openRule(kind, name) {
    if (!name) return;
    const seq = ++this.ruleSeq;
    this.ruleFrom = document.activeElement;
    this.csRule = { kind, name, loading: true, error: '', code: '', rule: null, content: '' };
    this.$nextTick(() => this.$refs.ruleClose && this.$refs.ruleClose.focus());
    let r = null;
    let error = '';
    let code = '';
    try {
      r = await api('GET', '/api/crowdsec/rule?' + new URLSearchParams({ kind, name }));
    } catch (e) {
      code = e.code || (e.status === 404 ? 'agent_outdated' : '');
      error = {
        no_config_dir: 'Les fichiers de CrowdSec ne sont pas montés dans l’agent : seule la fiche du hub est disponible.',
        rule_unknown: 'Cette règle n’est pas installée sur ce serveur.',
        agent_outdated: 'Agent trop ancien pour les fiches de règles : mettez-le à jour.',
      }[code] || e.message;
    }
    if (seq !== this.ruleSeq) return;
    this.csRule = { kind, name, loading: false, error, code, rule: r && r.rule, content: (r && r.content) || '' };
  },
  /** From an alert: the scenario of a ban, or the AppSec rule of a request */
  alertOpenRule() {
    const d = this.alertD();
    if (!d) return;
    if (d.kind !== 'waf') return this.openRule('scenario', d.scenario);
    const name = d.inband ? d.scenario : d.rules.find((x) => this.ruleOpenable(x));
    if (name) this.openRule('appsec', name);
  },
  closeRule() {
    if (!this.csRule) return;
    this.ruleSeq++;
    this.csRule = null;
    const from = this.ruleFrom;
    this.ruleFrom = null;
    if (from && from.isConnected && from.offsetParent) from.focus();
    else this.csFocus();
  },
  /** Escape closes it, unless a dialog above it is open; the key is then
   *  spent (the alert below, listening to the same key, stays open) */
  ruleEscape(e) {
    if (this.confirm || this.pal || !this.csRule) return;
    e.csDone = true;
    this.closeRule();
  },
  ruleR() { return (this.csRule && this.csRule.rule) || null; },
  ruleTitle() { return this.csRule ? this.ruleName(this.csRule.name) : ''; },
  ruleKindText() {
    const c = this.csRule;
    if (!c) return '';
    const r = c.rule;
    const what = c.kind === 'scenario' ? 'Scénario CrowdSec' : 'Règle AppSec';
    return r ? `${what} · ${this.modeLabel(r.mode)}${r.local ? ' · locale' : ''}` : what;
  },
  ruleWhat() {
    const r = this.ruleR();
    if (!r) return '';
    return {
      inband: 'Chargée en ligne : une requête qui y correspond est refusée (403), sans bannir l’adresse.',
      outofband: 'Chargée hors bande : une requête qui y correspond est seulement signalée, jamais refusée.',
      unused: 'Installée, mais aucune configuration AppSec en cours ne la charge.',
      scenario: r.bans ? 'Quand il se déclenche, l’adresse est bannie.' : 'Quand il se déclenche, une alerte est levée, sans ban.',
    }[r.mode] || '';
  },
  ruleHubLink() {
    const c = this.csRule;
    if (!c || (c.rule && c.rule.local)) return '';
    return hubUrl(c.kind === 'scenario' ? 'scenarios' : 'waf-rules', c.name);
  },
  ruleThreshold() {
    const r = this.ruleR();
    if (!r || !r.capacity) return '';
    let s = `au-delà de ${r.capacity} événement${r.capacity > 1 ? 's' : ''}`;
    if (r.leakspeed) s += `, un s’effaçant toutes les ${r.leakspeed}`;
    if (r.blackhole) s += ` ; ensuite muet ${r.blackhole} pour cette adresse`;
    return s;
  },
  cveUrl(c) { return /^CVE-\d{4}-\d+$/.test(c) ? `https://nvd.nist.gov/vuln/detail/${c}` : ''; },
  attackUrl(t) { return /^T\d{4}(\.\d{3})?$/.test(t) ? `https://attack.mitre.org/techniques/${t.replace('.', '/')}/` : ''; },
  ruleHitsText() {
    const r = this.ruleR();
    // Without the local API, neither bans nor requests are known
    if (!r || r.mode === 'unused' || !this.csUp()) return '';
    const n = this.ruleHits(r);
    if (r.kind === 'scenario') return n ? `${n} ban${n > 1 ? 's' : ''} en cours` : 'aucun ban en cours';
    return n ? `${n} requête${n > 1 ? 's' : ''} sur la période de l’onglet AppSec` : 'aucune requête sur la période de l’onglet AppSec';
  },
});
