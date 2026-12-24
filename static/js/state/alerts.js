// Settings, Alertes tab: attacks, certificates in trouble and outages told by
// Apprise, to any service it knows. The settings are the central's, the same
// for every server; each server's current figures are shown next to them.

import { api } from '../lib/api.js';
import { ago, num } from '../lib/format.js';

/** Thresholds: key, label, what is counted, the figure of a measure */
const RULES = [
  { key: 'refused', label: 'Requêtes refusées', help: 'par Caddy lui-même, tous sites : connexion fermée, 403, 429 ; les 403 et 429 d’une application n’en sont pas', of: (m) => m.refused },
  { key: 'address', label: 'Échecs d’une même adresse', help: 'publique : refus, 404 et autres erreurs 4xx, sauf 401 ; les adresses « sans limite de débit » sont ignorées', of: (m) => (m.address ? m.address.count : 0) },
  { key: 'bans', label: 'Adresses bannies par CrowdSec', help: 'par son moteur, sans les bans à la main ni les listes', of: (m) => m.bans, none: 'CrowdSec non relié' },
  { key: 'traffic', label: 'Trafic total', help: 'toutes les requêtes : voit aussi une avalanche servie normalement', of: (m) => m.total },
];
/** Certificates in trouble: told or not, no threshold; known before the log's history is read */
const CERTS = { early: true, of: (m) => (m.certs ? m.certs.length : null), none: 'Certificats non lus : dossier de Caddy non monté, ou agent à mettre à jour' };

/** Targets that do not answer: the agent checks them while they are asked for */
const DOWN = { early: true, of: (m) => (m.down ? m.down.length : null), none: 'Cibles pas encore vérifiées : mesurez à nouveau dans une minute (HEALTH_INTERVAL=0 les laisse de côté, un ancien agent aussi)' };

export const alerts = () => ({
  ATK_RULES: RULES,
  /** As read from the central, the form, the servers' figures */
  atk: null,
  atkForm: { enabled: false, url: '', change: false, forget: false, minutes: 5, repeat: 60, refused: 0, address: 0, bans: 0, traffic: 0, nolocal: false, certs: true, down: false },
  atkNow: null,
  atkBusy: '',
  /** Result of the last test: { ok, error } */
  atkTest: null,
  /** Reads started, of the settings and of the figures: only the last one of each counts */
  atkLoadSeq: 0,
  atkSeq: 0,

  async loadAlerts() {
    const seq = ++this.atkLoadSeq;
    try {
      const c = await api('GET', '/api/alerts');
      if (seq !== this.atkLoadSeq) return;
      this.atk = c;
      this.atkForm = { enabled: c.enabled, url: '', change: false, forget: false, minutes: c.minutes, repeat: c.repeat, nolocal: !!c.nolocal, certs: c.certs, down: !!c.down, ...c.thresholds };
      this.atkTest = null;
    } catch (e) {
      if (seq === this.atkLoadSeq) this.toast('Réglage des alertes illisible', e);
      return;
    }
    this.loadAtkNow();
  },

  /** The figures over the window of the form, with or without the local network as it says */
  async loadAtkNow() {
    const seq = ++this.atkSeq;
    this.atkNow = null;
    try {
      const r = await api('GET', `/api/alerts/measures?minutes=${Math.round(Number(this.atkForm.minutes)) || 5}&nolocal=${this.atkForm.nolocal}&down=${this.atkForm.down}`);
      if (seq === this.atkSeq) this.atkNow = r.servers;
    } catch (e) {
      if (seq !== this.atkSeq) return;
      this.atkNow = [];
      this.toast('Mesures illisibles', e);
    }
  },

  /** « Actuellement : maison 12 · forge 3 » */
  atkFigures(rule) {
    if (!this.atkNow) return 'Mesure en cours…';
    const read = this.atkNow.filter((s) => s.measure && (s.measure.ready || rule.early));
    const known = read.map((s) => [s.server, rule.of(s.measure)]).filter((x) => x[1] !== null && x[1] !== undefined);
    if (!known.length) return (read.length && rule.none) || 'Aucune mesure';
    return 'Actuellement : ' + known.map(([s, n]) => (this.multiServer ? `${s} ${num(n)}` : num(n))).join(' · ');
  },
  /** The same, what is in trouble named */
  atkNamed(rule, list, name) {
    const names = (this.atkNow || []).flatMap((s) => ((s.measure && s.measure[list]) || []).map(name));
    const more = names.length > 5 ? '…' : '';
    return this.atkFigures(rule) + (names.length ? ` (${names.slice(0, 5).join(', ')}${more})` : '');
  },
  atkCerts() { return this.atkNamed(CERTS, 'certs', (c) => c.name); },
  atkDown() { return this.atkNamed(DOWN, 'down', (d) => d.sites[0] || d.target); },
  /** Servers whose figures could not be read, and why */
  atkProblems() {
    const out = [];
    for (const s of this.atkNow || []) {
      if (s.outdated) out.push({ id: s.server, text: `${s.server} : agent à mettre à jour, rien n’en est vu` });
      else if (s.error) out.push({ id: s.server, text: `${s.server} : ${s.error}` });
      else if (!s.measure.ready) out.push({ id: s.server, text: `${s.server} : historique du journal en cours de lecture` });
      else if (s.measure.bans_error) out.push({ id: s.server, text: `${s.server} : CrowdSec non lu (${s.measure.bans_error})` });
    }
    return out;
  },
  /** Last alert of each server, and a sending that failed */
  atkHistory() {
    const list = (this.atk && this.atk.servers) || [];
    return list.filter((s) => s.sent || s.error).map((s) => ({
      id: s.server,
      failed: !!s.error,
      text: s.error ? `${s.server} : dernier envoi en échec (${s.error})` : `${s.server} : dernière alerte ${ago(s.sent)}`,
    }));
  },

  /** The address saved is kept: nothing typed in, not taken away */
  atkKept() {
    const f = this.atkForm;
    return !!(this.atk && this.atk.url_set && !f.forget && !f.url.trim());
  },
  atkPlaceholder() { return this.atkKept() ? 'laisser vide pour garder l’adresse actuelle' : 'tgram://<jeton du bot>/<chat>'; },
  /** « Telegram · -100123 »: where the alerts go now */
  atkTo() { return (this.atk && [this.atk.service, this.atk.to].filter(Boolean).join(' · ')) || 'l’adresse enregistrée'; },
  /** The address saved is shown, not a field that looks empty */
  atkShown() { return this.atkKept() && !this.atkForm.change; },
  atkChange(on) {
    // Taken away, then kept after all: on again if it was
    if (this.atkForm.forget) this.atkForm.enabled = this.atk.enabled;
    this.atkForm.forget = false;
    this.atkForm.url = '';
    this.atkForm.change = on;
    this.atkTest = null;
  },
  /** Saving now takes the address away */
  atkForgets() { return this.atkForm.forget && !this.atkForm.url.trim(); },
  /** An address to send to: typed in, or saved and kept */
  atkHasUrl() { return !!this.atkForm.url.trim() || this.atkKept(); },
  atkForget() {
    this.atkForm.url = '';
    this.atkForm.forget = true;
    this.atkForm.enabled = false;
    this.atkTest = null;
  },

  async atkSend() {
    const body = {};
    if (!this.atkKept()) body.url = this.atkForm.url;
    this.atkBusy = 'test';
    this.atkTest = null;
    try {
      this.atkTest = await api('POST', '/api/alerts/test', body);
    } catch (e) {
      this.atkTest = { ok: false, error: e.message };
    } finally {
      this.atkBusy = '';
    }
  },

  async atkSave() {
    const f = this.atkForm;
    const int = (n) => Math.max(0, Math.round(Number(n) || 0));
    const body = { enabled: f.enabled, nolocal: f.nolocal, certs: f.certs, down: f.down, minutes: int(f.minutes), repeat: int(f.repeat), thresholds: { refused: int(f.refused), address: int(f.address), bans: int(f.bans), traffic: int(f.traffic) } };
    if (!this.atkKept()) body.url = f.url;
    this.atkBusy = 'save';
    try {
      await api('PUT', '/api/alerts', body);
      this.toast(f.enabled ? 'Alertes activées' : 'Réglage enregistré, alertes désactivées');
      await this.loadAlerts();
    } catch (e) {
      this.toast(e.message, e);
    } finally {
      this.atkBusy = '';
    }
  },
});
