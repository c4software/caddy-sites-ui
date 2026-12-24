// Ctrl+K (⌘K): goes to a site's page, or to a page of the tool or a tab of its settings, by typing a
// few letters of its name, address, description or target.

import { NAV, navigate } from './core.js';
import { apiAll } from '../lib/api.js';

/** Sites of the other servers, for the palette: read again after 30 s */
let others = { at: 0, sites: [] };

/** Entries shown at most */
const MAX = 12;

/** Score of a text for the words typed: start of the text, then of a word, then inside; -1 when one word is missing */
function score(text, words) {
  let total = 0;
  for (const w of words) {
    const i = text.indexOf(w);
    if (i < 0) return -1;
    total += i === 0 ? 3 : /[\s./:-]/.test(text[i - 1]) ? 2 : 1;
  }
  return total;
}

export const palette = () => ({
  /** Open palette: text typed and entry selected */
  pal: null,

  /** Sites of the other servers (one server shown): found by the palette too */
  palOthers: [],
  async loadPalOthers() {
    if (!this.multiServer || this.allMode) return;
    if (Date.now() - others.at > 30000) {
      const names = this.serverNames().filter((n) => n !== this.server);
      const all = await apiAll('/api/sites', names);
      others = { at: Date.now(), sites: all.filter((r) => r.ok).flatMap((r) => r.data.sites.map((x) => ({ ...x, server: r.server, key: r.server + '/' + x.name }))) };
    }
    this.palOthers = others.sites;
  },

  openPalette() {
    this.navOpen = false;
    this.pal = { q: '', i: 0 };
    this.loadPalOthers().catch(() => {});
    this.$nextTick(() => document.getElementById('palette-input')?.focus());
  },
  closePalette() { this.pal = null; },
  /** A dialog of the page is open (editor, history, block, confirmation) */
  get dialogOpen() { return !!(this.ed || this.hist || this.bkRestore || this.blk || this.confirm || this.csAlert || this.csRule); },

  /** Window keys: Ctrl+K / ⌘K opens it (or closes it), the others move in it */
  paletteKey(ev) {
    if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && !ev.shiftKey && ev.key.toLowerCase() === 'k') {
      // Not over a dialog: going elsewhere would leave it open, a new site would replace an edit
      if (this.fatal || !this.info || (!this.pal && this.dialogOpen)) return;
      ev.preventDefault();
      return this.pal ? this.closePalette() : this.openPalette();
    }
    if (!this.pal) return;
    const n = this.palItems.length;
    // Escape closes the palette only, not what is under it
    if (ev.key === 'Escape') {
      ev.stopImmediatePropagation();
      this.closePalette();
    }
    else if (ev.key === 'ArrowDown' && n) this.pal.i = (this.pal.i + 1) % n;
    else if (ev.key === 'ArrowUp' && n) this.pal.i = (this.pal.i - 1 + n) % n;
    else if (ev.key === 'Enter' && n) this.palGo(this.palItems[this.pal.i]);
    else return;
    ev.preventDefault();
  },

  /** Sites first (busiest first when nothing is typed), then the pages */
  get palItems() {
    if (!this.pal) return [];
    const words = this.pal.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
    const sites = [...this.sites, ...this.portRows, ...this.palOthers]
      .map((s) => {
        const text = [s.hosts.join(' '), s.name, s.description, s.features.upstreams.join(' ')].join(' ').toLowerCase();
        return { s, score: words.length ? score(text, words) : this.trafficOf(s).hour || 0 };
      })
      .filter((x) => x.score >= 0)
      .sort((a, b) => b.score - a.score || Number(b.s.enabled) - Number(a.s.enabled))
      .map(({ s }) => ({
        key: `site:${s.key || s.name}`,
        site: s,
        label: s.port ? `${s.name} · ${this.portLabel(s.port)}` : s.hosts[0] || s.name,
        detail: s.description.split('\n')[0] || s.features.upstreams[0] || this.noTarget(s),
      }));
    const pages = [...this.navItems(), { id: 'new', label: 'Nouveau site' }]
      .filter((p) => !words.length || score(p.label.toLowerCase(), words) >= 0)
      .map((p) => ({ key: `page:${p.id}`, page: p, label: p.label, detail: p.id === 'new' ? 'Formulaire' : 'Page' }));
    // The settings' tabs once something is typed: the list stays short
    const tabs = !words.length ? [] : this.setTabs()
      .filter((t) => score(`réglages ${t[1]} ${t[2]}`.toLowerCase(), words) >= 0)
      .map((t) => ({ key: `set:${t[0]}`, page: { icon: NAV.find((n) => n.id === 'reglages').icon }, tab: t[0], label: `Réglages › ${t[1]}`, detail: 'Réglage' }));
    // Pages and tabs found keep a place under many sites
    const others = [...pages, ...tabs];
    const out = [...sites.slice(0, Math.max(MAX - others.length, MAX / 2)), ...others].slice(0, MAX);
    if (this.pal.i >= out.length) this.pal.i = Math.max(0, out.length - 1);
    return out;
  },

  palGo(item) {
    this.closePalette();
    if (item.site && item.site.port) return this.openPortRow(item.site);
    if (item.site) return this.openStats(item.site);
    if (item.tab) return this.goSetTab(item.tab);
    if (item.page.id === 'new') return this.newSite();
    navigate(item.page.path);
  },
});
