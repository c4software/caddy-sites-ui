// The search of a view in its address (?q=…), next to the server's ?s=: a
// link copied opens the same one. Only what is not the default is written.

import { SINCE, geomap } from '../views/geomap.js';
import { FEED_CLASSES, localInput } from './feed.js';
import { FILTERS, KIND_FILTERS } from './sites.js';

const DAY = 86400;
/** Longest period taken from an address, in hours */
const MAX_HOURS = 24 * 366;
const MAX_TEXT = 200;

const oneOf = (list, v, other) => (list.some((x) => x[0] === v) ? v : other);
/** A date typed (local time), for a link opened anywhere; and back */
const toUtc = (local) => (Number.isFinite(Date.parse(local)) ? `${new Date(local).toISOString().slice(0, 16)}Z` : '');
const fromUtc = (t) => (/^\d{4}-\d\d-\d\dT\d\d:\d\dZ$/.test(t) && Number.isFinite(Date.parse(t)) ? localInput(Date.parse(t) / 1000) : '');

export const share = () => ({
  /** Path of the view shown, as the router gave it */
  viewPath: '',

  /** Search of the view shown, by its names in the address ('' : the default) */
  searchParams() {
    if (this.view === 'sites') {
      return { q: this.search.trim(), type: this.kind, etat: this.filter === 'all' ? '' : this.filter, serveur: this.serverOnly };
    }
    if (!this.feedOn) return {};
    const f = this.feed;
    const dates = this.view === 'flux' && f.period === -1;
    const hours = this.view === 'flux' ? Math.max(f.period, 0) : this.mapInfo.since === DAY ? 0 : this.mapInfo.since / 3600;
    return { q: f.q.trim(), code: f.cls === 'all' ? '' : f.cls, public: f.nolocal ? '1' : '', p: hours || '', du: dates ? toUtc(f.from) : '', au: dates ? toUtc(f.to) : '' };
  },

  /** Route handler: the search the address gives, when the address comes first (a link
   *  opened, Back). A view reached from the page itself finds its own search again */
  readUrl(ctx) {
    if (ctx.path !== location.pathname) return;
    const asked = new URLSearchParams(location.search);
    const get = (k) => (asked.get(k) || '').slice(0, MAX_TEXT);
    if (this.view === 'sites') {
      this.search = get('q');
      this.kind = oneOf(KIND_FILTERS, get('type'), '');
      this.filter = oneOf(FILTERS, get('etat'), 'all');
      this.serverFilter = get('serveur');
      return;
    }
    const f = this.feed;
    const hours = Number(get('p'));
    f.q = get('q');
    f.cls = oneOf(FEED_CLASSES, get('code'), 'all');
    f.nolocal = get('public') === '1';
    if (this.view === 'direct') {
      const since = SINCE.some((x) => x[1] === hours * 3600) ? hours * 3600 : DAY;
      if (since === this.mapInfo.since) return;
      this.mapInfo.since = since;
      geomap.load();
      return;
    }
    const from = fromUtc(get('du'));
    f.period = from ? -1 : Number.isInteger(hours) && hours > 0 && hours <= MAX_HOURS ? hours : 0;
    if (from) Object.assign(f, { from, to: fromUtc(get('au')) });
  },

  /** The server and the search written in the address */
  keepInUrl() {
    // On its way to another view: written once the router has the new address
    if (this.viewPath !== location.pathname) return;
    const u = new URL(location.href);
    const params = { ...(this.multiServer && this.server ? { s: this.server } : {}), ...this.searchParams() };
    for (const [k, v] of Object.entries(params)) {
      if (v) u.searchParams.set(k, v);
      else u.searchParams.delete(k);
    }
    if (u.href !== location.href) history.replaceState(history.state, '', u.pathname + u.search + u.hash);
  },
});
