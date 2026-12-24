// Entry point: one Alpine component for the page, made of one part per domain,
// and the routes of the views (Pinecone Router, real paths).
//
// Loaded as a module before Pinecone Router and Alpine (deferred scripts run
// in order), so that alpine:init is listened to in time.

import { compose, includeDirective, mountDirective, preload } from './lib/alpine.js';
import { acme } from './state/acme.js';
import { alerts } from './state/alerts.js';
import { certs } from './state/certs.js';
import { core } from './state/core.js';
import { editor } from './state/editor.js';
import { feed } from './state/feed.js';
import { history } from './state/history.js';
import { backups } from './state/backups.js';
import { settings } from './state/settings.js';
import { sites } from './state/sites.js';
import { stats } from './state/stats.js';
import { palette } from './state/palette.js';
import { offline } from './state/offline.js';
import { blocks } from './state/blocks.js';
import { crowdsec } from './state/crowdsec.js';
import { appsec } from './state/appsec.js';
import { rules } from './state/rules.js';
import { share } from './state/share.js';
import { ports } from './state/ports.js';
import { dashboard } from './state/dashboard.js';
import { visual } from './state/visual.js';
import { geomap } from './views/geomap.js';
import { graph } from './views/graph.js';

// Parts of every page and of list rows: fetched at once, before Alpine starts
preload(['sidebar', 'editor', 'confirm', 'toasts', 'site-traffic', 'site-actions', 'feed-filters', 'map-legend', 'history', 'restore', 'traffic-tabs', 'block-dialog', 'alert-dialog', 'rule-dialog', 'palette', 'site-log'].map((p) => `/views/parts/${p}.html`));

document.addEventListener('alpine:init', () => {
  const Alpine = window.Alpine;
  includeDirective(Alpine);
  mountDirective(Alpine, { map: geomap, graph });
  // A row's traffic, under its name (the CSP build takes no getter in x-data)
  Alpine.data('siteTraffic', () => ({ get st() { return this.trafficOf(this.s); } }));
  Alpine.data('ui', () => compose(core(), sites(), feed(), visual(), editor(), history(), backups(), certs(), stats(), blocks(), crowdsec(), appsec(), rules(), ports(), dashboard(), settings(), acme(), alerts(), palette(), share(), offline()));
});
