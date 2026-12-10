// Options of the map and the visualizer; the drawing itself is in views/.

import { KIND } from '../lib/format.js';
import { SINCE, geomap } from '../views/geomap.js';
import { graph } from '../views/graph.js';

/** Legend of the graph nodes; read again on each theme (Internet clients change colour) */
export const nodeLegend = () => [
  ['#22c55e', 'Caddy', true],
  ['#3b82f6', 'Site'],
  [KIND.public.color, 'Client Internet'],
  [KIND.local.color, 'Client local'],
  [KIND.tailscale.color, 'Client Tailscale'],
];

export const visual = () => ({
  SINCE,
  // `theme` read so that Alpine draws the legend again when it changes
  get NODE_LEGEND() { return this.theme && nodeLegend(); },
  mapInfo: { since: 86400, anim: true, count: '' },
  vis: { controls: true, feed: true, group: 'ip', nolocal: false, windowOn: true, window: 10, drift: true, orbit: false, rep: 200, speed: 1, nodes: 0, links: 0, tip: null, packets: [] },

  // The map and the graph are not reactive (Leaflet, canvas): called, not exposed
  /** Period of the map, and of the live map's list */
  mapSince(v) {
    this.mapInfo.since = v;
    geomap.load();
    if (this.view === 'direct') this.feedRefresh();
  },
  /** Live map: centres the client of a request and opens its card */
  locate(ev) { geomap.locate(ev); },
  graphRebuild() { graph.rebuild(); },
  graphStretch() { graph.stretch(); },
  graphReset() {
    graph.reset();
    this.vis.packets = [];
  },

  fullscreen(el) {
    if (document.fullscreenElement) document.exitFullscreen();
    else el.requestFullscreen?.();
  },
});
