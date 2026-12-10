// World map of client addresses (Leaflet). Mounted when the map view is shown,
// removed when it is left; requests that arrive meanwhile are drawn live.
// Points (and, on the live map, trails) are the clients of the period chosen:
// on the live map, those the filters of the request list let through.

import { api, apiAll } from '../lib/api.js';
import { mergeIps } from '../lib/merge.js';
import { CLASSES, KIND, ago, blocked, el, flag, now, num, regionName, statusClass } from '../lib/format.js';
import { isLight } from '../lib/theme.js';

/** Periods of the map and of the live map's list, shared */
export const SINCE = [['3 h', 10800], ['12 h', 43200], ['24 h', 86400], ['7 j', 604800]];
const MAX_IPS = 20000;
const MAX_FLYING = 40;
/** Live map: trails of the most recent clients only, beyond that the canvas slows down */
const MAX_TRAILS = 3000;

/** Class of most of a client's requests: its trail's colour */
function mainClass(s) {
  let best = '';
  let n = -1;
  for (const [k, v] of Object.entries(s.status || {})) if (v > n) { best = k; n = v; }
  return best;
}

function color(last) {
  const d = now() - last;
  if (d < 3600) return '#22d3ee';
  if (d < 86400) return '#3b82f6';
  if (d < 259200) return '#f59e0b';
  return '#71717a';
}

/** Base map matching the theme */
const themeLayer = () => (isLight() ? 'Gris clair (Esri)' : 'Sombre (Esri)');

// The page sends no Referer (it would name this server); OpenStreetMap's
// and OpenTopoMap's tile servers refuse requests without one: theirs only
const REFERRER = 'strict-origin-when-cross-origin';

function baseLayers() {
  return {
    'Clair (OpenStreetMap)': L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 19, attribution: '© OpenStreetMap', referrerPolicy: REFERRER }),
    'Gris clair (Esri)': L.layerGroup([
      L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Base/MapServer/tile/{z}/{y}/{x}', { maxZoom: 16, attribution: '© Esri, HERE, Garmin, © OpenStreetMap' }),
      L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Light_Gray_Reference/MapServer/tile/{z}/{y}/{x}', { maxZoom: 16 }),
    ]),
    'Sombre (Esri)': L.layerGroup([
      L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}', { maxZoom: 16, attribution: '© Esri, HERE, Garmin, © OpenStreetMap' }),
      L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}', { maxZoom: 16 }),
    ]),
    'Topographique (OpenTopoMap)': L.tileLayer('https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png', { maxZoom: 17, attribution: '© OpenStreetMap, SRTM · style © OpenTopoMap (CC-BY-SA)', referrerPolicy: REFERRER }),
    'Satellite (Esri)': L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}', { maxZoom: 19, attribution: '© Esri' }),
  };
}

export const geomap = {
  /** Page state (info, mapInfo, shortHost, showIp…) */
  ui: null,
  map: null,
  renderer: null,
  markers: new Map(),
  ips: new Map(),
  home: null,
  flying: 0,
  gen: 0,
  recolorTimer: 0,

  mount(container) {
    this.unmount();
    const base = baseLayers();
    const h = this.ui.info.home;
    // Base map of the theme; follows the theme until another one is chosen
    this.base = base;
    this.themed = true;
    this.map = L.map(container, { worldCopyJump: true, layers: [base[themeLayer()]] }).setView([h.lat, h.lon], 4);
    this.map.on('baselayerchange', (e) => { if (!this.switching) this.themed = e.name === themeLayer(); });
    this.onTheme = () => {
      if (!this.map || !this.themed) return;
      this.switching = true;
      for (const l of Object.values(this.base)) this.map.removeLayer(l);
      this.base[themeLayer()].addTo(this.map);
      this.switching = false;
    };
    // Markers and request arcs drawn with the theme's colours: drawn again
    const themeChanged = this.onTheme;
    this.onTheme = () => { themeChanged(); this.recolor(); };
    window.addEventListener('themechange', this.onTheme);
    this.renderer = L.canvas({ padding: 0.3 });
    // Folded on phones: unfolded, it covers the map
    L.control.layers(base, null, { collapsed: window.innerWidth < 1024, position: 'topright' }).addTo(this.map);
    this.home = L.circleMarker([h.lat, h.lon], { radius: 9, color: '#34d399', weight: 3, fillColor: '#064e3b', fillOpacity: 1 })
      .addTo(this.map)
      .bindTooltip(el('span', {}, h.name), { permanent: true, direction: 'right', offset: [10, 0], className: 'home-label' });
    // Colours and trails fade with time
    this.recolorTimer = setInterval(() => this.redraw(), 30000);
    this.trails = new Map();
    // The container may have been laid out after the map was created
    requestAnimationFrame(() => this.map?.invalidateSize());
    this.load();
  },

  unmount() {
    clearInterval(this.recolorTimer);
    this.trails?.clear();
    if (this.onTheme) window.removeEventListener('themechange', this.onTheme);
    this.gen++;
    if (this.map) this.map.remove();
    this.map = this.renderer = this.home = null;
    this.recolorTimer = 0;
    this.markers.clear();
    this.ips.clear();
    this.flying = 0;
  },

  popup(ip) {
    const s = this.ips.get(ip);
    if (!s) return el('div', {}, ip);
    const statuses = el('div', { class: 'mt-1' });
    Object.entries(s.status || {}).sort((a, b) => b[1] - a[1]).forEach(([k, v], i) => {
      if (i) statuses.append(' · ');
      statuses.append(el('span', { style: { color: CLASSES[k]?.color || '' } }, `${CLASSES[k]?.short || k} ${num(v)}`));
    });
    const hosts = el('div', { class: 'mt-2 border-t border-neutral-700 pt-1.5' },
      ...(s.hosts || []).map(([h, n]) => el('div', { class: 'flex justify-between gap-4' }, el('span', {}, this.ui.shortHost(h)), el('span', { class: 'text-neutral-500' }, num(n)))));
    return el('div', { class: 'min-w-56' },
      el('div', { class: 'text-sm font-semibold' }, `${flag(s.cc)} ${s.ip}`),
      el('div', { class: 'text-neutral-400' }, [s.city, regionName(s.cc) || s.country].filter(Boolean).join(', ') || KIND[s.kind]?.label || ''),
      el('div', { class: 'mt-1.5' }, `${num(s.count)} requêtes · vu ${ago(s.last)}`),
      statuses,
      hosts,
      el('div', { class: 'mt-2 flex gap-4' },
        el('button', { class: 'text-emerald-400 hover:underline', onclick: () => this.ui.showIp(s.ip) }, 'Voir ses requêtes →'),
        // Blocking is each server's: not from all servers
        this.ui.noWrite ? null : this.ui.blockedBy(s.ip)
          ? el('span', { class: 'text-rose-300' }, 'Bloquée')
          : el('button', { class: 'text-rose-400 hover:underline', onclick: () => this.ui.askBlock(s.ip, s.kind) }, 'Bloquer…')));
  },

  /** Client drawn: public with a place, and on the live map let through by the list's filters */
  shows(s) {
    if (s.kind !== 'public' || s.lat == null) return false;
    return this.ui.view !== 'direct' || this.ui.clientMatch(s);
  },

  /** Markers (and trails) of the clients shown; after a load, a filter, and as time goes */
  redraw() {
    if (!this.map) return;
    const shown = [];
    for (const s of this.ips.values()) {
      if (!this.shows(s)) continue;
      shown.push(s);
      this.draw(s);
    }
    const keep = new Set(shown.map((s) => s.ip));
    for (const [ip, m] of this.markers) {
      if (!keep.has(ip)) { m.remove(); this.markers.delete(ip); }
    }
    this.syncTrails(shown);
  },

  draw(s) {
    const r = 4 + Math.min(10, Math.log10(s.count + 1) * 3);
    let m = this.markers.get(s.ip);
    if (!m) {
      m = L.circleMarker([s.lat, s.lon], { renderer: this.renderer, radius: r, color: '#fff', weight: 1.5, fillOpacity: 0.9 }).addTo(this.map);
      m.bindPopup(() => this.popup(s.ip));
      this.markers.set(s.ip, m);
    }
    m.setRadius(r);
    m.setStyle({ fillColor: color(s.last) });
  },

  /** Loads the addresses of the chosen period; markers are updated in place */
  async load() {
    if (!this.map) return;
    const since = this.ui.mapInfo.since;
    const gen = ++this.gen;
    try {
      const url = `/api/ips${since ? `?since=${since}` : ''}`;
      const d = this.ui.allMode ? mergeIps(await apiAll(url, this.ui.serverNames())) : await api('GET', url);
      // A newer request (another period, view left) took over
      if (gen !== this.gen || !this.map) return;
      for (const f of d.failed || []) this.ui.toast(`Carte : ${f.server} injoignable`, new Error(f.error));
      this.ips = new Map(d.ips.map((s) => [s.ip, s]));
      this.redraw();
      let pub = 0, local = 0;
      for (const s of d.ips) {
        if (s.kind === 'public') pub++; else local++;
      }
      const label = SINCE.find(([, v]) => v === since)?.[0] || '';
      this.ui.mapInfo.count = `${num(pub)} adresses publiques sur ${label} · ${num(local)} du réseau local ou de Tailscale`;
      this.home.setTooltipContent(el('span', {}, `${this.ui.info.home.name} · ${num(local)} clients locaux`));
    } catch (e) {
      if (gen === this.gen) this.ui.toast('Carte : chargement impossible', e);
    }
  },

  /** A request seen live: its marker, and an arc to the server */
  add(ev) {
    if (!this.map || ev.kind !== 'public' || ev.lat == null) return;
    let s = this.ips.get(ev.ip);
    if (!s) {
      if (this.ips.size >= MAX_IPS) return;
      s = { ip: ev.ip, kind: ev.kind, cc: ev.cc, country: ev.country, city: ev.city, lat: ev.lat, lon: ev.lon, count: 0, first: ev.ts, last: ev.ts, hosts: [], status: {} };
      this.ips.set(ev.ip, s);
    }
    const srv = ev.server || '';
    if (s.servers && !s.servers.includes(srv)) s.servers.push(srv);
    s.count++;
    s.last = ev.ts;
    const c = statusClass(ev.status);
    s.status[c] = (s.status[c] || 0) + 1;
    const h = s.hosts.find((x) => x[0] === ev.host);
    if (h) h[1]++;
    else if (s.hosts.length < 20) s.hosts.push([ev.host, 1]);
    if (this.shows(s)) {
      this.draw(s);
      if (this.ui.view === 'direct') this.trail(s, srv);
    }
    if (this.traced(ev) && !document.hidden && this.flying < MAX_FLYING) this.shoot(ev);
  },

  /** Arc drawn for this request: on the live map, those the feed shows */
  traced(ev) {
    const ui = this.ui;
    if (ui.view === 'direct') return !ui.feed.paused && ui.feedMatch(ev);
    return ui.mapInfo.anim;
  },

  /** Centres a client and opens its card; local clients are at the server */
  locate(ev) {
    if (!this.map) return;
    const m = this.markers.get(ev.ip);
    if (ev.kind !== 'public' || !m) {
      this.map.flyTo(this.home.getLatLng(), Math.max(this.map.getZoom(), 5));
      this.home.openTooltip();
      return;
    }
    this.map.flyTo(m.getLatLng(), Math.max(this.map.getZoom(), 6));
    // The marker may be gone (reload of the clients) or the map unmounted meanwhile
    this.map.once('moveend', () => this.markers.get(ev.ip) === m && m.openPopup());
  },

  /** Points of the arc from a client to the server that served it */
  arc(ev) {
    const own = ev.server && this.ui.infoBy[ev.server];
    const home = (own && own.home) || this.ui.info.home;
    const from = L.latLng(ev.lat, ev.lon);
    const to = L.latLng(home.lat, home.lon);
    const pts = [];
    const lift = Math.min(8, from.distanceTo(to) / 800000);
    for (let i = 0; i <= 24; i++) {
      const t = i / 24;
      pts.push([from.lat + (to.lat - from.lat) * t + Math.sin(Math.PI * t) * lift, from.lng + (to.lng - from.lng) * t]);
    }
    return pts;
  },

  /** Live map: a lasting trail from each client shown to each server it reached */
  syncTrails(shown) {
    const want = new Map();
    if (this.ui.view === 'direct') {
      const recent = shown.length > MAX_TRAILS ? [...shown].sort((a, b) => b.last - a.last).slice(0, MAX_TRAILS) : shown;
      for (const s of recent) for (const srv of s.servers || ['']) want.set(`${s.ip}|${srv}`, [s, srv]);
    }
    for (const [key, t] of this.trails) {
      if (!want.has(key)) { t.line.remove(); this.trails.delete(key); }
    }
    for (const [s, srv] of want.values()) this.trail(s, srv);
  },

  /** A client's trail: the colour of most of its requests, brighter when seen lately */
  trail(s, server) {
    const key = `${s.ip}|${server}`;
    const c = CLASSES[mainClass(s)]?.color || '#71717a';
    const span = this.ui.mapInfo.since || 86400;
    const opacity = 0.2 + 0.5 * Math.max(0, 1 - (now() - s.last) / span);
    const t = this.trails.get(key);
    if (!t) {
      const line = L.polyline(this.arc({ lat: s.lat, lon: s.lon, server }), { color: c, weight: 1.5, opacity, className: 'arc', interactive: false, renderer: this.renderer }).addTo(this.map);
      this.trails.set(key, { line, c, opacity });
    } else if (t.c !== c || Math.abs(t.opacity - opacity) > 0.02) {
      t.line.setStyle({ color: c, opacity });
      t.c = c; t.opacity = opacity;
    }
  },

  shoot(ev) {
    const c = CLASSES[statusClass(ev.status)].color;
    const pts = this.arc(ev);
    const map = this.map;
    // On the live map the trail lasts (syncTrails): only the request's dot travels
    const trail = this.ui.view === 'direct';
    const line = trail ? null : L.polyline(pts, { color: c, weight: 1.5, opacity: 0.7, className: 'arc', interactive: false }).addTo(map);
    const dot = L.circleMarker(pts[0], { radius: 3.5, color: c, fillColor: c, fillOpacity: 1, weight: 0, interactive: false }).addTo(map);
    this.flying++;
    let done = false;
    const end = () => {
      if (done) return;
      done = true;
      line?.remove(); dot.remove();
      if (this.map === map) this.flying--;
    };
    setTimeout(end, 3000); // even when the tab is hidden (no animation frame)
    const start = performance.now();
    const stop = blocked(ev.status) ? 0.82 : 1;
    const step = (t) => {
      if (done || this.map !== map) return;
      // The frame time may be a little before start
      const k = Math.min(1, Math.max(0, (t - start) / 1100));
      dot.setLatLng(pts[Math.round(k * stop * 24)]);
      if (k < 1) requestAnimationFrame(step);
      else {
        if (stop < 1) dot.setStyle({ radius: 7, fillOpacity: 0.3 });
        setTimeout(end, 350);
      }
    };
    requestAnimationFrame(step);
  },

  recolor() {
    this.markers.forEach((m, ip) => { const s = this.ips.get(ip); if (s) m.setStyle({ fillColor: color(s.last) }); });
  },
};
