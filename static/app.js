'use strict';
// caddy-sites-ui — page : état et vues avec Alpine.js ; carte (Leaflet) et
// graphe (canvas) dessinés par leur propre code.
//
// Les données venues des journaux (hôte, chemin, User-Agent…) ne sont jamais
// insérées comme HTML : x-text dans les modèles, textContent ailleurs.

// ------------------------------------------------------------------ outils

const now = () => Date.now() / 1000;

class ApiError extends Error {
  constructor(message, detail = '') { super(message); this.detail = detail; }
}

async function api(method, url, body, signal) {
  const r = await fetch(url, {
    method,
    signal,
    redirect: 'manual',
    headers: { 'content-type': 'application/json', 'x-requested-by': 'caddy-sites-ui' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  // Session de connexion expirée : redirection ou page HTML à la place du JSON
  if (r.type === 'opaqueredirect' || !(r.headers.get('content-type') || '').includes('application/json')) {
    throw new ApiError('Session expirée ou réponse inattendue : rechargez la page', `${r.status} ${r.statusText}`);
  }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new ApiError(j.error || `${r.status} ${r.statusText}`, j.detail || '');
  return j;
}

function flag(cc) {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return '';
  return String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

function ago(ts) {
  const d = Math.max(0, now() - ts);
  if (d < 60) return `il y a ${Math.round(d)} s`;
  if (d < 3600) return `il y a ${Math.round(d / 60)} min`;
  if (d < 86400) return `il y a ${Math.round(d / 3600)} h`;
  return `il y a ${Math.round(d / 86400)} j`;
}

const clock = (ts) => new Date(ts * 1000).toLocaleTimeString('fr-FR', { hour12: false });
const size = (n) => (n < 1024 ? `${n} o` : n < 1048576 ? `${(n / 1024).toFixed(1)} Ko` : `${(n / 1048576).toFixed(1)} Mo`);
const num = (n) => Number(n || 0).toLocaleString('fr-FR');
const hostKey = (h) => String(h || '').replace(/^https?:\/\//, '').replace(/:\d+$/, '').toLowerCase();

/** Élément DOM sans HTML : el('div', { class: 'x' }, 'texte', enfant…) */
function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'style') Object.assign(e.style, v);
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v);
  }
  for (const c of children) if (c != null && c !== false) e.append(c);
  return e;
}

// Classes de réponse : couleur, libellé
const CLASSES = {
  '2xx': { color: '#10b981', label: 'Succès (2xx)', short: '2xx' },
  '3xx': { color: '#3b82f6', label: 'Redirection (3xx)', short: '3xx' },
  '4xx': { color: '#f59e0b', label: 'Erreur client (4xx)', short: '4xx' },
  '403': { color: '#f43f5e', label: 'Refusé (403)', short: '403' },
  '429': { color: '#a855f7', label: 'Limite de débit (429)', short: '429' },
  '0': { color: '#ef4444', label: 'Connexion coupée (accès refusé)', short: 'coupé' },
  '5xx': { color: '#dc2626', label: 'Erreur serveur (5xx)', short: '5xx' },
};
function statusClass(s) {
  if (s === 0) return '0';
  if (s === 403) return '403';
  if (s === 429) return '429';
  if (s < 300) return '2xx';
  if (s < 400) return '3xx';
  if (s < 500) return '4xx';
  return '5xx';
}
const blocked = (s) => s === 0 || s === 403 || s === 429;

const KIND = {
  local: { color: '#2dd4bf', label: 'Réseau local' },
  tailscale: { color: '#a78bfa', label: 'Tailscale' },
  public: { color: '#e4e4e7', label: 'Internet' },
};

// ------------------------------------------------------------------ données hors Alpine
// Ce qui change à chaque requête reste hors du réactif : la page se met à jour
// par paquets (tick), pas à chaque ligne du journal.

const RT = {
  events: [],          // dernières requêtes (toutes)
  live: new Map(),     // hôte connu → requêtes reçues depuis le dernier chargement des sites
  known: new Set(),    // hôtes des sites
  times: [],           // arrivées de la dernière minute
  pending: [],         // requêtes à ajouter au flux
  dirty: false,        // trafic des sites à recalculer
  seq: 0,
};
const MAX_EVENTS = 2000;

// ------------------------------------------------------------------ carte

const MAX_MAP_IPS = 20000;
const SINCE = [['1 h', 3600], ['1 j', 86400], ['3 j', 259200], ['7 j', 604800], ['Tout', 0]];

const geomap = {
  ui: null,
  map: null,
  markers: new Map(),
  ips: new Map(),
  home: null,
  flying: 0,
  renderer: null,
  gen: 0,

  color(last) {
    const d = now() - last;
    if (d < 3600) return '#22d3ee';
    if (d < 86400) return '#3b82f6';
    if (d < 259200) return '#f59e0b';
    return '#71717a';
  },

  init() {
    const base = {
      'Clair (OpenStreetMap)': L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 19, attribution: '© OpenStreetMap' }),
      'Sombre (Esri)': L.layerGroup([
        L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}', { maxZoom: 16, attribution: '© Esri, HERE, Garmin, © OpenStreetMap' }),
        L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{z}/{y}/{x}', { maxZoom: 16 }),
      ]),
      'Topographique (OpenTopoMap)': L.tileLayer('https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png', { maxZoom: 17, attribution: '© OpenStreetMap, SRTM · style © OpenTopoMap (CC-BY-SA)' }),
      'Satellite (Esri)': L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}', { maxZoom: 19, attribution: '© Esri' }),
    };
    const h = this.ui.info.home;
    this.map = L.map('map', { worldCopyJump: true, layers: [base['Sombre (Esri)']] }).setView([h.lat, h.lon], 4);
    this.renderer = L.canvas({ padding: 0.3 });
    L.control.layers(base, null, { collapsed: false, position: 'topright' }).addTo(this.map);
    this.home = L.circleMarker([h.lat, h.lon], { radius: 9, color: '#34d399', weight: 3, fillColor: '#064e3b', fillOpacity: 1 })
      .addTo(this.map)
      .bindTooltip(el('span', {}, h.name), { permanent: true, direction: 'right', offset: [10, 0], className: 'home-label' });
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
      el('div', { class: 'text-neutral-400' }, [s.city, s.country].filter(Boolean).join(', ') || KIND[s.kind]?.label || ''),
      el('div', { class: 'mt-1.5' }, `${num(s.count)} requêtes · vu ${ago(s.last)}`),
      statuses,
      hosts,
      el('button', { class: 'mt-2 text-emerald-400 hover:underline', onclick: () => this.ui.showIp(s.ip) }, 'Voir ses requêtes →'));
  },

  draw(s) {
    if (s.kind !== 'public' || s.lat == null) return;
    const r = 4 + Math.min(10, Math.log10(s.count + 1) * 3);
    let m = this.markers.get(s.ip);
    if (!m) {
      m = L.circleMarker([s.lat, s.lon], { renderer: this.renderer, radius: r, color: '#fff', weight: 1.5, fillOpacity: 0.9 }).addTo(this.map);
      m.bindPopup(() => this.popup(s.ip));
      this.markers.set(s.ip, m);
    }
    m.setRadius(r);
    m.setStyle({ fillColor: this.color(s.last) });
  },

  /** Recharge les adresses ; les marqueurs existants sont mis à jour (une bulle ouverte le reste) */
  async load(quiet) {
    if (!this.map) return;
    const since = this.ui.mapInfo.since;
    const gen = ++this.gen;
    try {
      const d = await api('GET', `/api/ips${since ? `?since=${since}` : ''}`);
      // Une demande plus récente (autre période) a pris la main
      if (gen !== this.gen || this.ui.view !== 'carte') return;
      this.ips = new Map(d.ips.map((s) => [s.ip, s]));
      for (const [ip, m] of this.markers) {
        if (!this.ips.has(ip)) { m.remove(); this.markers.delete(ip); }
      }
      let pub = 0, local = 0;
      for (const s of d.ips) {
        if (s.kind === 'public') { pub++; this.draw(s); } else local++;
      }
      const label = SINCE.find(([, v]) => v === since)?.[0] || '';
      this.ui.mapInfo.count = `${num(pub)} adresses publiques ${since ? `sur ${label}` : 'en mémoire'} · ${num(local)} du réseau local ou de Tailscale`;
      this.home.setTooltipContent(el('span', {}, `${this.ui.info.home.name} · ${num(local)} clients locaux`));
    } catch (e) {
      if (!quiet && gen === this.gen) this.ui.toast('Carte : chargement impossible', e);
    }
  },

  enter() {
    if (!this.map) this.init();
    setTimeout(() => this.map.invalidateSize(), 50);
    this.load();
  },

  add(ev) {
    // Hors de la carte, rien n'est gardé : l'entrée dans la vue recharge tout
    if (!this.map || this.ui.view !== 'carte' || ev.kind !== 'public' || ev.lat == null) return;
    let s = this.ips.get(ev.ip);
    if (!s) {
      if (this.ips.size >= MAX_MAP_IPS) return;
      s = { ip: ev.ip, kind: ev.kind, cc: ev.cc, country: ev.country, city: ev.city, lat: ev.lat, lon: ev.lon, count: 0, first: ev.ts, last: ev.ts, hosts: [], status: {} };
      this.ips.set(ev.ip, s);
    }
    s.count++;
    s.last = ev.ts;
    const c = statusClass(ev.status);
    s.status[c] = (s.status[c] || 0) + 1;
    const h = s.hosts.find((x) => x[0] === ev.host);
    if (h) h[1]++;
    else if (s.hosts.length < 20) s.hosts.push([ev.host, 1]);
    this.draw(s);
    if (this.ui.mapInfo.anim && !document.hidden && this.flying < 40) this.shoot(ev);
  },

  // Requête animée de l'adresse du client vers le serveur
  shoot(ev) {
    const home = this.ui.info.home;
    const from = L.latLng(ev.lat, ev.lon);
    const to = L.latLng(home.lat, home.lon);
    const color = CLASSES[statusClass(ev.status)].color;
    const pts = [];
    const lift = Math.min(8, from.distanceTo(to) / 800000);
    for (let i = 0; i <= 24; i++) {
      const t = i / 24;
      pts.push([from.lat + (to.lat - from.lat) * t + Math.sin(Math.PI * t) * lift, from.lng + (to.lng - from.lng) * t]);
    }
    const line = L.polyline(pts, { color, weight: 1.5, opacity: 0.7, className: 'arc', interactive: false }).addTo(this.map);
    const dot = L.circleMarker(pts[0], { radius: 3.5, color, fillColor: color, fillOpacity: 1, weight: 0, interactive: false }).addTo(this.map);
    this.flying++;
    let done = false;
    const end = () => {
      if (done) return;
      done = true;
      line.remove(); dot.remove();
      this.flying--;
    };
    setTimeout(end, 3000); // même si l'onglet est masqué (plus d'animation)
    const start = performance.now();
    const stop = blocked(ev.status) ? 0.82 : 1;
    const step = (t) => {
      if (done) return;
      const k = Math.min(1, (t - start) / 1100);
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
    if (this.ui.view !== 'carte') return;
    this.markers.forEach((m, ip) => { const s = this.ips.get(ip); if (s) m.setStyle({ fillColor: this.color(s.last) }); });
  },
};

// ------------------------------------------------------------------ visualiseur

const MAX_NODES = 400;

const graph = {
  ui: null,
  canvas: null,
  ctx: null,
  nodes: new Map(),
  links: new Map(),
  packets: [],
  view: { x: 0, y: 0, k: 1 },
  drag: null,
  hover: null,
  stretchUntil: 0,
  angle: 0,
  frame: 0,

  opt() {
    const v = this.ui.vis;
    return { ...v, window: Math.max(1, +v.window || 10) * 60 };
  },

  init() {
    this.canvas = document.getElementById('graph');
    this.ctx = this.canvas.getContext('2d');
    const c = this.canvas;
    c.addEventListener('mousedown', (e) => {
      const p = this.toWorld(e);
      const n = this.hit(p);
      this.drag = n ? { node: n } : { pan: true, x: e.clientX, y: e.clientY, vx: this.view.x, vy: this.view.y };
      c.style.cursor = 'grabbing';
    });
    window.addEventListener('mouseup', () => { this.drag = null; c.style.cursor = 'grab'; });
    c.addEventListener('mousemove', (e) => {
      const p = this.toWorld(e);
      if (this.drag?.node) Object.assign(this.drag.node, { x: p.x, y: p.y, vx: 0, vy: 0 });
      else if (this.drag?.pan) {
        this.view.x = this.drag.vx + (e.clientX - this.drag.x);
        this.view.y = this.drag.vy + (e.clientY - this.drag.y);
      }
      this.hover = this.hit(p);
      const r = c.getBoundingClientRect();
      this.ui.vis.tip = this.hover
        ? { x: e.clientX - r.left + 14, y: e.clientY - r.top + 10, title: this.hover.full || this.hover.label, text: `${num(this.hover.count)} requêtes · ${ago(this.hover.last)}`, sub: this.hover.sub || '' }
        : null;
    });
    c.addEventListener('mouseleave', () => (this.ui.vis.tip = null));
    c.addEventListener('wheel', (e) => {
      e.preventDefault();
      const r = c.getBoundingClientRect();
      const mx = e.clientX - r.left - r.width / 2, my = e.clientY - r.top - r.height / 2;
      const k = Math.min(4, Math.max(0.2, this.view.k * (e.deltaY < 0 ? 1.12 : 1 / 1.12)));
      this.view.x = mx - ((mx - this.view.x) * k) / this.view.k;
      this.view.y = my - ((my - this.view.y) * k) / this.view.k;
      this.view.k = k;
    }, { passive: false });
  },

  reset() {
    this.nodes.clear();
    this.links.clear();
    this.packets = [];
    this.nodes.set('caddy', { id: 'caddy', type: 'caddy', label: 'Caddy', full: `Caddy · ${this.ui.info?.home?.name || ''}`, x: 0, y: 0, vx: 0, vy: 0, last: now(), count: 0, fixed: true });
  },

  rebuild() {
    this.reset();
    const o = this.opt();
    const t = now() - o.window;
    for (const ev of RT.events) if (!o.windowOn || ev.ts >= t) this.ingest(ev, false);
  },

  stretch() { this.stretchUntil = performance.now() + 1500; },

  clientKey(ev, group) {
    const kind = KIND[ev.kind] || KIND.public;
    if (group === 'kind') return { id: `k:${ev.kind}`, label: kind.label, full: kind.label };
    if (ev.kind !== 'public') {
      return group === 'ip'
        ? { id: `c:${ev.ip}`, label: ev.ip, full: `${ev.ip} · ${kind.label}` }
        : { id: `k:${ev.kind}`, label: kind.label, full: kind.label };
    }
    if (group === 'cc') return { id: `cc:${ev.cc || '?'}`, label: `${flag(ev.cc)} ${ev.cc || '?'}`, full: ev.country || 'Pays inconnu' };
    return { id: `c:${ev.ip}`, label: `${flag(ev.cc)} ${ev.ip}`, full: ev.ip, sub: [ev.city, ev.country].filter(Boolean).join(', ') };
  },

  node(id, props, ts, near) {
    let n = this.nodes.get(id);
    if (!n) {
      if (this.nodes.size >= MAX_NODES) this.evict();
      const a = Math.random() * Math.PI * 2;
      const d = props.type === 'site' ? 140 : 260;
      const base = near || { x: 0, y: 0 };
      n = { id, x: base.x + Math.cos(a) * d, y: base.y + Math.sin(a) * d, vx: 0, vy: 0, count: 0, last: 0, ...props };
      this.nodes.set(id, n);
    }
    n.last = Math.max(n.last, ts);
    n.count++;
    return n;
  },

  /** Retire le dixième des nœuds les moins récents */
  evict() {
    const old = [...this.nodes.values()].filter((n) => n.type !== 'caddy').sort((a, b) => a.last - b.last).slice(0, MAX_NODES / 10);
    for (const n of old) this.nodes.delete(n.id);
    for (const [id, l] of this.links) if (!this.nodes.has(l.a.id) || !this.nodes.has(l.b.id)) this.links.delete(id);
  },

  link(a, b, ts) {
    const id = `${a.id}|${b.id}`;
    let l = this.links.get(id);
    if (!l) this.links.set(id, (l = { a, b, last: 0 }));
    l.last = Math.max(l.last, ts);
  },

  ingest(ev, animate) {
    const o = this.opt();
    if (o.nolocal && ev.kind !== 'public') return;
    const caddy = this.nodes.get('caddy');
    caddy.count++;
    caddy.last = Math.max(caddy.last, ev.ts);
    const k = this.clientKey(ev, o.group);
    const client = this.node(k.id, { type: 'client', kind: o.group === 'kind' || ev.kind !== 'public' ? ev.kind : 'public', label: k.label, full: k.full, sub: k.sub }, ev.ts);
    this.link(client, caddy, ev.ts);
    const blockedReq = blocked(ev.status);
    let site = null;
    if (!blockedReq || ev.status === 403) {
      site = this.node(`s:${ev.host}`, { type: 'site', label: this.ui.shortHost(ev.host), full: ev.host }, ev.ts, caddy);
      this.link(caddy, site, ev.ts);
    }
    if (animate) {
      const color = CLASSES[statusClass(ev.status)].color;
      this.packets.push({ path: blockedReq || !site ? [client, caddy] : [client, caddy, site], t: 0, color, blocked: blockedReq });
      if (this.packets.length > 400) this.packets.shift();
    }
  },

  toWorld(e) {
    const r = this.canvas.getBoundingClientRect();
    return {
      x: (e.clientX - r.left - r.width / 2 - this.view.x) / this.view.k,
      y: (e.clientY - r.top - r.height / 2 - this.view.y) / this.view.k,
    };
  },

  hit(p) {
    // Le nœud dont le bord est le plus proche, à 14 px près
    let best = null, bd = 14 / this.view.k;
    for (const n of this.nodes.values()) {
      const edge = Math.hypot(n.x - p.x, n.y - p.y) - this.radius(n);
      if (edge < bd) { best = n; bd = edge; }
    }
    return best;
  },

  radius(n) {
    if (n.type === 'caddy') return 11;
    return 3.5 + Math.min(7, Math.log10(n.count + 1) * 2.2);
  },

  step(dt) {
    const o = this.opt();
    const t = now();
    if (o.windowOn) {
      for (const [id, n] of this.nodes) {
        if (id !== 'caddy' && n.last < t - o.window && this.drag?.node !== n) this.nodes.delete(id);
      }
      for (const [id, l] of this.links) if (!this.nodes.has(l.a.id) || !this.nodes.has(l.b.id)) this.links.delete(id);
    }
    const nodes = [...this.nodes.values()];
    const rep = o.rep * (performance.now() < this.stretchUntil ? 4 : 1);
    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j];
        let dx = a.x - b.x, dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 1) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 1; }
        if (d2 > 250000) continue;
        const f = (rep * 40) / d2;
        const d = Math.sqrt(d2);
        a.vx += (dx / d) * f; a.vy += (dy / d) * f;
        b.vx -= (dx / d) * f; b.vy -= (dy / d) * f;
      }
    }
    for (const l of this.links.values()) {
      const rest = l.b.type === 'site' ? 110 : 170;
      const dx = l.b.x - l.a.x, dy = l.b.y - l.a.y;
      const d = Math.max(1, Math.hypot(dx, dy));
      const f = (d - rest) * 0.02;
      l.a.vx += (dx / d) * f; l.a.vy += (dy / d) * f;
      l.b.vx -= (dx / d) * f; l.b.vy -= (dy / d) * f;
    }
    this.angle = o.orbit ? 0.0025 : 0;
    for (const n of nodes) {
      if (n.fixed) { n.x = 0; n.y = 0; n.vx = n.vy = 0; continue; }
      if (this.drag?.node === n) continue;
      n.vx -= n.x * 0.0015; n.vy -= n.y * 0.0015;
      if (o.drift) { n.vx += (Math.random() - 0.5) * 0.25; n.vy += (Math.random() - 0.5) * 0.25; }
      n.vx *= 0.82; n.vy *= 0.82;
      const v = Math.hypot(n.vx, n.vy);
      if (v > 12) { n.vx *= 12 / v; n.vy *= 12 / v; }
      n.x += n.vx * dt; n.y += n.vy * dt;
      if (o.orbit) {
        const c = Math.cos(this.angle), s = Math.sin(this.angle);
        [n.x, n.y] = [n.x * c - n.y * s, n.x * s + n.y * c];
      }
    }
    const seg = 0.9 / o.speed; // secondes par segment
    for (const p of this.packets) p.t += dt / 60 / seg;
    this.packets = this.packets.filter((p) => p.t < p.path.length - 1 + (p.blocked ? 0.6 : 0.15));
  },

  draw() {
    const c = this.canvas, ctx = this.ctx;
    const dpr = window.devicePixelRatio || 1;
    const w = c.clientWidth, h = c.clientHeight;
    const pw = Math.round(w * dpr), ph = Math.round(h * dpr);
    if (c.width !== pw || c.height !== ph) { c.width = pw; c.height = ph; }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    ctx.translate(w / 2 + this.view.x, h / 2 + this.view.y);
    ctx.scale(this.view.k, this.view.k);
    const t = now();
    ctx.lineWidth = 1 / this.view.k;
    for (const l of this.links.values()) {
      const fresh = Math.max(0, 1 - (t - l.last) / 30);
      ctx.strokeStyle = `rgba(161,161,170,${0.18 + fresh * 0.35})`;
      ctx.beginPath(); ctx.moveTo(l.a.x, l.a.y); ctx.lineTo(l.b.x, l.b.y); ctx.stroke();
    }
    for (const p of this.packets) {
      const i = Math.min(p.path.length - 2, Math.floor(p.t));
      const k = Math.min(1, p.t - i);
      const a = p.path[i], b = p.path[i + 1];
      const end = p.t >= p.path.length - 1;
      const x = end ? b.x : a.x + (b.x - a.x) * k, y = end ? b.y : a.y + (b.y - a.y) * k;
      if (end && p.blocked) {
        const r = 6 + (p.t - (p.path.length - 1)) * 40;
        ctx.strokeStyle = p.color; ctx.globalAlpha = Math.max(0, 1 - (p.t - (p.path.length - 1)) / 0.6);
        ctx.lineWidth = 2 / this.view.k;
        ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.stroke();
        ctx.globalAlpha = 1;
        continue;
      }
      ctx.fillStyle = p.color;
      ctx.shadowColor = p.color; ctx.shadowBlur = 10;
      ctx.beginPath(); ctx.arc(x, y, 3.2, 0, Math.PI * 2); ctx.fill();
      ctx.shadowBlur = 0;
    }
    ctx.font = '11px ui-sans-serif, system-ui, sans-serif';
    ctx.textAlign = 'center';
    for (const n of this.nodes.values()) {
      const r = this.radius(n);
      let fill = '#3b82f6';
      if (n.type === 'caddy') fill = '#22c55e';
      else if (n.type === 'client') fill = KIND[n.kind]?.color || '#e4e4e7';
      const fresh = Math.max(0, 1 - (t - n.last) / 3);
      if (n.type === 'caddy' || fresh > 0) {
        ctx.fillStyle = n.type === 'caddy' ? 'rgba(34,197,94,.18)' : `rgba(255,255,255,${fresh * 0.12})`;
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 6, 0, Math.PI * 2); ctx.fill();
      }
      ctx.fillStyle = fill;
      ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2); ctx.fill();
      if (n === this.hover) { ctx.strokeStyle = '#fff'; ctx.lineWidth = 1.5 / this.view.k; ctx.stroke(); }
      ctx.fillStyle = n.type === 'site' ? '#e4e4e7' : n.type === 'caddy' ? '#bbf7d0' : '#a1a1aa';
      ctx.fillText(n.label, n.x, n.y + r + 12);
    }
  },

  loop(last) {
    if (this.ui.view !== 'visu') { this.frame = 0; return; }
    const t = performance.now();
    const dt = Math.min(3, (t - last) / 16.7);
    this.step(dt);
    this.draw();
    this.frame = requestAnimationFrame(() => this.loop(t));
  },

  enter() {
    if (!this.canvas) this.init();
    // Le graphe ne suit le flux que lorsqu'il est affiché : il repart des dernières requêtes
    this.rebuild();
    if (!this.frame) this.frame = requestAnimationFrame(() => this.loop(performance.now()));
  },

  add(ev) {
    if (!this.canvas || this.ui.view !== 'visu') return;
    this.ingest(ev, !document.hidden);
  },
};

// ------------------------------------------------------------------ composant Alpine

const NAV = [
  { id: 'sites', label: 'Sites', icon: 'M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01' },
  { id: 'flux', label: 'Flux des requêtes', icon: 'M4 6h16M4 12h16M4 18h10' },
  { id: 'carte', label: 'Carte', icon: 'M9 4 3 6v14l6-2 6 2 6-2V4l-6 2-6-2zM9 4v14M15 6v14' },
  { id: 'visu', label: 'Visualiseur', icon: 'M12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM5 4a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM19 4a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM6 17a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM18 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM10 10.5 6.5 7.5M14 10.5l3.5-3M10.3 13.8 7.3 17.5M14 13.5l2.8 3' },
  { id: 'reglages', label: 'Réglages', icon: 'M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M14 6a2 2 0 1 0 4 0 2 2 0 0 0-4 0M8 12a2 2 0 1 0 4 0 2 2 0 0 0-4 0M16 18a2 2 0 1 0 4 0 2 2 0 0 0-4 0' },
];

const FILTERS = [
  ['all', 'Tous'],
  ['sso', 'SSO'],
  ['local', 'Accès restreint'],
  ['public', 'Internet'],
  ['unprotected', 'Internet sans protection'],
  ['advanced', 'Mode texte'],
  ['off', 'Désactivés'],
];

const FEED_CLASSES = [['all', 'Toutes', '#a1a1aa'], ['2xx', '2xx', CLASSES['2xx'].color], ['3xx', '3xx', CLASSES['3xx'].color], ['4xx', '4xx', CLASSES['4xx'].color], ['blocked', 'Refusées', CLASSES['403'].color], ['5xx', '5xx', CLASSES['5xx'].color]];

const NODE_LEGEND = [['#22c55e', 'Caddy', true], ['#3b82f6', 'Site'], [KIND.public.color, 'Client Internet'], [KIND.local.color, 'Client local'], [KIND.tailscale.color, 'Client Tailscale']];

const ROLES = [
  { key: 'tls_no_hsts', title: 'Base', when: 'Dans chaque site', none: 'Les sites n’importent aucune base',
    help: 'Ce que tous les sites partagent : journal d’accès, en-têtes de sécurité, options TLS…' },
  { key: 'tls', title: 'Base avec HSTS', when: 'Case « HSTS » cochée', none: 'Le formulaire ajoute lui-même l’en-tête HSTS',
    help: 'Remplace la base quand HSTS est coché : la même chose, plus l’en-tête Strict-Transport-Security.' },
  { key: 'sso', title: 'Connexion obligatoire', when: 'Case « Connexion obligatoire » cochée', none: 'Option masquée dans le formulaire',
    help: 'Demande une connexion avant d’afficher le site : forward_auth vers Authelia, Authentik, oauth2-proxy… ou basic_auth.' },
  { key: 'public', title: 'Protection Internet', when: 'Case « Protection Internet » cochée', none: 'Option masquée dans le formulaire',
    help: 'Pour les sites ouverts sur Internet : CrowdSec, AppSec, rate_limit… Reçoit deux valeurs : un nom de zone et une limite de requêtes par minute et par IP.' },
];

const TOGGLES = [
  { key: 'hsts', label: 'HSTS', help: "Le navigateur n'utilisera plus que HTTPS pour ce domaine (2 ans)" },
  { key: 'streaming', label: 'Envoi immédiat (streaming)', help: 'Pour les flux, SSE et réponses longues : chaque morceau part tout de suite (flush_interval -1)' },
  { key: 'insecure_tls', label: 'Cible HTTPS non vérifiée', help: "L'application répond en HTTPS avec un certificat auto-signé" },
];

const FEED_MAX = 400;
const NO_TRAFFIC = { total: 0, blocked: 0, errors: 0, hour: 0, spark: new Array(24).fill(0), max: 1 };

document.addEventListener('alpine:init', () => {
  Alpine.data('ui', () => ({
    NAV, FILTERS, FEED_CLASSES, NODE_LEGEND, ROLES, TOGGLES, CLASSES, SINCE, NO_TRAFFIC, graph, geomap,
    traffic: {},
    fatal: '',
    conn: 'off',
    view: 'sites',
    info: null,
    sites: [],
    stats: {},
    settings: null,
    search: '',
    filter: 'all',
    layout: localStorage.getItem('sites-layout') === 'grid' ? 'grid' : 'list',
    tick: 0,
    toasts: [],
    confirm: null,
    ed: null,
    feed: { site: null, siteEvents: null, q: '', cls: 'all', nolocal: false, paused: false, rows: [], rate: 0 },
    mapInfo: { since: 86400, anim: true, count: '' },
    vis: { controls: true, feed: true, group: 'ip', nolocal: false, windowOn: true, window: 10, drift: true, orbit: false, rep: 200, speed: 1, nodes: 0, links: 0, tip: null, packets: [] },
    set: { roles: {}, access: [], snippets: [], newAccess: { name: '', label: '', ranges: '' }, newSnip: { name: '', text: '', auto: true } },

    // ---------------------------------------------------------------- démarrage

    async init() {
      geomap.ui = this;
      graph.ui = this;
      try {
        this.info = await api('GET', '/api/info');
      } catch (e) {
        this.fatal = `Serveur injoignable : ${e.message}`;
        return;
      }
      // Tout le reste arrive par le flux : dernières requêtes, sites, statistiques
      this.connect();
      if (location.hash !== '#reglages') await this.loadSettings().catch(() => {});
      window.addEventListener('hashchange', () => this.show(location.hash.slice(1)));
      this.show(location.hash.slice(1) || 'sites');
      setInterval(() => this.flush(), 300);
      this.$watch('feed.q', () => this.feedRefresh());
      setInterval(() => { this.tick++; if (RT.dirty) this.computeTraffic(); this.rate(); this.vis.nodes = graph.nodes.size; this.vis.links = graph.links.size; }, 2000);
      setInterval(() => geomap.recolor(), 30000);
    },

    show(view) {
      if (!NAV.some((n) => n.id === view)) view = 'sites';
      this.view = view;
      if (view === 'flux') { if (this.feed.site) this.loadSiteEvents(); else this.feedRefresh(); }
      if (view === 'carte') this.$nextTick(() => geomap.enter());
      if (view === 'visu') this.$nextTick(() => graph.enter());
      if (view === 'reglages') this.loadSettings().catch((e) => this.toast('Réglages illisibles', e));
    },

    toast(msg, err) {
      const id = ++RT.seq;
      this.toasts.push({ id, msg, err: !!err, detail: err ? [err.message !== msg ? err.message : '', err.detail].filter(Boolean).join('\n') : '' });
      setTimeout(() => (this.toasts = this.toasts.filter((t) => t.id !== id)), err ? 9000 : 3500);
    },

    // ---------------------------------------------------------------- flux en direct

    connect() {
      const es = new EventSource('/api/events');
      es.onopen = () => (this.conn = 'on');
      es.onerror = () => {
        // Fermé (session expirée, réponse non SSE) : le navigateur ne réessaie plus
        if (es.readyState === EventSource.CLOSED) {
          this.conn = 'closed';
          setTimeout(() => this.connect(), 15000);
        } else this.conn = 'retry';
      };
      es.onmessage = (m) => { try { this.addEvents([JSON.parse(m.data)], true); } catch { /* ligne ignorée */ } };
      const on = (name, fn) => es.addEventListener(name, (m) => { try { fn(JSON.parse(m.data)); } catch (e) { console.error(name, e); } });
      // À chaque (re)connexion : état complet, qui remplace l'ancien
      on('hello', (d) => {
        Object.assign(this.info, d.info);
        RT.events = [];
        RT.pending = [];
        this.addEvents(d.recent, false);
        this.stats = d.stats;
        RT.live = new Map();
        if (d.sites) this.applySites(d.sites);
        else this.computeTraffic();
        if (this.view === 'flux') this.feed.site ? this.loadSiteEvents() : this.feedRefresh();
        if (this.view === 'visu') graph.rebuild();
        if (this.view === 'carte') geomap.load(true);
      });
      on('sites', (d) => this.applySites(d));
      on('stats', (d) => {
        Object.assign(this.info, d.info);
        this.stats = d.stats;
        RT.live = new Map();
        this.computeTraffic();
      });
    },

    applySites(d) {
      this.sites = d.sites;
      if (d.roles) this.info.snippets = d.roles;
      RT.known = new Set(d.sites.flatMap((s) => s.hosts.map(hostKey)));
      this.computeTraffic();
    },

    /** Après une modification : le flux envoie la nouvelle liste ; sans flux, on la demande */
    async refreshSites() {
      if (this.conn !== 'on') await this.loadSites();
    },

    addEvents(list, live) {
      for (const ev of list) {
        ev._id = ++RT.seq;
        RT.events.push(ev);
        if (!live) continue;
        RT.times.push(ev.ts);
        const h = hostKey(ev.host);
        if (RT.known.has(h)) {
          const l = RT.live.get(h) || { total: 0, blocked: 0, errors: 0 };
          l.total++;
          if (blocked(ev.status)) l.blocked++;
          if (ev.status >= 500) l.errors++;
          RT.live.set(h, l);
          RT.dirty = true;
        }
        RT.pending.push(ev);
        geomap.add(ev);
        graph.add(ev);
      }
      if (RT.events.length > MAX_EVENTS) RT.events.splice(0, RT.events.length - MAX_EVENTS);
      if (RT.pending.length > FEED_MAX) RT.pending.splice(0, RT.pending.length - FEED_MAX);
    },

    /** Ajoute les requêtes arrivées au flux et au visualiseur, par paquets */
    flush() {
      const fresh = RT.pending;
      RT.pending = [];
      if (!fresh.length) return;
      if (this.view === 'flux' && !this.feed.paused) {
        const add = fresh.filter((e) => this.feedMatch(e)).reverse().map((e) => ({ ...e, _fresh: true }));
        if (add.length) this.feed.rows = [...add, ...this.feed.rows.map((r) => (r._fresh ? { ...r, _fresh: false } : r))].slice(0, FEED_MAX);
      }
      if (this.view === 'visu' && this.vis.feed) {
        const shown = fresh.filter((e) => !this.vis.nolocal || e.kind === 'public');
        if (shown.length) this.vis.packets = [...shown.slice(-30).reverse(), ...this.vis.packets].slice(0, 120);
      }
    },

    rate() {
      const t = now();
      RT.times = RT.times.filter((x) => x > t - 60);
      this.feed.rate = RT.times.length;
    },

    // ---------------------------------------------------------------- sites

    async loadSites(quiet) {
      try {
        const d = await api('GET', '/api/sites');
        this.sites = d.sites;
        this.stats = d.stats;
        RT.known = new Set(d.sites.flatMap((s) => s.hosts.map(hostKey)));
        RT.live = new Map();
        this.computeTraffic();
      } catch (e) {
        if (!quiet) this.toast('Lecture des sites impossible', e);
      }
    },

    shortHost(h) {
      const base = this.info?.base_domain;
      h = String(h ?? '').replace(/^https?:\/\//, '');
      return base && h.endsWith('.' + base) ? h.slice(0, -base.length - 1) : h;
    },
    avatarColor(name) {
      let h = 0;
      for (const c of name) h = (h * 31 + c.charCodeAt(0)) % 360;
      return `hsl(${h} 55% 45%)`;
    },
    initial(s) { return this.shortHost(s.hosts[0] || s.name)[0]?.toUpperCase() || '?'; },
    hostsOf(s) { return s.hosts.length ? s.hosts : [s.name]; },
    hrefOf(h) { return /^https?:\/\//i.test(h) ? h : `https://${h}`; },
    num, clock, size,
    cls(ev) { return CLASSES[statusClass(ev.status)]; },
    where(ev, short) {
      if (ev.kind !== 'public') return KIND[ev.kind]?.label || '';
      if (short) return `${flag(ev.cc)} ${ev.city || ev.country || ev.cc || ''}`;
      return `${flag(ev.cc)} ${ev.city ? ev.city + ', ' : ''}${ev.country || ev.cc || '?'}`;
    },

    /** Trafic de chaque site : statistiques du serveur + requêtes reçues depuis, calculé une fois par paquet */
    computeTraffic() {
      RT.dirty = false;
      const all = {};
      for (const site of this.sites) {
        const out = { total: 0, blocked: 0, errors: 0, hour: 0, spark: new Array(24).fill(0) };
        for (const h of new Set(site.hosts.map(hostKey))) {
          const st = this.stats[h];
          if (st) {
            out.total += st.day.total;
            out.blocked += st.day.blocked;
            out.errors += st.day.errors;
            out.hour += st.hour;
            st.spark.forEach((v, i) => (out.spark[i] += v));
          }
          const l = RT.live.get(h);
          if (l) {
            out.total += l.total;
            out.blocked += l.blocked;
            out.errors += l.errors;
            out.hour += l.total;
            out.spark[23] += l.total;
          }
        }
        out.max = Math.max(1, ...out.spark);
        all[site.name] = out;
      }
      this.traffic = all;
    },
    bar(st, v) { return v ? Math.max(1, (v / st.max) * 20) : 0; },

    matchesSearch(s) {
      const q = this.search.trim().toLowerCase();
      return !q || [s.name, s.description, ...s.hosts, ...s.features.upstreams].some((v) => String(v || '').toLowerCase().includes(q));
    },
    matchesFilter(s, f) {
      const x = s.features;
      switch (f) {
        case 'sso': return x.sso;
        case 'local': return !!x.access;
        case 'public': return !x.access && !x.http_only;
        case 'unprotected': return this.exposed(s);
        case 'advanced': return !s.spec;
        case 'off': return !s.enabled;
        default: return true;
      }
    },
    get shown() { return this.sites.filter((s) => this.matchesSearch(s) && this.matchesFilter(s, this.filter)); },
    get sideSites() { return this.sites.filter((s) => this.matchesSearch(s)); },
    filterCount(f) { return this.sites.filter((s) => this.matchesSearch(s) && this.matchesFilter(s, f)).length; },
    setLayout(l) { this.layout = l; localStorage.setItem('sites-layout', l); },

    exposed(s) { const f = s.features; return !f.access && !f.http_only && !f.crowdsec && !f.sso; },
    badges(s) {
      const f = s.features;
      const b = [];
      const access = this.info.snippets.access.find((a) => a.snippet === f.access);
      if (access) b.push(['bg-sky-950 text-sky-300 border-sky-800', access.label]);
      else if (f.access) b.push(['bg-sky-950 text-sky-300 border-sky-800', f.access]);
      else if (f.http_only) b.push(['bg-neutral-800 text-neutral-300 border-neutral-700', 'HTTP']);
      else b.push(['bg-amber-950 text-amber-300 border-amber-800', 'Internet']);
      if (f.sso) b.push(['bg-emerald-950 text-emerald-300 border-emerald-800', 'SSO']);
      if (f.crowdsec) b.push(['bg-rose-950 text-rose-300 border-rose-900', 'CrowdSec']);
      if (f.appsec) b.push(['bg-rose-950 text-rose-300 border-rose-900', 'AppSec']);
      if (f.rate_limit) b.push(['bg-rose-950 text-rose-300 border-rose-900', 'Débit']);
      if (f.hsts) b.push(['bg-neutral-900 text-neutral-400 border-neutral-800', 'HSTS']);
      if (s.spec?.streaming) b.push(['bg-neutral-900 text-neutral-400 border-neutral-800', 'Flux']);
      if (!s.spec) b.push(['bg-violet-950 text-violet-300 border-violet-900', 'Texte']);
      return b;
    },

    async toggle(s, box) {
      box.disabled = true;
      try {
        const r = await api('POST', `/api/sites/${encodeURIComponent(s.name)}/toggle`);
        this.toast(`${s.name} ${r.enabled ? 'activé' : 'désactivé'} · Caddy rechargé`);
      } catch (e) {
        box.checked = s.enabled;
        this.toast(e.message, e);
      } finally {
        box.disabled = false;
      }
      await this.refreshSites();
    },

    askDelete(s) {
      this.confirm = {
        title: `Supprimer ${s.hosts[0] || s.name} ?`,
        text: `Le fichier ${s.name}.caddy sera supprimé et Caddy rechargé. Pour le garder de côté, désactivez-le plutôt.`,
        ok: 'Supprimer',
        action: async () => {
          await api('DELETE', `/api/sites/${encodeURIComponent(s.name)}`);
          this.toast(`${s.name} supprimé · Caddy rechargé`);
          await this.refreshSites();
        },
      };
    },
    async runConfirm() {
      const c = this.confirm;
      if (!c || c.busy) return;
      c.busy = true;
      try {
        await c.action();
        if (this.confirm === c) this.confirm = null;
      } catch (e) {
        this.toast(e.message, e);
      } finally {
        c.busy = false;
      }
    },

    async reloadCaddy() {
      try {
        await api('POST', '/api/reload');
        this.toast('Caddy rechargé');
      } catch (e) {
        this.toast(e.message, e);
      }
    },

    // ---------------------------------------------------------------- flux des requêtes

    openLogs(site) {
      this.feed.site = { name: site.name, hosts: site.hosts.map(hostKey) };
      this.feed.siteEvents = null;
      this.feed.q = '';
      this.loadSiteEvents();
      if (location.hash !== '#flux') location.hash = '#flux';
      else this.feedRefresh();
    },
    clearFeedSite() {
      this.feed.site = null;
      this.feed.siteEvents = null;
      this.feedRefresh();
    },
    showIp(ip) {
      this.feed.site = null;
      this.feed.siteEvents = null;
      this.feed.q = ip;
      if (location.hash !== '#flux') location.hash = '#flux';
      else this.feedRefresh();
    },

    /** Historique du site choisi, demandé au serveur (la page ne garde que les dernières requêtes) */
    async loadSiteEvents() {
      const site = this.feed.site;
      let events = [];
      try { events = (await api('GET', `/api/recent?host=${encodeURIComponent(site.hosts.join(','))}`)).events; } catch { /* vide */ }
      if (this.feed.site !== site) return;
      for (const ev of events) ev._id = ++RT.seq;
      this.feed.siteEvents = events;
      this.feedRefresh();
    },

    feedMatch(ev) {
      const f = this.feed;
      if (f.site && !f.site.hosts.includes(hostKey(ev.host))) return false;
      if (f.nolocal && ev.kind !== 'public') return false;
      if (f.cls === 'blocked' ? !blocked(ev.status) : f.cls !== 'all' && statusClass(ev.status) !== f.cls) return false;
      const q = f.q.trim().toLowerCase();
      return !q || [ev.host, ev.path, ev.ip, ev.country, ev.city, ev.cc, ev.method, String(ev.status), ev.ua].some((v) => String(v || '').toLowerCase().includes(q));
    },

    feedRefresh() {
      let source = RT.events;
      if (this.feed.site && this.feed.siteEvents) {
        const last = this.feed.siteEvents.at(-1)?.ts ?? 0;
        source = [...this.feed.siteEvents, ...RT.events.filter((e) => e.ts > last)];
      }
      const rows = [];
      for (let i = source.length - 1; i >= 0 && rows.length < FEED_MAX; i--) {
        if (this.feedMatch(source[i])) rows.push({ ...source[i], _fresh: false });
      }
      this.feed.rows = rows;
    },

    // ---------------------------------------------------------------- visualiseur

    fullscreen() {
      const el = document.getElementById('view-visu');
      if (document.fullscreenElement) document.exitFullscreen(); else el.requestFullscreen?.();
    },

    // ---------------------------------------------------------------- éditeur de site

    openEditor(site) {
      if (!this.info) return;
      const sn = this.info.snippets;
      const spec = site?.spec
        ? JSON.parse(JSON.stringify(site.spec))
        : { hosts: [], description: '', upstream: '', hsts: true, access: sn.access[0]?.snippet || '', sso: false, protect: null, streaming: false, insecure_tls: false, max_body: '' };
      this.ed = {
        site: site || null,
        mode: site && !site.spec ? 'text' : 'form',
        name: '',
        nameTouched: !!site,
        hostTouched: !!site,
        hosts: spec.hosts.join(', '),
        spec,
        protectOn: !!spec.protect,
        rate: spec.protect?.rate || 600,
        zone: spec.protect?.zone || '',
        raw: site?.raw || '',
        preview: '',
        previewErr: false,
        error: '',
        detail: '',
        saving: false,
      };
      this.previewSoon();
    },

    closeEditor() {
      if (!this.ed || this.ed.saving) return;
      this.previewAbort?.abort();
      clearTimeout(this.previewTimer);
      this.ed = null;
    },

    defaultZone() {
      const e = this.ed;
      return (e.name || e.site?.name || e.hosts.split(/[\s,.]+/)[0] || 'site').replace(/[^a-z0-9_-]/gi, '_').toLowerCase();
    },

    readSpec() {
      const e = this.ed;
      return {
        ...e.spec,
        hosts: e.hosts.split(/[\s,]+/).filter(Boolean),
        description: e.spec.description.trim(),
        upstream: e.spec.upstream.trim(),
        max_body: e.spec.max_body.trim(),
        sso: !!(this.info.snippets.sso && e.spec.sso),
        protect: this.info.snippets.public && e.protectOn ? { zone: e.zone.trim() || this.defaultZone(), rate: +e.rate || 600 } : null,
      };
    },

    nameToHost() {
      const e = this.ed;
      if (!e.hostTouched) {
        const n = e.name.trim().toLowerCase();
        e.hosts = n && this.info.base_domain ? `${n}.${this.info.base_domain}` : n;
      }
    },
    hostToName() {
      const e = this.ed;
      if (!e.nameTouched && !e.site) e.name = (e.hosts.split(/[\s,]+/)[0] || '').split('.')[0].toLowerCase().replace(/[^a-z0-9_.-]/g, '');
    },

    accessOptions() {
      const sn = this.info.snippets;
      const ranges = (name) => this.settings?.snippets.find((x) => x.name === name)?.ranges;
      return [
        ...sn.access.map((a) => {
          const r = ranges(a.snippet);
          return { value: a.snippet, label: a.label, help: r ? `Seulement ${r.map((x) => (x === 'private_ranges' ? 'réseaux privés' : x)).join(', ')}` : `Limité par import ${a.snippet}` };
        }),
        { value: '', label: 'Internet', help: 'Joignable par tout le monde' },
      ];
    },

    bricks() {
      const sn = this.info.snippets;
      return [sn.tls, sn.tls_no_hsts, ...sn.access.map((a) => a.snippet), sn.sso, sn.public && `${sn.public} <zone> <req/min>`].filter(Boolean);
    },

    previewTimer: 0,
    previewAbort: null,
    previewSoon() {
      clearTimeout(this.previewTimer);
      this.previewTimer = setTimeout(() => this.renderPreview(), 150);
    },
    async renderPreview() {
      const e = this.ed;
      if (!e || e.mode !== 'form') return;
      this.previewAbort?.abort();
      const ctl = (this.previewAbort = new AbortController());
      try {
        const r = await api('POST', '/api/render', this.readSpec(), ctl.signal);
        if (this.ed !== e) return;
        e.preview = r.text;
        e.previewErr = false;
      } catch (err) {
        if (err.name === 'AbortError' || this.ed !== e) return;
        e.preview = err.message;
        e.previewErr = true;
      }
    },

    async editorMode(mode) {
      const e = this.ed;
      if (mode === e.mode) return;
      if (mode === 'text') {
        try { e.raw = (await api('POST', '/api/render', this.readSpec())).text; } catch { /* formulaire incomplet : texte actuel */ }
        if (this.ed !== e) return;
        e.mode = 'text';
      } else {
        if (e.site && !e.site.spec) {
          e.error = 'Ce site utilise des directives que le formulaire ne gère pas : il reste en mode texte.';
          return;
        }
        // Le texte modifié n'est pas relu par le formulaire : il repart de ses propres valeurs
        e.mode = 'form';
        this.previewSoon();
      }
    },

    async saveSite() {
      const e = this.ed;
      const body = e.mode === 'form' ? { spec: this.readSpec() } : { raw: e.raw };
      e.saving = true;
      e.error = '';
      try {
        if (e.site) await api('PUT', `/api/sites/${encodeURIComponent(e.site.name)}`, body);
        else await api('POST', '/api/sites', { ...body, name: e.name.trim() });
        this.toast(`${e.site ? 'Site modifié' : 'Site créé'} · Caddy rechargé`);
        e.saving = false;
        if (this.ed === e) this.closeEditor();
        await this.refreshSites();
      } catch (err) {
        e.error = err.message;
        e.detail = err.detail;
        e.saving = false;
      }
    },

    insertTab(ev) {
      const t = ev.target;
      const [a, b] = [t.selectionStart, t.selectionEnd];
      t.value = t.value.slice(0, a) + '\t' + t.value.slice(b);
      t.selectionStart = t.selectionEnd = a + 1;
      t.dispatchEvent(new Event('input'));
    },

    // ---------------------------------------------------------------- réglages

    async loadSettings() {
      const st = await api('GET', '/api/settings');
      this.settings = st;
      this.info.snippets = st.roles;
      const ranges = (name) => st.snippets.find((x) => x.name === name)?.ranges;
      this.set.roles = { tls: st.roles.tls, tls_no_hsts: st.roles.tls_no_hsts, sso: st.roles.sso, public: st.roles.public };
      this.set.access = st.roles.access.map((a) => {
        const r = ranges(a.snippet);
        const exists = st.snippets.some((x) => x.name === a.snippet);
        return { snippet: a.snippet, label: a.label, editable: !exists || !!r, ranges: (r || []).join('\n') };
      });
      this.set.snippets = st.snippets.map((x) => ({ ...x }));
    },

    roleLine(r, name) { return r.key === 'public' ? `import ${name} <zone> <requêtes/min>` : `import ${name}`; },
    snippetBody(name) { return name ? this.settings?.snippets.find((x) => x.name === name)?.body || '' : ''; },
    /** Fichier d'exemple avec les briques choisies (non encore enregistrées comprises) */
    roleExample() {
      const r = this.set.roles;
      const host = `app.${this.info?.base_domain || 'example.com'}`;
      const access = this.set.access[0];
      const out = [[`${host} {`, '']];
      if (r.tls) out.push([`\timport ${r.tls}`, 'base avec HSTS']);
      else {
        if (r.tls_no_hsts) out.push([`\timport ${r.tls_no_hsts}`, 'base']);
        out.push(['\theader Strict-Transport-Security …', 'HSTS']);
      }
      if (access) out.push([`\timport ${access.snippet}`, `accès : ${access.label}`]);
      if (r.sso) out.push([`\timport ${r.sso}`, 'connexion']);
      if (r.public) out.push([`\timport ${r.public} app 600`, 'protection']);
      out.push(['\treverse_proxy app:8080', 'cible']);
      out.push(['}', '']);
      return out;
    },
    get snippetNames() { return (this.settings?.snippets || []).map((x) => x.name); },
    used(name) { return this.settings?.used[name] || []; },
    usedText(name) { const u = this.used(name); return u.length ? `utilisé par ${u.join(', ')}` : 'utilisé par aucun site'; },

    async settingsRun(fn, done) {
      try {
        await fn();
        this.toast(done);
        await this.loadSettings();
        await this.refreshSites();
      } catch (e) {
        this.toast(e.message, e);
      }
    },

    /** Rôles enregistrés, avec une autre liste d'accès (les choix non enregistrés du formulaire restent de côté) */
    rolesPayload(access) {
      const r = this.settings.roles;
      return { tls: r.tls, tls_no_hsts: r.tls_no_hsts, sso: r.sso, public: r.public, access };
    },

    saveRoles() {
      return this.settingsRun(() => api('PUT', '/api/settings', { ...this.set.roles, access: this.settings.roles.access }), 'Briques enregistrées');
    },

    lines(t) { return t.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean); },

    saveAccess(a) {
      const label = a.label.trim();
      return this.settingsRun(() => (a.editable
        ? api('PUT', `/api/access/${encodeURIComponent(a.snippet)}`, { label, ranges: this.lines(a.ranges) })
        : api('PUT', '/api/settings', this.rolesPayload(this.settings.roles.access.map((x) => (x.snippet === a.snippet ? { ...x, label } : x))))),
      `${a.snippet} enregistré`);
    },

    removeAccess(a) {
      // Un snippet d'adresses est supprimé avec ; un autre est seulement retiré de la liste
      return this.settingsRun(() => (a.editable
        ? api('DELETE', `/api/access/${encodeURIComponent(a.snippet)}`)
        : api('PUT', '/api/settings', this.rolesPayload(this.settings.roles.access.filter((x) => x.snippet !== a.snippet)))),
      `${a.snippet} retiré`);
    },

    addAccess() {
      const n = this.set.newAccess;
      const name = n.name.trim();
      const label = n.label.trim() || name;
      if (!name) return;
      if (this.settings.roles.access.some((a) => a.snippet === name)) {
        this.toast(`${name} est déjà dans la liste`, new ApiError('', ''));
        return;
      }
      const existing = this.settings.snippets.find((x) => x.name === name);
      return this.settingsRun(async () => {
        if (existing && !existing.ranges) {
          await api('PUT', '/api/settings', this.rolesPayload([...this.settings.roles.access, { snippet: name, label }]));
        } else {
          const ranges = this.lines(n.ranges);
          await api('PUT', `/api/access/${encodeURIComponent(name)}`, { label, ranges: ranges.length ? ranges : existing?.ranges || [] });
        }
        this.set.newAccess = { name: '', label: '', ranges: '' };
      }, 'Restriction ajoutée');
    },

    saveSnippet(x) {
      return this.settingsRun(() => api('PUT', `/api/snippets/${encodeURIComponent(x.name)}`, { text: x.body }), `${x.name} enregistré · Caddy rechargé`);
    },

    deleteSnippet(x) {
      this.confirm = {
        title: `Supprimer le snippet ${x.name} ?`,
        text: `Le bloc (${x.name}) sera retiré de ${x.file} et Caddy rechargé.`,
        ok: 'Supprimer',
        action: () => this.settingsRun(() => api('DELETE', `/api/snippets/${encodeURIComponent(x.name)}`), `${x.name} supprimé · Caddy rechargé`),
      };
    },

    newSnipName() {
      const n = this.set.newSnip;
      if (n.auto || !n.text.trim()) {
        n.text = `(${n.name.trim()}) {\n\t\n}\n`;
        n.auto = true;
      }
    },

    createSnippet() {
      const n = this.set.newSnip;
      const name = n.name.trim();
      if (!name) return;
      return this.settingsRun(async () => {
        await api('PUT', `/api/snippets/${encodeURIComponent(name)}`, { text: n.text });
        this.set.newSnip = { name: '', text: '', auto: true };
      }, 'Snippet créé · Caddy rechargé');
    },
  }));
});
