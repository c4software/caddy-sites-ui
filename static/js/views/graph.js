// Visualizer: force-directed graph clients → Caddy → sites on a canvas, with
// requests as moving dots. Mounted when the view is shown; the animation and
// the listeners stop when it is left.

import { CLASSES, KIND, ago, blocked, flag, now, num, regionName, statusClass } from '../lib/format.js';
import { live } from '../lib/live.js';
import { isLight } from '../lib/theme.js';

const MAX_NODES = 400;
const MAX_PACKETS = 400;

export const graph = {
  /** Page state (vis options, shortHost, info) */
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
  frame: 0,
  listeners: null,

  opt() {
    const v = this.ui.vis;
    return { ...v, window: Math.max(1, +v.window || 10) * 60 };
  },

  mount(canvas) {
    this.unmount();
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.listeners = new AbortController();
    const signal = this.listeners.signal;
    canvas.addEventListener('mousedown', (e) => {
      const n = this.hit(this.toWorld(e));
      this.drag = n ? { node: n } : { pan: true, x: e.clientX, y: e.clientY, vx: this.view.x, vy: this.view.y };
      canvas.style.cursor = 'grabbing';
    }, { signal });
    window.addEventListener('mouseup', () => { this.drag = null; canvas.style.cursor = 'grab'; }, { signal });
    canvas.addEventListener('mousemove', (e) => this.move(e), { signal });
    canvas.addEventListener('mouseleave', () => (this.ui.vis.tip = null), { signal });
    canvas.addEventListener('wheel', (e) => this.zoom(e), { passive: false, signal });
    this.rebuild();
    this.frame = requestAnimationFrame(() => this.loop(performance.now()));
  },

  unmount() {
    cancelAnimationFrame(this.frame);
    this.frame = 0;
    this.listeners?.abort();
    this.listeners = null;
    this.canvas = this.ctx = null;
    this.drag = this.hover = null;
    this.nodes.clear();
    this.links.clear();
    this.packets = [];
    if (this.ui) this.ui.vis.tip = null;
  },

  move(e) {
    const p = this.toWorld(e);
    if (this.drag?.node) Object.assign(this.drag.node, { x: p.x, y: p.y, vx: 0, vy: 0 });
    else if (this.drag?.pan) {
      this.view.x = this.drag.vx + (e.clientX - this.drag.x);
      this.view.y = this.drag.vy + (e.clientY - this.drag.y);
    }
    this.hover = this.hit(p);
    const r = this.canvas.getBoundingClientRect();
    const h = this.hover;
    this.ui.vis.tip = h
      ? { x: e.clientX - r.left + 14, y: e.clientY - r.top + 10, title: h.full || h.label, text: `${num(h.count)} requêtes · ${ago(h.last)}`, sub: h.sub || '' }
      : null;
  },

  zoom(e) {
    e.preventDefault();
    const r = this.canvas.getBoundingClientRect();
    const mx = e.clientX - r.left - r.width / 2, my = e.clientY - r.top - r.height / 2;
    const k = Math.min(4, Math.max(0.2, this.view.k * (e.deltaY < 0 ? 1.12 : 1 / 1.12)));
    this.view.x = mx - ((mx - this.view.x) * k) / this.view.k;
    this.view.y = my - ((my - this.view.y) * k) / this.view.k;
    this.view.k = k;
  },

  reset() {
    this.nodes.clear();
    this.links.clear();
    this.packets = [];
    this.nodes.set('caddy', { id: 'caddy', type: 'caddy', label: 'Caddy', full: `Caddy · ${this.ui?.info?.home?.name || ''}`, x: 0, y: 0, vx: 0, vy: 0, last: now(), count: 0, fixed: true });
  },

  /** Starts again from the last requests (after an option changed) */
  rebuild() {
    this.reset();
    const o = this.opt();
    const t = now() - o.window;
    for (const ev of live.events) if (!o.windowOn || ev.ts >= t) this.ingest(ev, false);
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
    if (group === 'cc') return { id: `cc:${ev.cc || '?'}`, label: `${flag(ev.cc)} ${ev.cc || '?'}`, full: regionName(ev.cc) || ev.country || 'Pays inconnu' };
    return { id: `c:${ev.ip}`, label: `${flag(ev.cc)} ${ev.ip}`, full: ev.ip, sub: [ev.city, regionName(ev.cc) || ev.country].filter(Boolean).join(', ') };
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

  /** Drops the tenth of the nodes seen least recently */
  evict() {
    const old = [...this.nodes.values()].filter((n) => n.type !== 'caddy').sort((a, b) => a.last - b.last).slice(0, MAX_NODES / 10);
    for (const n of old) this.nodes.delete(n.id);
    this.dropLinks();
  },

  dropLinks() {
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
    const refused = blocked(ev.status);
    let site = null;
    if (!refused || ev.status === 403) {
      site = this.node(`s:${ev.host}`, { type: 'site', label: this.ui.shortHost(ev.host), full: ev.host }, ev.ts, caddy);
      this.link(caddy, site, ev.ts);
    }
    if (animate) {
      this.packets.push({ path: refused || !site ? [client, caddy] : [client, caddy, site], t: 0, color: CLASSES[statusClass(ev.status)].color, blocked: refused });
      if (this.packets.length > MAX_PACKETS) this.packets.shift();
    }
  },

  /** A request seen live */
  add(ev) {
    if (this.canvas) this.ingest(ev, !document.hidden);
  },

  toWorld(e) {
    const r = this.canvas.getBoundingClientRect();
    return {
      x: (e.clientX - r.left - r.width / 2 - this.view.x) / this.view.k,
      y: (e.clientY - r.top - r.height / 2 - this.view.y) / this.view.k,
    };
  },

  /** The node whose edge is the nearest, within 14 px */
  hit(p) {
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
      this.dropLinks();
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
    const angle = o.orbit ? 0.0025 : 0;
    for (const n of nodes) {
      if (n.fixed) { n.x = 0; n.y = 0; n.vx = n.vy = 0; continue; }
      if (this.drag?.node === n) continue;
      n.vx -= n.x * 0.0015; n.vy -= n.y * 0.0015;
      if (o.drift) { n.vx += (Math.random() - 0.5) * 0.25; n.vy += (Math.random() - 0.5) * 0.25; }
      n.vx *= 0.82; n.vy *= 0.82;
      const v = Math.hypot(n.vx, n.vy);
      if (v > 12) { n.vx *= 12 / v; n.vy *= 12 / v; }
      n.x += n.vx * dt; n.y += n.vy * dt;
      if (angle) {
        const c = Math.cos(angle), s = Math.sin(angle);
        [n.x, n.y] = [n.x * c - n.y * s, n.x * s + n.y * c];
      }
    }
    const seg = 0.9 / o.speed; // seconds per segment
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
    const light = isLight();
    ctx.lineWidth = 1 / this.view.k;
    for (const l of this.links.values()) {
      const fresh = Math.max(0, 1 - (t - l.last) / 30);
      ctx.strokeStyle = light ? `rgba(82,82,91,${0.2 + fresh * 0.4})` : `rgba(161,161,170,${0.18 + fresh * 0.35})`;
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
      // Glow drawn as a wider faint disc: shadowBlur costs a blur per packet
      ctx.fillStyle = p.color;
      ctx.globalAlpha = 0.25;
      ctx.beginPath(); ctx.arc(x, y, 7, 0, Math.PI * 2); ctx.fill();
      ctx.globalAlpha = 1;
      ctx.beginPath(); ctx.arc(x, y, 3.2, 0, Math.PI * 2); ctx.fill();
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
        ctx.fillStyle = n.type === 'caddy' ? 'rgba(34,197,94,.18)' : light ? `rgba(0,0,0,${fresh * 0.1})` : `rgba(255,255,255,${fresh * 0.12})`;
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 6, 0, Math.PI * 2); ctx.fill();
      }
      ctx.fillStyle = fill;
      ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2); ctx.fill();
      if (n === this.hover) { ctx.strokeStyle = light ? '#000' : '#fff'; ctx.lineWidth = 1.5 / this.view.k; ctx.stroke(); }
      ctx.fillStyle = light ? (n.type === 'site' ? '#262626' : n.type === 'caddy' ? '#166534' : '#525252') : n.type === 'site' ? '#e4e4e7' : n.type === 'caddy' ? '#bbf7d0' : '#a1a1aa';
      ctx.fillText(n.label, n.x, n.y + r + 12);
    }
  },

  loop(last) {
    if (!this.canvas) return;
    const t = performance.now();
    this.step(Math.min(3, (t - last) / 16.7));
    this.draw();
    this.frame = requestAnimationFrame(() => this.loop(t));
  },
};
