'use strict';
// caddy-sites-ui — interface web : sites, flux, carte, visualiseur.

// ------------------------------------------------------------------ outils

const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const now = () => Date.now() / 1000;

async function api(method, url, body) {
  const r = await fetch(url, {
    method,
    headers: { 'content-type': 'application/json', 'x-requested-by': 'caddy-sites-ui' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(j.error || `${r.status} ${r.statusText}`), { detail: j.detail || '' });
  return j;
}

function flag(cc) {
  if (!cc || cc.length !== 2) return '';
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

// Classes de réponse : couleur, libellé
const CLASSES = {
  '2xx': { color: '#10b981', label: 'Succès (2xx)', short: '2xx' },
  '3xx': { color: '#3b82f6', label: 'Redirection (3xx)', short: '3xx' },
  '4xx': { color: '#f59e0b', label: 'Erreur client (4xx)', short: '4xx' },
  '403': { color: '#f43f5e', label: 'Refusé (403, AppSec/CrowdSec)', short: '403' },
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

function toast(msg, kind = 'ok', detail = '') {
  const colors = { ok: 'border-emerald-700 bg-emerald-950/95 text-emerald-200', err: 'border-rose-700 bg-rose-950/95 text-rose-200' };
  const el = document.createElement('div');
  el.className = `rounded-lg border px-4 py-3 text-sm shadow-xl ${colors[kind]}`;
  el.innerHTML = `<div>${esc(msg)}</div>${detail ? `<pre class="mt-2 text-[11px] whitespace-pre-wrap opacity-80 max-h-40 overflow-auto">${esc(detail)}</pre>` : ''}`;
  $('#toasts').append(el);
  setTimeout(() => el.remove(), kind === 'ok' ? 3500 : 9000);
}

// ------------------------------------------------------------------ état

const S = {
  info: null,
  sites: [],
  stats: {},
  live: {}, // requêtes reçues en direct par hôte (s'ajoutent aux stats)
  events: [],
  search: '',
  view: 'sites',
};

const shortHost = (h) => {
  const base = S.info?.base_domain;
  h = String(h).replace(/^https?:\/\//, '');
  return base && h.endsWith('.' + base) ? h.slice(0, -base.length - 1) : h;
};

function hostStats(site) {
  const out = { total: 0, blocked: 0, errors: 0, hour: 0, spark: new Array(24).fill(0) };
  for (const h0 of site.hosts) {
    const h = h0.replace(/^https?:\/\//, '').toLowerCase();
    const st = S.stats[h];
    if (st) {
      out.total += st.day.total;
      out.blocked += st.day.blocked;
      out.errors += st.day.errors;
      out.hour += st.hour;
      st.spark.forEach((v, i) => (out.spark[i] += v));
    }
    const l = S.live[h];
    if (l) {
      out.total += l.total;
      out.blocked += l.blocked;
      out.errors += l.errors;
      out.hour += l.total;
      out.spark[23] += l.total;
    }
  }
  return out;
}

// ------------------------------------------------------------------ navigation

const views = {};

function show(view) {
  if (!views[view]) view = 'sites';
  S.view = view;
  $$('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
  $$('.nav').forEach((a) => {
    const on = a.dataset.view === view;
    a.classList.toggle('bg-neutral-800', on);
    a.classList.toggle('text-white', on);
  });
  views[view].enter?.();
}
window.addEventListener('hashchange', () => show(location.hash.slice(1)));

// ------------------------------------------------------------------ barre latérale

function avatarColor(name) {
  let h = 0;
  for (const c of name) h = (h * 31 + c.charCodeAt(0)) % 360;
  return `hsl(${h} 55% 45%)`;
}

function renderSide() {
  const q = S.search.toLowerCase();
  const list = S.sites.filter((s) => !q || s.name.includes(q) || s.hosts.some((h) => h.includes(q)));
  $('#side-sites').innerHTML = list
    .map((s) => {
      const st = hostStats(s);
      const label = shortHost(s.hosts[0] || s.name);
      return `<button data-host="${esc((s.hosts[0] || '').replace(/^https?:\/\//, ''))}" class="side-site w-full flex items-center gap-2.5 px-4 py-1.5 text-left text-sm hover:bg-neutral-800/60 ${s.enabled ? '' : 'opacity-40'}">
        <span class="w-6 h-6 shrink-0 rounded-full grid place-items-center text-[11px] font-semibold text-white" style="background:${avatarColor(s.name)}">${esc(label[0]?.toUpperCase() || '?')}</span>
        <span class="truncate">${esc(label)}</span>
        ${st.hour ? `<span class="ml-auto text-[10px] px-1.5 rounded-full ${st.blocked ? 'bg-rose-900/60 text-rose-300' : 'bg-neutral-800 text-neutral-400'}">${num(st.hour)}</span>` : ''}
      </button>`;
    })
    .join('');
}

$('#side-sites').addEventListener('click', (e) => {
  const b = e.target.closest('.side-site');
  if (!b) return;
  $('#feed-q').value = b.dataset.host;
  feed.refresh();
  location.hash = '#flux';
});

$('#search').addEventListener('input', (e) => {
  S.search = e.target.value.trim();
  renderSide();
  sitesView.render();
});

// ------------------------------------------------------------------ sites

const FILTERS = [
  ['all', 'Tous'],
  ['sso', 'SSO'],
  ['local', 'Accès restreint'],
  ['public', 'Internet'],
  ['unprotected', 'Internet sans protection'],
  ['advanced', 'Mode texte'],
  ['off', 'Désactivés'],
];

const sitesView = {
  filter: 'all',

  async load() {
    try {
      const d = await api('GET', '/api/sites');
      S.sites = d.sites;
      S.stats = d.stats;
      S.live = {};
      this.render();
      renderSide();
    } catch (e) {
      toast('Lecture des sites impossible', 'err', e.message);
    }
  },

  enter() {
    this.load();
  },

  badges(s) {
    const f = s.features;
    const b = [];
    const access = S.info.snippets.access.find((a) => a.snippet === f.access);
    if (access) b.push(['bg-sky-950 text-sky-300 border-sky-800', access.label]);
    else if (f.http_only) b.push(['bg-neutral-800 text-neutral-300 border-neutral-700', 'HTTP']);
    else b.push(['bg-amber-950 text-amber-300 border-amber-800', 'Internet']);
    if (f.sso) b.push(['bg-emerald-950 text-emerald-300 border-emerald-800', 'SSO']);
    if (f.crowdsec) b.push(['bg-rose-950 text-rose-300 border-rose-900', 'CrowdSec']);
    if (f.appsec) b.push(['bg-rose-950 text-rose-300 border-rose-900', 'AppSec']);
    if (f.rate_limit) b.push(['bg-rose-950 text-rose-300 border-rose-900', 'Débit']);
    if (f.hsts) b.push(['bg-neutral-900 text-neutral-400 border-neutral-800', 'HSTS']);
    if (s.spec?.streaming) b.push(['bg-neutral-900 text-neutral-400 border-neutral-800', 'Flux']);
    if (!s.spec) b.push(['bg-violet-950 text-violet-300 border-violet-900', 'Texte']);
    let html = b.map(([c, t]) => `<span class="px-1.5 py-0.5 rounded border text-[11px] ${c}">${esc(t)}</span>`).join(' ');
    if (!f.access && !f.http_only && !f.crowdsec && !f.sso) {
      html += ` <span class="text-amber-400 text-[11px]" title="Joignable depuis Internet sans CrowdSec ni SSO">⚠ exposé sans protection</span>`;
    }
    return html;
  },

  matches(s) {
    const f = s.features;
    const q = S.search.toLowerCase();
    if (q && !s.name.includes(q) && !s.hosts.some((h) => h.includes(q)) && !f.upstreams.some((u) => u.includes(q))) return false;
    switch (this.filter) {
      case 'sso': return f.sso;
      case 'local': return !!f.access;
      case 'public': return !f.access && !f.http_only;
      case 'unprotected': return !f.access && !f.http_only && !f.crowdsec && !f.sso;
      case 'advanced': return !s.spec;
      case 'off': return !s.enabled;
      default: return true;
    }
  },

  spark(st) {
    const max = Math.max(1, ...st.spark);
    const bars = st.spark
      .map((v, i) => `<rect x="${i * 4}" y="${20 - (v / max) * 20}" width="3" height="${Math.max(v ? 1 : 0, (v / max) * 20)}" rx="0.5" fill="${v ? '#10b981' : '#27272a'}"/>`)
      .join('');
    return `<svg viewBox="0 0 96 20" class="w-24 h-5">${bars}</svg>`;
  },

  render() {
    if (!S.info) return;
    $('#site-filters').innerHTML = FILTERS.map(([k, l]) => {
      const n = S.sites.filter((s) => { const f = this.filter; this.filter = k; const m = this.matches(s); this.filter = f; return m; }).length;
      const on = this.filter === k;
      return `<button data-filter="${k}" class="px-2.5 py-1 rounded-full text-xs border ${on ? 'bg-neutral-200 text-neutral-900 border-neutral-200' : 'border-neutral-700 text-neutral-400 hover:border-neutral-500'}">${l} <span class="opacity-60">${n}</span></button>`;
    }).join('');
    const list = S.sites.filter((s) => this.matches(s));
    $('#sites-count').textContent = `${S.sites.length} fichiers`;
    $('#sites-body').innerHTML = list
      .map((s) => {
        const st = hostStats(s);
        const hosts = s.hosts.length ? s.hosts : [s.name];
        const ups = s.features.upstreams;
        return `<tr data-name="${esc(s.name)}" class="${s.enabled ? '' : 'opacity-50'} hover:bg-neutral-900/50">
          <td class="py-3 pr-3"><label class="switch" title="${s.enabled ? 'Désactiver' : 'Activer'}"><input type="checkbox" class="toggle" ${s.enabled ? 'checked' : ''}><span></span></label></td>
          <td class="py-3 pr-3">
            ${hosts.map((h) => {
              const href = h.startsWith('http') ? h : `https://${h}`;
              return `<a href="${esc(href)}" target="_blank" rel="noopener" class="block font-medium text-neutral-100 hover:text-emerald-400 truncate max-w-xs" title="${esc(h)}">${esc(h)}</a>`;
            }).join('')}
            <div class="text-xs text-neutral-500 truncate max-w-xs" title="${esc(s.description)}">${esc(s.description.split('\n')[0] || s.name + '.caddy')}</div>
          </td>
          <td class="py-3 pr-3 font-mono text-xs text-neutral-400">${ups.slice(0, 3).map((u) => `<div class="truncate max-w-[16rem]" title="${esc(u)}">${esc(u)}</div>`).join('') || '—'}${ups.length > 3 ? `<div class="text-neutral-600">+${ups.length - 3}</div>` : ''}</td>
          <td class="py-3 pr-3"><div class="flex flex-wrap gap-1 items-center">${this.badges(s)}</div></td>
          <td class="py-3 pr-3"><div class="flex items-center gap-3">${this.spark(st)}
            <div class="text-xs leading-tight"><div class="text-neutral-200">${num(st.total)}</div>
            <div class="text-neutral-500">${st.blocked ? `<span class="text-rose-400">${num(st.blocked)} refusées</span>` : ''}${st.blocked && st.errors ? ' · ' : ''}${st.errors ? `<span class="text-red-400">${num(st.errors)} 5xx</span>` : ''}</div></div></div></td>
          <td class="py-3 text-right whitespace-nowrap">
            <button class="edit p-1.5 rounded hover:bg-neutral-800 text-neutral-400 hover:text-white" title="Modifier">
              <svg viewBox="0 0 24 24" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 20h4L19 9l-4-4L4 16v4zM14 6l4 4"/></svg></button>
            <button class="del p-1.5 rounded hover:bg-rose-950 text-neutral-500 hover:text-rose-400" title="Supprimer">
              <svg viewBox="0 0 24 24" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/></svg></button>
          </td>
        </tr>`;
      })
      .join('') || `<tr><td colspan="6" class="py-10 text-center text-neutral-500">Aucun site</td></tr>`;
  },
};

$('#site-filters').addEventListener('click', (e) => {
  const b = e.target.closest('[data-filter]');
  if (!b) return;
  sitesView.filter = b.dataset.filter;
  sitesView.render();
});

$('#sites-body').addEventListener('click', async (e) => {
  const tr = e.target.closest('tr[data-name]');
  if (!tr) return;
  const site = S.sites.find((s) => s.name === tr.dataset.name);
  if (e.target.closest('.edit')) editor.open(site);
  if (e.target.closest('.del')) confirmDelete(site);
});

$('#sites-body').addEventListener('change', async (e) => {
  if (!e.target.classList.contains('toggle')) return;
  const name = e.target.closest('tr').dataset.name;
  e.target.disabled = true;
  try {
    const r = await api('POST', `/api/sites/${encodeURIComponent(name)}/toggle`);
    toast(`${name} ${r.enabled ? 'activé' : 'désactivé'} · Caddy rechargé`);
  } catch (err) {
    toast(err.message, 'err', err.detail);
  }
  sitesView.load();
});

$('#btn-reload').addEventListener('click', async () => {
  try {
    await api('POST', '/api/reload');
    toast('Caddy rechargé');
  } catch (e) {
    toast(e.message, 'err', e.detail);
  }
});

// ------------------------------------------------------------------ fenêtre modale

const modal = {
  open(html) {
    $('#modal-box').innerHTML = html;
    $('#modal').classList.remove('hidden');
  },
  close() {
    $('#modal').classList.add('hidden');
    $('#modal-box').innerHTML = '';
  },
};
$('#modal').addEventListener('mousedown', (e) => { if (e.target.id === 'modal') modal.close(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('#modal').classList.contains('hidden')) modal.close(); });

function confirmDelete(site) {
  modal.open(`<div class="p-6 max-w-lg">
    <h2 class="text-lg font-semibold">Supprimer ${esc(site.hosts[0] || site.name)} ?</h2>
    <p class="mt-2 text-sm text-neutral-400">Le fichier <code class="text-neutral-200">${esc(site.name)}.caddy</code> sera supprimé et Caddy rechargé. Pour le garder de côté, désactivez-le plutôt.</p>
    <div class="mt-6 flex justify-end gap-2">
      <button class="cancel px-3 py-1.5 rounded-md border border-neutral-700 text-sm hover:bg-neutral-800">Annuler</button>
      <button class="ok px-3 py-1.5 rounded-md bg-rose-600 text-sm text-white hover:bg-rose-500">Supprimer</button>
    </div></div>`);
  $('#modal-box').classList.replace('max-w-5xl', 'max-w-lg');
  $('#modal-box .cancel').onclick = () => modal.close();
  $('#modal-box .ok').onclick = async () => {
    try {
      await api('DELETE', `/api/sites/${encodeURIComponent(site.name)}`);
      toast(`${site.name} supprimé · Caddy rechargé`);
      modal.close();
      sitesView.load();
    } catch (e) {
      toast(e.message, 'err', e.detail);
    }
  };
}

// ------------------------------------------------------------------ éditeur de site

const editor = {
  site: null, // null : création
  mode: 'form',
  nameTouched: false,
  hostTouched: false,

  open(site, mode) {
    this.site = site || null;
    this.mode = mode || (site && !site.spec ? 'text' : 'form');
    this.nameTouched = !!site;
    this.hostTouched = !!site;
    $('#modal-box').classList.replace('max-w-lg', 'max-w-5xl');
    const title = site ? `Modifier ${esc(site.hosts[0] || site.name)}` : 'Nouveau site';
    modal.open(`
      <div class="flex items-center gap-3 px-6 py-4 border-b border-neutral-800">
        <h2 class="text-lg font-semibold truncate">${title}</h2>
        <div class="ml-auto flex rounded-md border border-neutral-700 overflow-hidden text-xs">
          <button data-mode="form" class="mode px-3 py-1.5">Formulaire</button>
          <button data-mode="text" class="mode px-3 py-1.5">Texte (Caddyfile)</button>
        </div>
        <button class="close p-1 text-neutral-500 hover:text-white" title="Fermer">✕</button>
      </div>
      <div id="ed-body"></div>
      <div id="ed-error" class="hidden mx-6 mb-4 rounded-md border border-rose-800 bg-rose-950/60 px-4 py-3 text-sm text-rose-200"></div>
      <div class="flex items-center gap-3 px-6 py-4 border-t border-neutral-800">
        <span class="text-xs text-neutral-500">Chaque enregistrement est vérifié par <code>caddy validate</code> puis rechargé ; en cas d'erreur, rien ne change.</span>
        <button class="close ml-auto px-3 py-1.5 rounded-md border border-neutral-700 text-sm hover:bg-neutral-800">Annuler</button>
        <button id="ed-save" class="px-4 py-1.5 rounded-md bg-emerald-600 text-sm text-white font-medium hover:bg-emerald-500 disabled:opacity-50">Enregistrer</button>
      </div>`);
    $$('#modal-box .close').forEach((b) => (b.onclick = () => modal.close()));
    $$('#modal-box .mode').forEach((b) => (b.onclick = () => this.switchMode(b.dataset.mode)));
    $('#ed-save').onclick = () => this.save();
    this.renderBody();
  },

  defaultSpec() {
    const access = S.info.snippets.access[0]?.snippet || '';
    return { hosts: [], description: '', upstream: '', hsts: true, access, sso: false, protect: null, streaming: false, insecure_tls: false, max_body: '' };
  },

  async switchMode(mode) {
    if (mode === this.mode) return;
    if (mode === 'text') {
      const spec = this.readForm();
      let text = this.site?.raw || '';
      if (spec) {
        try { text = (await api('POST', '/api/render', spec)).text; } catch { /* formulaire incomplet */ }
      }
      this.mode = 'text';
      this.renderBody(text);
    } else {
      if (this.site && !this.site.spec) {
        this.showError('Ce site utilise des directives que le formulaire ne gère pas : il reste en mode texte.', '');
        return;
      }
      this.mode = 'form';
      this.renderBody();
    }
  },

  renderBody(text) {
    $$('#modal-box .mode').forEach((b) => {
      const on = b.dataset.mode === this.mode;
      b.className = `mode px-3 py-1.5 ${on ? 'bg-neutral-200 text-neutral-900' : 'text-neutral-400 hover:bg-neutral-800'}`;
    });
    this.hideError();
    const nameField = this.site
      ? `<div class="text-xs text-neutral-500">Fichier <code class="text-neutral-300">sites/${esc(this.site.name)}${this.site.enabled ? '.caddy' : '.caddy.off'}</code></div>`
      : `<label class="block"><span class="text-xs text-neutral-400">Nom du fichier</span>
          <div class="mt-1 flex items-center rounded-md border border-neutral-700 bg-neutral-950 focus-within:border-neutral-500">
            <input id="f-name" class="flex-1 bg-transparent px-3 py-2 text-sm focus:outline-none" placeholder="mon-service" autocomplete="off">
            <span class="pr-3 text-sm text-neutral-500">.caddy</span></div></label>`;
    if (this.mode === 'text') {
      const raw = text ?? this.site?.raw ?? '';
      $('#ed-body').innerHTML = `<div class="p-6 space-y-4">
        ${nameField}
        ${this.site && !this.site.spec ? `<div class="rounded-md border border-violet-900 bg-violet-950/40 px-4 py-3 text-sm text-violet-200">Ce site utilise des directives que le formulaire ne gère pas (plusieurs blocs, <code>handle</code>, règles propres…) : il se modifie en texte. Les briques disponibles : ${[S.info.snippets.tls, S.info.snippets.tls_no_hsts, ...S.info.snippets.access.map((a) => a.snippet), S.info.snippets.sso, S.info.snippets.public + ' <zone> <req/min>'].map((s) => `<code>import ${esc(s)}</code>`).join(', ')}.</div>` : ''}
        <textarea id="f-raw" spellcheck="false" class="code w-full h-[28rem] rounded-md border border-neutral-700 bg-neutral-950 p-4 font-mono text-[13px] leading-relaxed focus:outline-none focus:border-neutral-500">${esc(raw)}</textarea>
      </div>`;
      $('#f-raw').addEventListener('keydown', (e) => {
        if (e.key !== 'Tab') return;
        e.preventDefault();
        const t = e.target;
        const [a, b] = [t.selectionStart, t.selectionEnd];
        t.value = t.value.slice(0, a) + '\t' + t.value.slice(b);
        t.selectionStart = t.selectionEnd = a + 1;
      });
      this.bindName();
      return;
    }
    const sp = this.site?.spec || this.defaultSpec();
    const sn = S.info.snippets;
    const base = S.info.base_domain;
    const accessOpts = [...sn.access.map((a) => [a.snippet, a.label, 'Connexion fermée sans réponse pour les autres adresses']), ['', 'Internet', 'Joignable par tout le monde']];
    const toggle = (id, label, help, on, extra = '') => `
      <label class="flex items-start gap-3 py-2.5 cursor-pointer">
        <span class="switch mt-0.5"><input type="checkbox" id="${id}" ${on ? 'checked' : ''}><span></span></span>
        <span class="flex-1"><span class="text-sm text-neutral-100">${label}</span><span class="block text-xs text-neutral-500">${help}</span>${extra}</span>
      </label>`;
    $('#ed-body').innerHTML = `<div class="grid grid-cols-1 lg:grid-cols-[1fr_380px]">
      <div class="p-6 space-y-4 border-r border-neutral-800">
        ${nameField}
        <label class="block"><span class="text-xs text-neutral-400">Domaines <span class="text-neutral-600">(séparés par des virgules)</span></span>
          <input id="f-hosts" class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-950 px-3 py-2 text-sm focus:outline-none focus:border-neutral-500" placeholder="app.${esc(base)}" value="${esc(sp.hosts.join(', '))}" autocomplete="off"></label>
        <label class="block"><span class="text-xs text-neutral-400">Cible <span class="text-neutral-600">(conteneur:port, IP:port ou https://hôte:port)</span></span>
          <input id="f-upstream" class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-950 px-3 py-2 text-sm font-mono focus:outline-none focus:border-neutral-500" placeholder="mon-conteneur:8080" value="${esc(sp.upstream)}" autocomplete="off"></label>
        <label class="block"><span class="text-xs text-neutral-400">Description <span class="text-neutral-600">(commentaire en tête du fichier)</span></span>
          <input id="f-desc" class="mt-1 w-full rounded-md border border-neutral-700 bg-neutral-950 px-3 py-2 text-sm focus:outline-none focus:border-neutral-500" value="${esc(sp.description)}"></label>
        <div>
          <span class="text-xs text-neutral-400">Qui peut accéder au site</span>
          <div class="mt-1 grid grid-cols-1 sm:grid-cols-${accessOpts.length} gap-2">
            ${accessOpts.map(([v, l, h]) => `
              <label class="flex items-start gap-2 rounded-md border border-neutral-700 px-3 py-2 cursor-pointer has-[:checked]:border-emerald-600 has-[:checked]:bg-emerald-950/30">
                <input type="radio" name="f-access" value="${esc(v)}" class="mt-1" ${sp.access === v ? 'checked' : ''}>
                <span><span class="text-sm">${esc(l)}</span><span class="block text-[11px] text-neutral-500">${esc(h)}</span></span>
              </label>`).join('')}
          </div>
        </div>
        <div class="divide-y divide-neutral-800 border-y border-neutral-800">
          ${toggle('f-sso', 'Connexion obligatoire (SSO)', `Demande une connexion avant d'afficher le site (<code>import ${esc(sn.sso)}</code>)`, sp.sso)}
          ${toggle('f-protect', 'Protection Internet', `CrowdSec (réputation des IP), AppSec (pare-feu applicatif) et limite de débit par IP (<code>import ${esc(sn.public)}</code>)`, !!sp.protect,
            `<span id="f-protect-opts" class="mt-2 flex items-center gap-2 text-xs text-neutral-400">
               Limite <input id="f-rate" type="number" min="1" class="w-20 rounded border border-neutral-700 bg-neutral-950 px-2 py-1 text-neutral-200" value="${sp.protect?.rate || 600}"> requêtes/min par IP · zone
               <input id="f-zone" class="w-28 rounded border border-neutral-700 bg-neutral-950 px-2 py-1 font-mono text-neutral-200" value="${esc(sp.protect?.zone || '')}"></span>`)}
          ${toggle('f-hsts', 'HSTS', 'Le navigateur n\'utilisera plus que HTTPS pour ce domaine (2 ans)', sp.hsts)}
          ${toggle('f-streaming', 'Envoi immédiat (streaming)', 'Pour les flux, SSE et réponses longues : chaque morceau part tout de suite (<code>flush_interval -1</code>)', sp.streaming)}
          ${toggle('f-insecure', 'Cible HTTPS non vérifiée', 'L\'application répond en HTTPS avec un certificat auto-signé', sp.insecure_tls)}
        </div>
        <label class="flex items-center gap-3"><span class="text-sm">Taille maximale des envois</span>
          <input id="f-body" class="w-28 rounded-md border border-neutral-700 bg-neutral-950 px-3 py-1.5 text-sm font-mono focus:outline-none focus:border-neutral-500" placeholder="illimitée" value="${esc(sp.max_body)}">
          <span class="text-xs text-neutral-500">ex. 10MB, 64KB</span></label>
        <div id="f-warn" class="hidden rounded-md border border-amber-800 bg-amber-950/50 px-4 py-3 text-sm text-amber-200">⚠ Ce site sera joignable depuis Internet sans aucune protection. Activez au moins la protection Internet ou la connexion obligatoire.</div>
      </div>
      <div class="p-6 bg-neutral-950/50 rounded-br-xl">
        <div class="text-xs text-neutral-400 mb-2">Fichier généré</div>
        <pre id="f-preview" class="font-mono text-[12px] leading-relaxed text-neutral-300 whitespace-pre-wrap break-all"></pre>
      </div>
    </div>`;
    $('#ed-body').addEventListener('input', () => this.preview());
    $('#ed-body').addEventListener('change', () => this.preview());
    $('#f-hosts').addEventListener('input', () => (this.hostTouched = true));
    this.bindName();
    this.preview();
  },

  bindName() {
    const name = $('#f-name');
    if (!name) return;
    name.addEventListener('input', () => {
      this.nameTouched = true;
      const hosts = $('#f-hosts');
      if (hosts && !this.hostTouched) {
        const n = name.value.trim().toLowerCase();
        hosts.value = n ? `${n}.${S.info.base_domain}` : '';
        this.preview();
      }
    });
  },

  readForm() {
    if (this.mode !== 'form') return null;
    const v = (id) => $(id)?.value.trim() ?? '';
    const protect = $('#f-protect').checked;
    let zone = v('#f-zone');
    if (protect && !zone) {
      zone = (v('#f-name') || this.site?.name || v('#f-hosts').split('.')[0] || 'site').replace(/[^a-z0-9_-]/gi, '_').toLowerCase();
    }
    return {
      hosts: v('#f-hosts').split(/[\s,]+/).filter(Boolean),
      description: v('#f-desc'),
      upstream: v('#f-upstream'),
      hsts: $('#f-hsts').checked,
      access: $('input[name=f-access]:checked')?.value ?? '',
      sso: $('#f-sso').checked,
      protect: protect ? { zone, rate: parseInt(v('#f-rate'), 10) || 600 } : null,
      streaming: $('#f-streaming').checked,
      insecure_tls: $('#f-insecure').checked,
      max_body: v('#f-body'),
    };
  },

  previewTimer: 0,
  preview() {
    const spec = this.readForm();
    if (!spec) return;
    $('#f-protect-opts').style.opacity = spec.protect ? 1 : 0.35;
    $('#f-warn').classList.toggle('hidden', !!(spec.access || spec.protect || spec.sso));
    if (!this.nameTouched && !this.site && spec.hosts[0]) {
      $('#f-name').value = spec.hosts[0].split('.')[0].toLowerCase().replace(/[^a-z0-9_.-]/g, '');
    }
    clearTimeout(this.previewTimer);
    this.previewTimer = setTimeout(async () => {
      try {
        $('#f-preview').textContent = (await api('POST', '/api/render', spec)).text;
        $('#f-preview').classList.remove('text-rose-300');
      } catch (e) {
        $('#f-preview').textContent = e.message;
        $('#f-preview').classList.add('text-rose-300');
      }
    }, 150);
  },

  showError(msg, detail) {
    const el = $('#ed-error');
    el.innerHTML = `<div class="font-medium">${esc(msg)}</div>${detail ? `<pre class="mt-2 text-[12px] whitespace-pre-wrap text-rose-300/90 max-h-56 overflow-auto">${esc(detail)}</pre>` : ''}`;
    el.classList.remove('hidden');
  },
  hideError() { $('#ed-error')?.classList.add('hidden'); },

  async save() {
    const body = {};
    if (this.mode === 'form') body.spec = this.readForm();
    else body.raw = $('#f-raw').value;
    const btn = $('#ed-save');
    btn.disabled = true;
    btn.textContent = 'Vérification par Caddy…';
    this.hideError();
    try {
      if (this.site) {
        await api('PUT', `/api/sites/${encodeURIComponent(this.site.name)}`, body);
      } else {
        body.name = $('#f-name').value.trim();
        await api('POST', '/api/sites', body);
      }
      toast(`${this.site ? 'Site modifié' : 'Site créé'} · Caddy rechargé`);
      modal.close();
      sitesView.load();
    } catch (e) {
      this.showError(e.message, e.detail);
      btn.disabled = false;
      btn.textContent = 'Enregistrer';
    }
  },
};

$('#btn-new').addEventListener('click', () => editor.open(null));
$('#btn-new2').addEventListener('click', () => editor.open(null));

// ------------------------------------------------------------------ flux des requêtes

const feed = {
  paused: false,
  cls: 'all',
  times: [],
  MAX: 400,

  enter() {
    this.refresh();
  },

  match(ev) {
    if ($('#feed-nolocal').checked && ev.kind !== 'public') return false;
    const c = statusClass(ev.status);
    if (this.cls === 'blocked' ? !blocked(ev.status) : this.cls !== 'all' && c !== this.cls) return false;
    const q = $('#feed-q').value.trim().toLowerCase();
    if (!q) return true;
    return [ev.host, ev.path, ev.ip, ev.country, ev.city, ev.cc, ev.method, String(ev.status), ev.ua].some((v) => String(v || '').toLowerCase().includes(q));
  },

  row(ev, fresh) {
    const c = CLASSES[statusClass(ev.status)];
    const k = KIND[ev.kind];
    const where = ev.kind === 'public' ? `${flag(ev.cc)} ${esc(ev.city ? ev.city + ', ' : '')}${esc(ev.country || ev.cc || '?')}` : esc(k.label);
    return `<tr class="border-b border-neutral-900 hover:bg-neutral-900/60 ${fresh ? 'row-new' : ''}" title="${esc(ev.ua)}">
      <td class="py-1.5 pl-6 pr-3 font-mono text-neutral-500">${clock(ev.ts)}</td>
      <td class="py-1.5 pr-3"><span class="px-1.5 py-0.5 rounded font-mono text-[11px] font-semibold" style="color:${c.color};background:${c.color}1f">${ev.status || '—'}</span></td>
      <td class="py-1.5 pr-3 truncate"><span class="font-mono text-neutral-500">${esc(ev.method)}</span>
        <span class="text-neutral-200 font-medium">${esc(shortHost(ev.host))}</span><span class="font-mono text-neutral-400">${esc(ev.path)}</span></td>
      <td class="py-1.5 pr-3 truncate"><button class="ip font-mono text-neutral-300 hover:text-emerald-400" data-ip="${esc(ev.ip)}">${esc(ev.ip)}</button>
        <span class="text-neutral-500 text-xs ml-1">${where}</span></td>
      <td class="py-1.5 pr-6 text-right font-mono text-neutral-500 text-xs">${ev.ms} ms · ${size(ev.size)}</td>
    </tr>`;
  },

  refresh() {
    const rows = [];
    for (let i = S.events.length - 1; i >= 0 && rows.length < this.MAX; i--) {
      if (this.match(S.events[i])) rows.push(this.row(S.events[i], false));
    }
    $('#feed-body').innerHTML = rows.join('') || `<tr><td colspan="5" class="py-10 text-center text-neutral-500">Aucune requête pour ce filtre</td></tr>`;
  },

  add(ev) {
    this.times.push(ev.ts);
    if (this.paused || S.view !== 'flux' || !this.match(ev)) return;
    const body = $('#feed-body');
    if (body.firstElementChild?.children.length === 1) body.innerHTML = '';
    body.insertAdjacentHTML('afterbegin', this.row(ev, true));
    while (body.children.length > this.MAX) body.lastElementChild.remove();
  },

  tick() {
    const t = now();
    this.times = this.times.filter((x) => x > t - 60);
    $('#feed-rate').textContent = `${this.times.length} requêtes dans la dernière minute`;
  },
};

$('#feed-classes').innerHTML = [['all', 'Toutes', '#a1a1aa'], ['2xx', '2xx', CLASSES['2xx'].color], ['3xx', '3xx', CLASSES['3xx'].color], ['4xx', '4xx', CLASSES['4xx'].color], ['blocked', 'Refusées', CLASSES['403'].color], ['5xx', '5xx', CLASSES['5xx'].color]]
  .map(([k, l, c]) => `<button data-cls="${k}" class="cls px-2.5 py-1 rounded-full text-xs border border-neutral-700 text-neutral-400" style="--c:${c}">${l}</button>`)
  .join('');
function paintClasses() {
  $$('#feed-classes .cls').forEach((b) => {
    const on = b.dataset.cls === feed.cls;
    b.style.borderColor = on ? b.style.getPropertyValue('--c') : '';
    b.style.color = on ? b.style.getPropertyValue('--c') : '';
  });
}
paintClasses();
$('#feed-classes').addEventListener('click', (e) => {
  const b = e.target.closest('.cls');
  if (!b) return;
  feed.cls = b.dataset.cls;
  paintClasses();
  feed.refresh();
});
$('#feed-q').addEventListener('input', () => feed.refresh());
$('#feed-nolocal').addEventListener('change', () => feed.refresh());
$('#feed-pause').addEventListener('click', (e) => {
  feed.paused = !feed.paused;
  e.target.textContent = feed.paused ? 'Reprendre' : 'Pause';
  e.target.classList.toggle('bg-amber-900', feed.paused);
  if (!feed.paused) feed.refresh();
});
$('#feed-body').addEventListener('click', (e) => {
  const b = e.target.closest('.ip');
  if (!b) return;
  $('#feed-q').value = b.dataset.ip;
  feed.refresh();
});

// ------------------------------------------------------------------ carte

const SINCE = [['1 h', 3600], ['1 j', 86400], ['3 j', 259200], ['7 j', 604800], ['Tout', 0]];

const geomap = {
  map: null,
  since: 86400,
  markers: new Map(),
  ips: new Map(),
  home: null,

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
    const h = S.info.home;
    this.map = L.map('map', { worldCopyJump: true, layers: [base['Sombre (Esri)']] }).setView([h.lat, h.lon], 4);
    L.control.layers(base, null, { collapsed: false, position: 'topright' }).addTo(this.map);
    this.home = L.circleMarker([h.lat, h.lon], { radius: 9, color: '#34d399', weight: 3, fillColor: '#064e3b', fillOpacity: 1 })
      .addTo(this.map)
      .bindTooltip(esc(h.name), { permanent: true, direction: 'right', offset: [10, 0], className: 'home-label' });
    $('#map-since').innerHTML = SINCE.map(([l, s]) => `<button data-since="${s}" class="px-2 py-0.5 rounded text-[11px] uppercase">${l}</button>`).join('');
    $('#map-since').addEventListener('click', (e) => {
      const b = e.target.closest('[data-since]');
      if (!b) return;
      this.since = +b.dataset.since;
      this.load();
    });
  },

  popup(ip) {
    const s = this.ips.get(ip);
    const statuses = Object.entries(s.status || {})
      .sort((a, b) => b[1] - a[1])
      .map(([k, v]) => `<span style="color:${CLASSES[k]?.color}">${CLASSES[k]?.short || k}&nbsp;${num(v)}</span>`).join(' · ');
    const hosts = (s.hosts || []).map(([h, n]) => `<div class="flex justify-between gap-4"><span>${esc(shortHost(h))}</span><span class="text-neutral-500">${num(n)}</span></div>`).join('');
    return `<div class="min-w-56">
      <div class="text-sm font-semibold">${flag(s.cc)} ${esc(s.ip)}</div>
      <div class="text-neutral-400">${esc([s.city, s.country].filter(Boolean).join(', ') || KIND[s.kind]?.label || '')}</div>
      <div class="mt-1.5">${num(s.count)} requêtes · vu ${ago(s.last)}</div>
      <div class="mt-1">${statuses}</div>
      <div class="mt-2 border-t border-neutral-700 pt-1.5">${hosts}</div>
      <button class="mt-2 text-emerald-400 hover:underline" onclick="showIp('${esc(s.ip)}')">Voir ses requêtes →</button>
    </div>`;
  },

  draw(s) {
    if (s.kind !== 'public' || s.lat == null) return;
    const r = 4 + Math.min(10, Math.log10(s.count + 1) * 3);
    let m = this.markers.get(s.ip);
    if (!m) {
      m = L.circleMarker([s.lat, s.lon], { radius: r, color: '#fff', weight: 1.5, fillOpacity: 0.9 }).addTo(this.map);
      m.bindPopup(() => this.popup(s.ip));
      this.markers.set(s.ip, m);
    }
    m.setRadius(r);
    m.setStyle({ fillColor: this.color(s.last) });
  },

  async load() {
    if (!this.map) return;
    $$('#map-since button').forEach((b) => {
      const on = +b.dataset.since === this.since;
      b.className = `px-2 py-0.5 rounded text-[11px] uppercase ${on ? 'bg-emerald-900/70 text-emerald-300' : 'text-neutral-400 hover:bg-neutral-800'}`;
    });
    try {
      const d = await api('GET', `/api/ips${this.since ? `?since=${this.since}` : ''}`);
      this.ips = new Map(d.ips.map((s) => [s.ip, s]));
      this.markers.forEach((m) => m.remove());
      this.markers.clear();
      let pub = 0, local = 0;
      for (const s of d.ips) {
        if (s.kind === 'public') { pub++; this.draw(s); } else local++;
      }
      const label = SINCE.find(([, v]) => v === this.since)?.[0] || '';
      $('#map-count').textContent = `${num(pub)} adresses publiques ${this.since ? `sur ${label}` : 'en mémoire'} · ${num(local)} du réseau local ou de Tailscale`;
      this.home.setTooltipContent(`${esc(S.info.home.name)} · ${num(local)} clients locaux`);
      $('#map-nogeo').classList.toggle('hidden', !!S.info.geo);
    } catch (e) {
      toast('Carte : chargement impossible', 'err', e.message);
    }
  },

  enter() {
    if (!this.map) this.init();
    setTimeout(() => this.map.invalidateSize(), 50);
    this.load();
  },

  add(ev) {
    if (ev.kind !== 'public' || ev.lat == null) return;
    let s = this.ips.get(ev.ip);
    if (!s) {
      s = { ip: ev.ip, kind: ev.kind, cc: ev.cc, country: ev.country, city: ev.city, lat: ev.lat, lon: ev.lon, count: 0, first: ev.ts, last: ev.ts, hosts: [], status: {} };
      this.ips.set(ev.ip, s);
    }
    s.count++;
    s.last = ev.ts;
    const c = statusClass(ev.status);
    s.status[c] = (s.status[c] || 0) + 1;
    const h = s.hosts.find((x) => x[0] === ev.host);
    if (h) h[1]++; else s.hosts.push([ev.host, 1]);
    if (!this.map || S.view !== 'carte') return;
    this.draw(s);
    if ($('#map-anim').checked) this.shoot(ev);
  },

  // Requête animée de l'adresse du client vers le serveur
  shoot(ev) {
    const from = L.latLng(ev.lat, ev.lon);
    const to = L.latLng(S.info.home.lat, S.info.home.lon);
    const color = CLASSES[statusClass(ev.status)].color;
    const pts = [];
    const lift = Math.min(8, from.distanceTo(to) / 800000);
    for (let i = 0; i <= 24; i++) {
      const t = i / 24;
      pts.push([from.lat + (to.lat - from.lat) * t + Math.sin(Math.PI * t) * lift, from.lng + (to.lng - from.lng) * t]);
    }
    const line = L.polyline(pts, { color, weight: 1.5, opacity: 0.7, className: 'arc', interactive: false }).addTo(this.map);
    const dot = L.circleMarker(pts[0], { radius: 3.5, color, fillColor: color, fillOpacity: 1, weight: 0, interactive: false }).addTo(this.map);
    const start = performance.now();
    const stop = blocked(ev.status) ? 0.82 : 1;
    const step = (t) => {
      const k = Math.min(1, (t - start) / 1100);
      const p = pts[Math.round(k * stop * 24)];
      dot.setLatLng(p);
      if (k < 1) requestAnimationFrame(step);
      else {
        if (stop < 1) dot.setStyle({ radius: 7, fillOpacity: 0.3 });
        setTimeout(() => { line.remove(); dot.remove(); }, 350);
      }
    };
    requestAnimationFrame(step);
  },
};

window.showIp = (ip) => {
  $('#feed-q').value = ip;
  location.hash = '#flux';
  feed.refresh();
};

$('#map-anim').addEventListener('change', () => {});
setInterval(() => { if (S.view === 'carte') geomap.markers.forEach((m, ip) => { const s = geomap.ips.get(ip); if (s) m.setStyle({ fillColor: geomap.color(s.last) }); }); }, 30000);

// ------------------------------------------------------------------ visualiseur

const graph = {
  canvas: null,
  ctx: null,
  nodes: new Map(),
  links: new Map(),
  packets: [],
  feedItems: 0,
  view: { x: 0, y: 0, k: 1 },
  drag: null,
  hover: null,
  stretchUntil: 0,
  angle: 0,
  running: false,

  opt() {
    return {
      group: $('#v-group').value,
      nolocal: $('#v-nolocal').checked,
      windowOn: $('#v-window-on').checked,
      window: Math.max(1, +$('#v-window').value || 10) * 60,
      drift: $('#v-drift').checked,
      orbit: $('#v-orbit').checked,
      rep: +$('#v-rep').value,
      speed: +$('#v-speed').value,
    };
  },

  init() {
    this.canvas = $('#graph');
    this.ctx = this.canvas.getContext('2d');
    this.reset();
    const leg = (color, label, ring) => `<div class="flex items-center gap-2"><i class="inline-block w-3 h-3 rounded-full" style="background:${color};${ring ? 'box-shadow:0 0 0 2px #0b0b0c,0 0 0 3px ' + color : ''}"></i>${label}</div>`;
    $('#legend-packets').innerHTML = Object.values(CLASSES).map((c) => leg(c.color, c.label)).join('');
    $('#legend-nodes').innerHTML = [leg('#22c55e', 'Caddy', true), leg('#3b82f6', 'Site'), leg(KIND.public.color, 'Client Internet'), leg(KIND.local.color, 'Client local'), leg(KIND.tailscale.color, 'Client Tailscale')].join('');
    const c = this.canvas;
    c.addEventListener('mousedown', (e) => {
      const p = this.toWorld(e);
      const n = this.hit(p);
      this.drag = n ? { node: n } : { pan: true, x: e.clientX, y: e.clientY, vx: this.view.x, vy: this.view.y };
      c.style.cursor = 'grabbing';
    });
    window.addEventListener('mouseup', () => { this.drag = null; if (this.canvas) this.canvas.style.cursor = 'grab'; });
    c.addEventListener('mousemove', (e) => {
      const p = this.toWorld(e);
      if (this.drag?.node) {
        Object.assign(this.drag.node, { x: p.x, y: p.y, vx: 0, vy: 0 });
      } else if (this.drag?.pan) {
        this.view.x = this.drag.vx + (e.clientX - this.drag.x);
        this.view.y = this.drag.vy + (e.clientY - this.drag.y);
      }
      this.hover = this.hit(p);
      const tip = $('#graph-tip');
      if (this.hover) {
        const n = this.hover;
        tip.innerHTML = `<div class="font-medium">${esc(n.full || n.label)}</div><div class="text-neutral-400">${num(n.count)} requêtes · ${ago(n.last)}</div>${n.sub ? `<div class="text-neutral-500">${esc(n.sub)}</div>` : ''}`;
        const r = c.getBoundingClientRect();
        tip.style.left = `${e.clientX - r.left + 14}px`;
        tip.style.top = `${e.clientY - r.top + 10}px`;
        tip.classList.remove('hidden');
      } else tip.classList.add('hidden');
    });
    c.addEventListener('mouseleave', () => $('#graph-tip').classList.add('hidden'));
    c.addEventListener('wheel', (e) => {
      e.preventDefault();
      const r = c.getBoundingClientRect();
      const mx = e.clientX - r.left - r.width / 2, my = e.clientY - r.top - r.height / 2;
      const k = Math.min(4, Math.max(0.2, this.view.k * (e.deltaY < 0 ? 1.12 : 1 / 1.12)));
      this.view.x = mx - ((mx - this.view.x) * k) / this.view.k;
      this.view.y = my - ((my - this.view.y) * k) / this.view.k;
      this.view.k = k;
    }, { passive: false });
    $('#v-controls').addEventListener('change', (e) => $('#v-more').classList.toggle('hidden', !e.target.checked));
    $('#v-feed').addEventListener('change', (e) => $('#visu-feed').classList.toggle('hidden', !e.target.checked));
    $('#v-rep').addEventListener('input', (e) => ($('#v-rep-val').textContent = e.target.value));
    $('#v-speed').addEventListener('input', (e) => ($('#v-speed-val').textContent = `${e.target.value}×`));
    $('#v-group').addEventListener('change', () => this.rebuild());
    $('#v-nolocal').addEventListener('change', () => this.rebuild());
    $('#v-stretch').addEventListener('click', () => (this.stretchUntil = performance.now() + 1500));
    $('#v-clear').addEventListener('click', () => { this.reset(); $('#packet-feed').innerHTML = ''; this.feedItems = 0; });
    $('#visu-full').addEventListener('click', () => {
      const el = $('#view-visu');
      if (document.fullscreenElement) document.exitFullscreen(); else el.requestFullscreen?.();
    });
  },

  reset() {
    this.nodes.clear();
    this.links.clear();
    this.packets = [];
    this.nodes.set('caddy', { id: 'caddy', type: 'caddy', label: 'Caddy', full: `Caddy · ${S.info?.home?.name || ''}`, x: 0, y: 0, vx: 0, vy: 0, last: now(), count: 0, fixed: true });
  },

  rebuild() {
    this.reset();
    const t = now() - this.opt().window;
    for (const ev of S.events) if (!this.opt().windowOn || ev.ts >= t) this.ingest(ev, false);
  },

  clientKey(ev, group) {
    if (group === 'kind') return { id: `k:${ev.kind}`, label: KIND[ev.kind].label, full: KIND[ev.kind].label };
    if (group === 'cc' || ev.kind !== 'public') {
      if (ev.kind !== 'public') return group === 'ip'
        ? { id: `c:${ev.ip}`, label: ev.ip, full: `${ev.ip} · ${KIND[ev.kind].label}` }
        : { id: `k:${ev.kind}`, label: KIND[ev.kind].label, full: KIND[ev.kind].label };
      return { id: `cc:${ev.cc || '?'}`, label: `${flag(ev.cc)} ${ev.cc || '?'}`, full: ev.country || 'Pays inconnu' };
    }
    return { id: `c:${ev.ip}`, label: `${flag(ev.cc)} ${ev.ip}`, full: ev.ip, sub: [ev.city, ev.country].filter(Boolean).join(', ') };
  },

  node(id, props, near) {
    let n = this.nodes.get(id);
    if (!n) {
      const a = Math.random() * Math.PI * 2;
      const d = props.type === 'site' ? 140 : 260;
      const base = near || { x: 0, y: 0 };
      n = { id, x: base.x + Math.cos(a) * d, y: base.y + Math.sin(a) * d, vx: 0, vy: 0, count: 0, ...props };
      this.nodes.set(id, n);
    }
    n.last = now();
    n.count++;
    return n;
  },

  link(a, b) {
    const id = `${a.id}|${b.id}`;
    let l = this.links.get(id);
    if (!l) this.links.set(id, (l = { a, b }));
    l.last = now();
  },

  ingest(ev, animate) {
    const o = this.opt();
    if (o.nolocal && ev.kind !== 'public') return;
    const caddy = this.nodes.get('caddy');
    caddy.count++;
    caddy.last = now();
    const k = this.clientKey(ev, o.group);
    const client = this.node(k.id, { type: 'client', kind: o.group === 'kind' || ev.kind !== 'public' ? ev.kind : 'public', label: k.label, full: k.full, sub: k.sub });
    this.link(client, caddy);
    const blockedReq = blocked(ev.status);
    let site = null;
    if (!blockedReq || ev.status === 403) {
      site = this.node(`s:${ev.host}`, { type: 'site', label: shortHost(ev.host), full: ev.host }, caddy);
      this.link(caddy, site);
    }
    if (animate) {
      const color = CLASSES[statusClass(ev.status)].color;
      this.packets.push({ path: blockedReq || !site ? [client, caddy] : [client, caddy, site], t: 0, color, blocked: blockedReq });
      if (this.packets.length > 400) this.packets.shift();
    }
  },

  addFeed(ev) {
    if (!$('#v-feed').checked || S.view !== 'visu') return;
    const c = CLASSES[statusClass(ev.status)];
    const where = ev.kind === 'public' ? `${flag(ev.cc)} ${esc(ev.city || ev.country || ev.cc || '')}` : esc(KIND[ev.kind].label);
    const el = document.createElement('div');
    el.className = 'rounded-lg border border-neutral-800 bg-neutral-900/70 p-3 row-new';
    el.innerHTML = `<div class="flex items-start gap-2">
      <span class="px-1.5 py-0.5 rounded text-[10px] font-semibold font-mono" style="color:${c.color};background:${c.color}22">${ev.status || '✕'}</span>
      <div class="min-w-0 flex-1"><div class="text-[13px] text-neutral-100 truncate"><span class="text-neutral-500 font-mono">${esc(ev.method)}</span> ${esc(shortHost(ev.host))}<span class="text-neutral-400">${esc(ev.path)}</span></div>
      <div class="text-[11px] text-neutral-500 mt-0.5 truncate">${esc(ev.ip)} · ${where} · ${ev.ms} ms</div></div>
      <span class="text-[11px] text-neutral-500 font-mono">${clock(ev.ts)}</span></div>`;
    const box = $('#packet-feed');
    box.prepend(el);
    while (box.children.length > 120) box.lastElementChild.remove();
  },

  toWorld(e) {
    const r = this.canvas.getBoundingClientRect();
    return {
      x: (e.clientX - r.left - r.width / 2 - this.view.x) / this.view.k,
      y: (e.clientY - r.top - r.height / 2 - this.view.y) / this.view.k,
    };
  },

  hit(p) {
    let best = null, bd = 14 / this.view.k;
    for (const n of this.nodes.values()) {
      const d = Math.hypot(n.x - p.x, n.y - p.y);
      if (d < bd + this.radius(n)) { best = n; bd = d; }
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
    // Nœuds inactifs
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
    if (o.orbit) this.angle = 0.0025;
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
    // Paquets
    const seg = 0.9 / o.speed; // secondes par segment
    for (const p of this.packets) p.t += dt / 60 / seg;
    this.packets = this.packets.filter((p) => p.t < p.path.length - 1 + (p.blocked ? 0.6 : 0.15));
  },

  draw() {
    const c = this.canvas, ctx = this.ctx;
    const dpr = window.devicePixelRatio || 1;
    const w = c.clientWidth, h = c.clientHeight;
    if (c.width !== w * dpr || c.height !== h * dpr) { c.width = w * dpr; c.height = h * dpr; }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    ctx.translate(w / 2 + this.view.x, h / 2 + this.view.y);
    ctx.scale(this.view.k, this.view.k);
    const t = now();
    // Liens
    ctx.lineWidth = 1 / this.view.k;
    for (const l of this.links.values()) {
      const fresh = Math.max(0, 1 - (t - l.last) / 30);
      ctx.strokeStyle = `rgba(161,161,170,${0.18 + fresh * 0.35})`;
      ctx.beginPath(); ctx.moveTo(l.a.x, l.a.y); ctx.lineTo(l.b.x, l.b.y); ctx.stroke();
    }
    // Paquets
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
    // Nœuds
    ctx.font = `${11}px ui-sans-serif, system-ui, sans-serif`;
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
    $('#v-nodes').textContent = this.nodes.size;
    $('#v-links').textContent = this.links.size;
  },

  loop(last) {
    const t = performance.now();
    const dt = Math.min(3, (t - last) / 16.7);
    if (S.view === 'visu') { this.step(dt); this.draw(); }
    requestAnimationFrame(() => this.loop(t));
  },

  enter() {
    if (!this.canvas) {
      this.init();
      this.rebuild();
      requestAnimationFrame(() => this.loop(performance.now()));
    }
  },

  add(ev) {
    if (!this.canvas) return;
    this.ingest(ev, S.view === 'visu');
    this.addFeed(ev);
  },
};

// ------------------------------------------------------------------ flux en direct

function onEvent(ev) {
  S.events.push(ev);
  if (S.events.length > 2000) S.events.splice(0, S.events.length - 2000);
  const l = (S.live[ev.host] ||= { total: 0, blocked: 0, errors: 0 });
  l.total++;
  if (blocked(ev.status)) l.blocked++;
  if (ev.status >= 500) l.errors++;
  feed.add(ev);
  geomap.add(ev);
  graph.add(ev);
}

function connect() {
  const es = new EventSource('/api/events');
  const dot = $('#live-dot'), txt = $('#live-text');
  es.onopen = () => { dot.className = 'w-2 h-2 rounded-full bg-emerald-500 animate-pulse'; txt.textContent = 'en direct'; };
  es.onerror = () => { dot.className = 'w-2 h-2 rounded-full bg-amber-500'; txt.textContent = 'reconnexion…'; };
  es.onmessage = (m) => { try { onEvent(JSON.parse(m.data)); } catch { /* ligne ignorée */ } };
}

views.sites = sitesView;
views.flux = feed;
views.carte = geomap;
views.visu = graph;

async function start() {
  try {
    S.info = await api('GET', '/api/info');
  } catch (e) {
    document.body.innerHTML = `<div class="p-10 text-rose-300">Serveur injoignable : ${esc(e.message)}</div>`;
    return;
  }
  $('#version').textContent = `v${S.info.version}`;
  try { S.events = (await api('GET', '/api/recent')).events; } catch { /* vide */ }
  await sitesView.load();
  show(location.hash.slice(1) || 'sites');
  connect();
  setInterval(() => feed.tick(), 2000);
  setInterval(() => { renderSide(); if (S.view === 'sites') sitesView.render(); }, 15000);
  setInterval(async () => {
    try { S.info = { ...S.info, ...(await api('GET', '/api/info')) }; } catch { /* plus tard */ }
    if (S.view === 'carte') geomap.load();
  }, 60000);
}

start();
