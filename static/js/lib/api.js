// Calls to the server API. Changes carry x-requested-by (required by the
// server against cross-site requests).

/** To the login page, back here afterwards (the session ended) */
export function toLogin() {
  location.assign('/auth/login?next=' + encodeURIComponent(location.pathname + location.search));
}

/** Server the page works on: its agent's API is /api/s/<server>/… at the central */
let server = '';
/** « All servers »: reads go to each one (apiAll), nothing is changed */
export const ALL = '*';
/** The central's own data: never a server's */
const CENTRAL = ['/api/servers', '/api/tokens', '/api/mcp', '/api/backup', '/api/alerts'];
const central = (url) => !url.startsWith('/api/') || CENTRAL.some((p) => url === p || url.startsWith(p + '/') || url.startsWith(p + '?'));

export function setServer(name) { server = name; }

/** /api/x of the current server, as the central serves it (all servers:
 *  their merged live stream, and the status of all) */
export function apiUrl(url) {
  if (!server || central(url)) return url;
  if (server === ALL) return url === '/api/events' ? '/api/all/events' : url;
  return '/api/s/' + encodeURIComponent(server) + url.slice(4);
}

/** The same read from each server, at once: [{ server, ok, data | error }],
 *  in the order given; a server that does not answer in 20 s is given up,
 *  and all of them when `signal` aborts (a newer search) */
export async function apiAll(url, names, { signal } = {}) {
  const limit = () => (signal ? AbortSignal.any([AbortSignal.timeout(20000), signal]) : AbortSignal.timeout(20000));
  const one = (name) => request('GET', '/api/s/' + encodeURIComponent(name) + url.slice(4), undefined, limit());
  const all = await Promise.allSettled(names.map(one));
  return all.map((r, i) => (r.status === 'fulfilled' ? { server: names[i], ok: true, data: r.value } : { server: names[i], ok: false, error: (r.reason && r.reason.message) || String(r.reason) }));
}

export class ApiError extends Error {
  /** `section`: the part of the form a refusal is about (site, access, paths, options);
   *  `code`: what the page acts on (remote_not_empty, restoring, agent_outdated), with `data`;
   *  `status`: the HTTP status, when there was an answer */
  constructor(message, detail = '', section = '', code = '', data = null, status = 0) {
    super(message);
    this.detail = detail;
    this.section = section;
    this.code = code;
    this.data = data;
    this.status = status;
  }
}

export async function api(method, url, body, signal) {
  // All servers: a change, or a read meant for one server, must say which
  if (server === ALL && !central(url) && url !== '/api/status' && url !== '/api/events') {
    throw new ApiError('Choisissez d’abord un serveur', url);
  }
  return request(method, apiUrl(url), body, signal);
}

async function request(method, url, body, signal) {
  const r = await fetch(url, {
    method,
    signal,
    redirect: 'manual',
    headers: { 'content-type': 'application/json', 'x-requested-by': 'caddy-sites-ui' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  // Session of this server's login ended
  if (r.status === 401) {
    toLogin();
    throw new ApiError('Session terminée : reconnexion…');
  }
  // Expired login session in front of it: a redirection or an HTML page instead of JSON
  if (r.type === 'opaqueredirect' || !(r.headers.get('content-type') || '').includes('application/json')) {
    throw new ApiError('Session expirée ou réponse inattendue : rechargez la page', `${r.status} ${r.statusText}`, '', '', null, r.status);
  }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new ApiError(j.error || `${r.status} ${r.statusText}`, j.detail || '', j.section || '', j.code || '', j.data || null, r.status);
  return j;
}
