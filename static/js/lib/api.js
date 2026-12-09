// Calls to the server API. Changes carry x-requested-by (required by the
// server against cross-site requests).

/** To the login page, back here afterwards (the session ended) */
export function toLogin() {
  location.assign('/auth/login?next=' + encodeURIComponent(location.pathname + location.search));
}

/** Server the page works on: its agent's API is /api/s/<server>/… at the central */
let server = '';
/** The central's own data: never a server's */
const CENTRAL = ['/api/servers', '/api/tokens', '/api/mcp'];

export function setServer(name) { server = name; }

/** /api/x of the current server, as the central serves it */
export function apiUrl(url) {
  if (!server || !url.startsWith('/api/') || CENTRAL.some((p) => url === p || url.startsWith(p + '/') || url.startsWith(p + '?'))) return url;
  return '/api/s/' + encodeURIComponent(server) + url.slice(4);
}

export class ApiError extends Error {
  constructor(message, detail = '') {
    super(message);
    this.detail = detail;
  }
}

export async function api(method, url, body, signal) {
  const r = await fetch(apiUrl(url), {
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
    throw new ApiError('Session expirée ou réponse inattendue : rechargez la page', `${r.status} ${r.statusText}`);
  }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new ApiError(j.error || `${r.status} ${r.statusText}`, j.detail || '');
  return j;
}
