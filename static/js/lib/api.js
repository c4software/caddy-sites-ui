// Calls to the server API. Changes carry x-requested-by (required by the
// server against cross-site requests).

/** To the login page, back here afterwards (the session ended) */
export function toLogin() {
  location.assign('/auth/login?next=' + encodeURIComponent(location.pathname + location.search));
}

export class ApiError extends Error {
  constructor(message, detail = '') {
    super(message);
    this.detail = detail;
  }
}

export async function api(method, url, body, signal) {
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
    throw new ApiError('Session expirée ou réponse inattendue : rechargez la page', `${r.status} ${r.statusText}`);
  }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new ApiError(j.error || `${r.status} ${r.statusText}`, j.detail || '');
  return j;
}
