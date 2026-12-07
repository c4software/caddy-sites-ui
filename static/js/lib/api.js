// Calls to the server API. Changes carry x-requested-by (required by the
// server against cross-site requests).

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
  // Expired login session: a redirection or an HTML page instead of JSON
  if (r.type === 'opaqueredirect' || !(r.headers.get('content-type') || '').includes('application/json')) {
    throw new ApiError('Session expirée ou réponse inattendue : rechargez la page', `${r.status} ${r.statusText}`);
  }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new ApiError(j.error || `${r.status} ${r.statusText}`, j.detail || '');
  return j;
}
