// Login page: the form for AUTH_USER, a link to the provider for OIDC, and
// the error or the logout the server sent back here. Errors come as codes:
// the words are here, nothing from the address is shown.
const q = new URLSearchParams(location.search);
const $ = (id) => document.getElementById(id);

const ERRORS = {
  password: 'Utilisateur ou mot de passe incorrect.',
  throttled: 'Trop d’essais : attendez une minute.',
  provider: 'Le fournisseur d’identité ne répond pas comme prévu. Réessayez, ou voyez le journal du serveur.',
  refused: 'Le fournisseur d’identité a refusé la connexion.',
  denied: 'Ce compte n’a pas accès à cette interface.',
  expired: 'La connexion a expiré ou a été commencée ailleurs : recommencez.',
  token: 'Réponse du fournisseur d’identité invalide.',
};

/** A page of this site, else the home page */
function local(next) {
  try {
    const u = new URL(next || '/', location.origin);
    const page = u.origin === location.origin && !u.pathname.startsWith('//') && !u.pathname.startsWith('/auth/');
    return page ? u.pathname + u.search + u.hash : '/';
  } catch {
    return '/';
  }
}

const next = local(q.get('next'));
const code = q.get('error');
if (code) {
  $('error').textContent = ERRORS[code] || 'Connexion impossible.';
  $('error').hidden = false;
}
if (q.has('out')) $('out').hidden = false;

fetch('/auth/info', { cache: 'no-store' })
  .then((r) => r.json())
  .then((m) => {
    if (m.user || m.mode === 'off') return location.replace(next);
    if (m.mode === 'password') {
      const f = $('password');
      f.elements.next.value = next;
      f.hidden = false;
      f.elements.user.focus();
    } else {
      $('oidc').href = '/auth/login?next=' + encodeURIComponent(next);
      $('oidc').hidden = false;
    }
  })
  .catch(() => {
    $('error').textContent = 'Serveur injoignable.';
    $('error').hidden = false;
  });
