// Alpine.js helpers: x-include for HTML fragments, and composition of the
// page state from one part per domain.

const fragments = new Map();

/** Fetches a fragment of this page once (only views of this server) */
function fragment(url) {
  if (!/^\/views\/[a-z0-9_/-]+\.html$/.test(url) || url.includes('//')) {
    return Promise.reject(new Error(`x-include : chemin refusé ${url}`));
  }
  if (!fragments.has(url)) {
    const p = fetch(url, { redirect: 'manual' }).then((r) => {
      // Expired login session: a redirection or another page, not our fragment
      if (!r.ok || !(r.headers.get('content-type') || '').startsWith('text/html')) throw new Error(`x-include : ${url} ${r.status}`);
      return r.text();
    });
    // A failure is not kept: the next include tries again
    p.catch(() => fragments.delete(url));
    fragments.set(url, p);
  }
  return fragments.get(url);
}

/** Loads fragments ahead, so that includes in lists show at once */
export const preload = (urls) => Promise.allSettled(urls.map(fragment));

/**
 * x-include="/views/parts/x.html": puts the fragment inside the element and
 * starts Alpine on it, with the data of the place it is included in.
 */
export function includeDirective(Alpine) {
  Alpine.directive('include', (el, { expression }) => {
    fragment(expression.trim())
      .then((html) => {
        if (!el.isConnected) return;
        const tpl = document.createElement('template');
        tpl.innerHTML = html;
        const nodes = [...tpl.content.childNodes];
        // Inserted without Alpine's observer, then started once
        Alpine.mutateDom(() => el.replaceChildren(...nodes));
        for (const n of nodes) if (n.nodeType === 1) Alpine.initTree(n);
      })
      .catch((e) => console.error(e));
  });
}

/**
 * One object from several parts, keeping getters as getters (a plain spread
 * would evaluate them once).
 */
export function compose(...parts) {
  const out = {};
  for (const p of parts) {
    // Two parts with the same name: the second would silently replace the first
    for (const k of Object.keys(p)) if (k in out) throw new Error(`compose : ${k} défini deux fois`);
    Object.defineProperties(out, Object.getOwnPropertyDescriptors(p));
  }
  return out;
}

/**
 * x-mount="name": hands the element to a non-reactive drawing (map, graph)
 * once the page is ready, and unmounts it when the element leaves the page.
 */
export function mountDirective(Alpine, drawings) {
  Alpine.directive('mount', (el, { expression }, { cleanup }) => {
    const drawing = drawings[expression.trim()];
    if (!drawing) return console.error(`x-mount : inconnu ${expression}`);
    let alive = true;
    cleanup(() => {
      alive = false;
      drawing.unmount();
    });
    // Once the page is ready and laid out (the view may have just been shown).
    // The promise itself: evaluate() hands a promise's value on later and returns undefined
    Promise.resolve(Alpine.$data(el).ready)
      .then(
        () => new Promise((r) => Alpine.nextTick(() => requestAnimationFrame(r)))
          .then(() => alive && el.isConnected && drawing.mount(el))
          .catch((e) => console.error(`x-mount : ${expression}`, e)),
        () => { /* page not started: error already shown */ },
      );
  });
}
