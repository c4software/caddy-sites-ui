// Forms of the settings page: made from what the server has, and kept while
// being typed when another one is saved. No state here.

/** The forms, as the server has them */
export function formsOf(st) {
  const ranges = (name) => st.snippets.find((x) => x.name === name)?.ranges;
  return {
    roles: { tls: st.roles.tls, tls_no_hsts: st.roles.tls_no_hsts, sso: st.roles.sso, public: st.roles.public, public_skip: st.roles.public_skip || '' },
    access: st.roles.access.map((a) => {
      const r = ranges(a.snippet);
      const exists = st.snippets.some((x) => x.name === a.snippet);
      return { snippet: a.snippet, label: a.label, editable: !exists || !!r, ranges: (r || []).join('\n') };
    }),
    snippets: st.snippets.map((x) => ({ ...x })),
    unlimited: (st.unlimited?.entries || []).join('\n'),
  };
}

/** The forms as shown now, on their own */
export const formsShown = ({ roles, access, snippets, unlimited }) => JSON.parse(JSON.stringify({ roles, access, snippets, unlimited }));

/** Puts back in `next` (just read) what is being typed: what `shown` holds that
 *  `base` (read before) did not. `sent`, after a save: the form saved (`id`)
 *  and the forms as they were then: typed again since, it stays too. Returns
 *  the names of the entries changed meanwhile: saved as typed, they would undo it */
export function keepTyped(next, base, shown, sent) {
  const clash = new Set();
  const fields = (id, name, n, s, of, names) => {
    const own = sent?.id === id;
    const b = of(own ? sent.forms : base);
    if (!s || !b) return;
    for (const f of names) {
      if (s[f] === b[f]) continue;
      if (!own && n[f] !== b[f] && n[f] !== s[f]) clash.add(name);
      n[f] = s[f];
    }
  };
  fields('roles', 'Formulaire', next.roles, shown.roles, (x) => x.roles, Object.keys(next.roles));
  fields('unlimited', 'Sans limite de débit', next, shown, (x) => x, ['unlimited']);
  for (const [list, key, names] of [['access', 'snippet', ['label', 'ranges']], ['snippets', 'name', ['body']]]) {
    for (const n of next[list]) {
      const of = (x) => x[list].find((e) => e[key] === n[key]);
      fields(`${list}:${n[key]}`, n[key], n, of(shown), of, names);
    }
  }
  return [...clash];
}
