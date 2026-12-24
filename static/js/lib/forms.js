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

/** Puts back in `next` (just read) what is being typed: what `shown` holds that
 *  `base` (read before) did not, but in the form saved. Returns the names of
 *  the entries that the save changed too: saved as typed, they would undo it */
export function keepTyped(next, base, shown, saved) {
  const clash = new Set();
  const fields = (n, b, s, names, id) => {
    for (const f of names) {
      if (s[f] === b[f]) continue;
      if (id && n[f] !== b[f] && n[f] !== s[f]) clash.add(id);
      n[f] = s[f];
    }
  };
  if (saved !== 'roles') fields(next.roles, base.roles, shown.roles, Object.keys(next.roles));
  if (saved !== 'unlimited') fields(next, base, shown, ['unlimited']);
  for (const [list, key, names] of [['access', 'snippet', ['label', 'ranges']], ['snippets', 'name', ['body']]]) {
    for (const n of next[list]) {
      const [b, s] = [base[list], shown[list]].map((l) => l.find((x) => x[key] === n[key]));
      if (b && s && saved !== `${list}:${n[key]}`) fields(n, b, s, names, n[key]);
    }
  }
  return [...clash];
}
