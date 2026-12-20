// « All servers »: the answers of each server's API put together, as if
// from one. Each takes apiAll's results ([{ server, ok, data | error }]).

const answered = (results) => results.filter((r) => r.ok && r.data);
const sum = (list, f) => list.reduce((a, x) => a + (f(x) || 0), 0);
const addInto = (into, add) => add.forEach((v, i) => (into[i] = (into[i] || 0) + (v || 0)));

/** /api/overview of every server. Percentiles do not add up: those of the
 *  busiest server are shown. Hourly series end on the same hour: put
 *  together from their end. */
export function mergeOverview(results) {
  const ok = answered(results);
  if (!ok.length) return null;
  const ds = ok.map((r) => r.data);
  const busiest = ds.reduce((a, b) => (b.current.total > a.current.total ? b : a));
  const len = Math.max(...ds.map((d) => d.current.hours.length));
  const hours = Array.from({ length: len }, () => [0, 0, 0, 0, 0]);
  for (const d of ds) {
    const off = len - d.current.hours.length;
    d.current.hours.forEach((h, i) => addInto(hours[off + i], h));
  }
  const classes = [0, 0, 0, 0, 0];
  const prevClasses = [0, 0, 0, 0, 0];
  ds.forEach((d) => { addInto(classes, d.current.classes); addInto(prevClasses, d.previous.classes); });
  const countries = new Map();
  for (const d of ds) for (const c of d.countries || []) countries.set(c.cc, (countries.get(c.cc) || 0) + c.count);
  const certs = ds.map((d) => d.certs).filter(Boolean);
  const states = {};
  for (const c of certs) for (const [k, v] of Object.entries(c.states || {})) states[k] = (states[k] || 0) + v;
  const soonest = certs.map((c) => c.soonest).filter(Boolean).sort((a, b) => a.not_after - b.not_after)[0] || null;
  const tag = (server, list) => (list || []).map((x) => ({ ...x, server }));
  return {
    hours: busiest.hours,
    max_hours: Math.min(...ds.map((d) => d.max_hours || 0)),
    previous_complete: ds.every((d) => d.previous_complete),
    current: {
      ...busiest.current,
      total: sum(ds, (d) => d.current.total),
      bytes: sum(ds, (d) => d.current.bytes),
      classes,
      hours,
      start: (Math.floor(Date.now() / 3600000) - (len - 1)) * 3600,
    },
    previous: { total: sum(ds, (d) => d.previous.total), bytes: sum(ds, (d) => d.previous.bytes), classes: prevClasses, p50: busiest.previous.p50 },
    countries: [...countries].map(([cc, count]) => ({ cc, count })).sort((a, b) => b.count - a.count).slice(0, 6),
    sites: {
      enabled: sum(ds, (d) => d.sites.enabled),
      disabled: sum(ds, (d) => d.sites.disabled),
      top: ok.flatMap((r) => tag(r.server, r.data.sites.top)).sort((a, b) => b.total - a.total).slice(0, 8),
    },
    targets: { checked: sum(ds, (d) => d.targets.checked), down: ok.flatMap((r) => tag(r.server, r.data.targets.down)) },
    certs: certs.length ? { readable: certs.some((c) => c.readable), states, soonest, missing: sum(certs, (c) => c.missing), failing: ok.flatMap((r) => tag(r.server, r.data.certs && r.data.certs.failing)) } : null,
    blocks: { count: sum(ds, (d) => d.blocks.count), ready: ds.every((d) => d.blocks.ready) },
    servers: results.map((r) => ({
      server: r.server,
      ok: r.ok,
      error: r.error || '',
      total: r.ok ? r.data.current.total : 0,
      errors: r.ok ? r.data.current.classes[4] : 0,
      down: r.ok ? r.data.targets.down.length : 0,
    })),
  };
}

/** /api/certs of every server: each certificate with its server */
export function mergeCerts(results) {
  const ok = answered(results);
  return {
    readable: ok.some((r) => r.data.readable),
    dir: ok.map((r) => r.data.dir).filter(Boolean)[0] || '',
    certs: ok.flatMap((r) => (r.data.certs || []).map((c) => ({ ...c, server: r.server }))),
    // A server without Caddy's data directory has every host "missing": only its failures
    missing: ok.flatMap((r) => (r.data.missing || []).filter((m) => r.data.readable || m.failure).map((m) => ({ ...m, server: r.server }))),
    failed: results.filter((r) => !r.ok),
    // Caddy's log unread on a server: said once, with its name
    log: ok.map((r) => ({ ...(r.data.log || { watched: false, error: '' }), server: r.server })).find((l) => !l.watched && l.error) || { watched: true, error: '' },
  };
}

/** /api/ips of every server: an address seen by several, counted once */
export function mergeIps(results) {
  const by = new Map();
  for (const r of answered(results)) {
    for (const s of r.data.ips || []) {
      const o = by.get(s.ip);
      if (!o) {
        by.set(s.ip, { ...s, servers: [r.server], hosts: [...(s.hosts || [])], status: { ...(s.status || {}) } });
        continue;
      }
      o.servers.push(r.server);
      o.count += s.count;
      o.first = Math.min(o.first, s.first);
      o.last = Math.max(o.last, s.last);
      for (const [k, v] of Object.entries(s.status || {})) o.status[k] = (o.status[k] || 0) + v;
      const hosts = new Map(o.hosts);
      for (const [h, n] of s.hosts || []) hosts.set(h, (hosts.get(h) || 0) + n);
      // All of them: the live map's site filter reads them
      o.hosts = [...hosts].sort((a, b) => b[1] - a[1]);
    }
  }
  const failed = results.filter((r) => !r.ok).map((r) => ({ server: r.server, error: r.error }));
  if (failed.length === results.length) throw new Error(failed.map((f) => `${f.server} : ${f.error}`).join(' · ') || 'Aucun serveur ne répond');
  return { ips: [...by.values()], total: by.size, failed };
}

/** /api/search of every server: the most recent requests of all, each with its server */
export function mergeSearch(results, limit) {
  const ok = answered(results);
  const failed = results.filter((r) => !r.ok).map((r) => ({ server: r.server, error: r.error }));
  if (!ok.length) throw new Error(failed.map((f) => `${f.server} : ${f.error}`).join(' · ') || 'Aucun serveur ne répond');
  const events = ok.flatMap((r) => r.data.events.map((e) => ({ ...e, server: r.server }))).sort((a, b) => b.ts - a.ts).slice(0, limit);
  return {
    events,
    total: sum(ok, (r) => r.data.total),
    ms: Math.max(...ok.map((r) => r.data.ms || 0)),
    partial: ok.some((r) => r.data.partial),
    failed,
  };
}
