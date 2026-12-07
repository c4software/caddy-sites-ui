// Live data kept outside Alpine's reactivity: it changes with every request,
// and the views read it in batches (feed every 300 ms, counters every 2 s).

export const MAX_EVENTS = 2000;

export const live = {
  /** Last requests, all sites */
  events: [],
  /** Known site host → requests received since the last statistics */
  counts: new Map(),
  /** Hosts of the site files */
  known: new Set(),
  /** Wildcard addresses among them (`*.example.com`) */
  wild: [],
  /** Arrival times over the last minute */
  times: [],
  /** Requests not yet shown in the feed */
  pending: [],
  /** Site counters to compute again */
  dirty: false,
  seq: 0,
};

export const nextId = () => ++live.seq;
