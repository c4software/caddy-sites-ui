// Live data kept outside Alpine's reactivity: it changes with every request,
// and the views read it in batches (feed every 300 ms, counters every 2 s).

export const MAX_EVENTS = 2000;

export const live = {
  /** Last requests, all sites */
  events: [],
  /** Server ('' with one) → known site host → requests received since the last statistics */
  counts: new Map(),
  /** Server → hosts of its site files */
  known: new Map(),
  /** Server → wildcard addresses among them (`*.example.com`) */
  wild: new Map(),
  /** Arrival times over the last minute */
  times: [],
  /** Requests not yet shown in the feed */
  pending: [],
  /** Site counters to compute again */
  dirty: false,
  seq: 0,
};

export const nextId = () => ++live.seq;
