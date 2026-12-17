// Attempts further and further apart, for what is down or refused: a page left
// open where the server does not answer must not call it every few seconds.

const FIRST = 3000;
const MAX = 60000;

/** Runs `attempt(signal)` later: 3 s, 6 s, 12 s… then every minute. One wait or
 *  one attempt at a time; an attempt that throws is followed by the next one. */
export function retrier(attempt) {
  let delay = FIRST;
  let timer = 0;
  /** The attempt under way (AbortController) */
  let running = null;
  const later = () => {
    clearTimeout(timer);
    timer = setTimeout(run, delay);
    delay = Math.min(delay * 2, MAX);
  };
  const run = async () => {
    timer = 0;
    const own = (running = new AbortController());
    let failed = false;
    try {
      await attempt(own.signal);
    } catch {
      failed = true;
    }
    // Given up for a newer one: that one goes on
    if (running !== own) return;
    running = null;
    if (failed) later();
  };
  return {
    later,
    /** What was down works again: the next wait is short */
    reset() { delay = FIRST; },
    /** Without waiting any longer, nor for an attempt without answer
     *  (nothing to do when none waits or runs) */
    now() {
      if (!timer && !running) return;
      clearTimeout(timer);
      running?.abort();
      delay = FIRST;
      run();
    },
  };
}
