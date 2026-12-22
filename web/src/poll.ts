// A round that never settles stops blocking the next one after this long.
const ROUND_TIMEOUT_MS = 60_000

// pollWhileVisible runs fn() on an interval, but only while the tab is visible —
// a backgrounded or forgotten dashboard tab stops hammering the API (the windowed
// aggregations over the cluster-wide query_log are expensive). When the tab
// becomes visible again it fetches once immediately to catch up. Returns a cleanup
// to clear the interval and listener.
//
// The caller is still responsible for the initial fetch on mount.
//
// No round starts while the previous one is pending, so a slow endpoint doesn't
// pile up requests: fn returns its promise, and the initial fetch's is passed as
// first. An effect re-run (new filter or window) is a new poll, so its own fetch
// never waits for the old one.
export function pollWhileVisible(fn: () => unknown, intervalMs: number, first?: unknown): () => void {
  // The guard is the running round's timer, so a late answer of an abandoned
  // round can tell it is no longer the current one.
  let pending: ReturnType<typeof setTimeout> | undefined
  const track = (round: unknown) => {
    if (!(round instanceof Promise)) return
    const timer = setTimeout(() => (pending = undefined), ROUND_TIMEOUT_MS)
    pending = timer
    const done = () => {
      clearTimeout(timer)
      if (pending === timer) pending = undefined
    }
    round.then(done, done)
  }
  track(first)
  const tick = () => {
    if (!document.hidden && pending === undefined) track(fn())
  }
  const id = setInterval(tick, intervalMs)
  document.addEventListener('visibilitychange', tick)
  return () => {
    clearInterval(id)
    clearTimeout(pending)
    document.removeEventListener('visibilitychange', tick)
  }
}
