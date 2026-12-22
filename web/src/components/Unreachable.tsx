import { useEffect, useState } from 'react'
import Spinner from './Spinner'
import '../styles/auth.css'

const RETRY_EVERY_MS = 3000
const RETRY_FOR_MS = 2 * 60_000

// Unreachable stands in for the app when it can't load because the control
// plane doesn't answer (a restart, a rollout, a proxy error). That doesn't end
// the session, so it retries on its own for a while instead of asking to sign in
// again. onRetry must not reject; the parent unmounts this on success.
export default function Unreachable({ onRetry }: { onRetry: () => Promise<void> }) {
  // Each round is one stretch of automatic retries; the button starts another.
  const [round, setRound] = useState(0)
  const [retrying, setRetrying] = useState(true)

  useEffect(() => {
    let stopped = false
    let timer: ReturnType<typeof setTimeout>
    const until = Date.now() + RETRY_FOR_MS
    const attempt = async () => {
      if (Date.now() >= until) return setRetrying(false)
      await onRetry()
      if (!stopped) timer = setTimeout(attempt, RETRY_EVERY_MS)
    }
    setRetrying(true)
    // The load that brought us here has just failed: wait before the first try,
    // unless the button asked for one.
    timer = setTimeout(attempt, round === 0 ? RETRY_EVERY_MS : 0)
    return () => {
      stopped = true
      clearTimeout(timer)
    }
  }, [round])

  return (
    <main className="auth-unreachable">
      <div className="auth-form">
        <div role="alert">
          <h1>Can't reach the control plane</h1>
          <p className="lede">
            It may be restarting, which doesn't sign you out: MazeDNS opens here as soon as it answers.
          </p>
        </div>
        <button type="button" className="btn primary block" onClick={() => setRound((r) => r + 1)}>
          Retry now
        </button>
        <div className="foot" role="status">
          {retrying ? <Spinner size={14} label="Retrying every few seconds…" /> : 'Automatic retries have stopped.'}
        </div>
      </div>
    </main>
  )
}
