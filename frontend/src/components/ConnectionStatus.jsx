import { useHealth } from '../hooks/useHealth'

const STYLES = {
  online: ['bg-emerald-500', 'Backend online'],
  degraded: ['bg-amber-500', 'Backend degraded'],
  offline: ['bg-red-500', 'Backend offline'],
  checking: ['bg-slate-400 animate-pulse', 'Checking backend…'],
}

export default function ConnectionStatus({ compact = false }) {
  const { status, latencyMs } = useHealth()
  const [dot, text] = STYLES[status]
  return (
    <span className="inline-flex items-center gap-2 text-xs text-muted" role="status" aria-live="polite">
      <span className={`h-2 w-2 rounded-full ${dot}`} aria-hidden />
      <span className={compact ? 'sr-only sm:not-sr-only' : ''}>
        {text}
        {status === 'online' && latencyMs !== null ? ` · ${latencyMs} ms` : ''}
      </span>
    </span>
  )
}
