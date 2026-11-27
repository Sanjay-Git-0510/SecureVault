import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { getHealth } from '../services/api'

const POLL_MS = 30_000
const HealthContext = createContext(null)

// Used until /api/health answers, so limits are never left undefined.
export const DEFAULT_LIMITS = {
  max_file_size: 25 * 1024 * 1024,
  max_package_size: 35_018_072,
  max_key_size: 16 * 1024,
}

export function HealthProvider({ children, pollMs = POLL_MS }) {
  const [health, setHealth] = useState(null)
  const [error, setError] = useState(null)
  const [checking, setChecking] = useState(true)
  const [latencyMs, setLatencyMs] = useState(null)
  const [checkedAt, setCheckedAt] = useState(null)
  const mounted = useRef(true)

  const refresh = useCallback(async () => {
    setChecking(true)
    const started = performance.now()
    try {
      const data = await getHealth()
      if (!mounted.current) return
      setHealth(data)
      setError(null)
      setLatencyMs(Math.round(performance.now() - started))
    } catch (err) {
      if (!mounted.current) return
      setError(err)
      setLatencyMs(null)
    } finally {
      if (mounted.current) {
        setChecking(false)
        setCheckedAt(new Date())
      }
    }
  }, [])

  useEffect(() => {
    mounted.current = true
    refresh()
    const id = pollMs ? setInterval(refresh, pollMs) : null
    return () => {
      mounted.current = false
      if (id) clearInterval(id)
    }
  }, [refresh, pollMs])

  const value = useMemo(() => {
    const status = error ? 'offline' : health ? (health.status === 'ok' ? 'online' : 'degraded') : 'checking'
    return {
      health,
      error,
      checking,
      latencyMs,
      checkedAt,
      status,
      limits: health?.limits ?? DEFAULT_LIMITS,
      refresh,
    }
  }, [health, error, checking, latencyMs, checkedAt, refresh])

  return <HealthContext.Provider value={value}>{children}</HealthContext.Provider>
}

export function useHealth() {
  const ctx = useContext(HealthContext)
  if (!ctx) throw new Error('useHealth must be used inside <HealthProvider>')
  return ctx
}
