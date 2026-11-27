import { useState } from 'react'
import toast from 'react-hot-toast'
import { Database, Moon, RefreshCw, Server, Settings, ShieldAlert, Sun, Trash2 } from 'lucide-react'
import ConnectionStatus from '../components/ConnectionStatus'
import { ConfirmDialog } from '../components/Modal'
import { Alert, Card, KeyValueList, LoadingBlock, PageHeader } from '../components/ui'
import { useHealth } from '../hooks/useHealth'
import { useTheme } from '../hooks/useTheme'
import { API_BASE_URL, clearHistory, LONG_TIMEOUT_MS } from '../services/api'
import { formatBytes, formatDateTime } from '../utils/format'

function ThemeOption({ value, label, icon: Icon, description }) {
  const { theme, setTheme } = useTheme()
  const active = theme === value
  return (
    <label className={`flex cursor-pointer items-start gap-3 rounded-xl border p-4 transition-colors ${active ? 'border-blue-500/60 bg-blue-500/10' : 'border-line hover:bg-surface-2'}`}>
      <input type="radio" name="theme" value={value} checked={active} onChange={() => setTheme(value)} className="mt-1 h-4 w-4 accent-blue-600" />
      <Icon className="mt-0.5 h-5 w-5 text-cyan-500" aria-hidden />
      <span>
        <span className="block text-sm font-medium">{label}</span>
        <span className="block text-xs text-muted">{description}</span>
      </span>
    </label>
  )
}

export default function SettingsPage() {
  const { health, error, checking, latencyMs, checkedAt, refresh } = useHealth()
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [clearing, setClearing] = useState(false)

  async function onClear() {
    setClearing(true)
    try {
      const { deleted } = await clearHistory()
      toast.success(`Deleted ${deleted} activity record${deleted === 1 ? '' : 's'}`)
      setConfirmOpen(false)
    } catch (err) {
      toast.error(err.message)
    } finally {
      setClearing(false)
    }
  }

  return (
    <div>
      <PageHeader icon={Settings} title="Settings" description="Appearance, backend connection and server configuration." />
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Card title="Appearance" icon={Sun}>
          <fieldset className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <legend className="sr-only">Theme</legend>
            <ThemeOption value="dark" label="Dark" icon={Moon} description="Default cybersecurity theme" />
            <ThemeOption value="light" label="Light" icon={Sun} description="High-ambient-light environments" />
          </fieldset>
          <p className="mt-3 text-xs text-muted">Saved in this browser (localStorage). Charts re-colour automatically with validated palettes for each theme.</p>
        </Card>

        <Card
          title="Backend connection"
          icon={Server}
          actions={
            <button type="button" className="btn btn-secondary py-1.5 text-xs" onClick={refresh} disabled={checking}>
              <RefreshCw className={`h-3.5 w-3.5 ${checking ? 'animate-spin' : ''}`} /> Test connection
            </button>
          }
        >
          <div className="mb-3"><ConnectionStatus /></div>
          {error && (
            <Alert variant="danger" title="Cannot reach the backend" className="mb-3">
              {error.message}
              <p className="mt-1 font-mono text-xs">cd backend && uvicorn app.main:app --reload --port 8000</p>
            </Alert>
          )}
          <KeyValueList
            items={[
              { label: 'API base URL', value: API_BASE_URL, mono: true, hint: API_BASE_URL === '/api' ? 'Proxied by Vite to 127.0.0.1:8000' : 'Direct (CORS)' },
              { label: 'Latency', value: latencyMs !== null ? `${latencyMs} ms` : '—', hint: 'GET /api/health round trip' },
              { label: 'Last checked', value: checkedAt ? formatDateTime(checkedAt.toISOString()) : '—' },
              { label: 'Database', value: health?.database ?? '—' },
              { label: 'Upload timeout', value: `${LONG_TIMEOUT_MS / 60000} minutes`, hint: 'Encrypt/decrypt/benchmark requests' },
              { label: 'API documentation', value: <a className="text-blue-500 hover:underline" href="http://127.0.0.1:8000/docs" target="_blank" rel="noreferrer">Swagger UI (127.0.0.1:8000/docs)</a> },
            ]}
          />
        </Card>

        <Card title="Server configuration" icon={ShieldAlert} subtitle="Reported live by GET /api/health">
          {!health ? (
            error ? <p className="text-sm text-muted">Unavailable while the backend is offline.</p> : <LoadingBlock />
          ) : (
            <KeyValueList
              items={[
                { label: 'Application', value: `${health.app} ${health.version}` },
                { label: 'Crypto backend', value: health.crypto_backend },
                { label: 'File encryption', value: health.algorithms.symmetric },
                { label: 'Key wrapping', value: health.algorithms.key_wrap },
                { label: 'Minimum RSA size', value: `${health.algorithms.min_rsa_bits} bits` },
                { label: 'Key generation sizes', value: health.algorithms.generation_sizes.map((s) => `RSA-${s}`).join(', ') },
                { label: 'Max file size', value: formatBytes(health.limits.max_file_size) },
                { label: 'Max .svault size', value: formatBytes(health.limits.max_package_size), hint: 'Allows ~33% Base64 overhead' },
                { label: 'Max key size', value: formatBytes(health.limits.max_key_size) },
              ]}
            />
          )}
        </Card>

        <Card title="Data management" icon={Database}>
          <p className="text-sm text-fg/85">
            The activity database stores operation metadata only (type, filename, sizes, timings, status). It never stores files, keys,
            passphrases or AES keys.
          </p>
          <button type="button" className="btn btn-danger mt-4" onClick={() => setConfirmOpen(true)}>
            <Trash2 className="h-4 w-4" /> Clear activity history
          </button>
          <Alert variant="warning" title="Academic prototype: security limitations" className="mt-5">
            <ul className="list-disc space-y-1 pl-5">
              <li>Decryption sends the private key to the local backend (in memory only), not client-side.</li>
              <li>AES-GCM authenticates data but does not prove who the sender was (no digital signatures yet).</li>
              <li>No user accounts, PKI, key revocation or hardware-backed key storage.</li>
              <li>Use HTTPS for any deployment beyond localhost.</li>
            </ul>
          </Alert>
        </Card>
      </div>

      <ConfirmDialog
        open={confirmOpen}
        title="Clear all activity history?"
        message="This permanently deletes every activity record. Dashboard statistics will reset. Benchmark results are kept."
        confirmLabel="Delete all history"
        onConfirm={onClear}
        onCancel={() => setConfirmOpen(false)}
        busy={clearing}
      />
    </div>
  )
}
