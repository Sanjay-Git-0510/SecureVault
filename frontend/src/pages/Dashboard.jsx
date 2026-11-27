import { Link, useNavigate } from 'react-router-dom'
import {
  Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts'
import {
  Activity, AlertTriangle, CheckCircle2, Database, FileKey2, FileLock2, Gauge, HardDrive, KeyRound,
  LayoutDashboard, RefreshCw, ShieldCheck, ShieldX, Timer, XCircle,
} from 'lucide-react'
import { useApi } from '../hooks/useApi'
import { useHealth } from '../hooks/useHealth'
import { getHistory, getStats } from '../services/api'
import {
  Alert, Card, EmptyState, LoadingBlock, OperationBadge, PageHeader, StatCard, StatusBadge,
} from '../components/ui'
import ChartCard from '../components/ChartCard'
import { axisProps, ChartTooltip, gridProps, markAnimation, SERIES } from '../components/charts'
import { formatBytes, formatCompactDateTime, formatDateTime, formatMs, formatNumber, formatShortDate } from '../utils/format'

async function loadDashboard() {
  const [stats, recent] = await Promise.all([getStats(), getHistory({ limit: 8 })])
  return { stats, recent }
}

function QuickActions() {
  const actions = [
    { to: '/encrypt', label: 'Encrypt a file', icon: FileLock2, primary: true },
    { to: '/decrypt', label: 'Decrypt a file', icon: FileKey2 },
    { to: '/keys', label: 'Generate keys', icon: KeyRound },
    { to: '/integrity', label: 'Verify integrity', icon: ShieldCheck },
  ]
  return (
    <>
      {actions.map(({ to, label, icon: Icon, primary }) => (
        <Link key={to} to={to} className={`btn ${primary ? 'btn-primary' : 'btn-secondary'}`}>
          <Icon className="h-4 w-4" aria-hidden />
          {label}
        </Link>
      ))}
    </>
  )
}

function SecurityStatus({ health, status }) {
  const items = health
    ? [
        ['File encryption', health.algorithms.symmetric, '256-bit key + 96-bit nonce, fresh per file'],
        ['Key protection', health.algorithms.key_wrap.replaceAll('-', ' '), 'RSA-OAEP with SHA-256 and MGF1-SHA-256'],
        ['Minimum RSA size', `${health.algorithms.min_rsa_bits} bits`, 'Weaker keys are rejected'],
        ['Crypto library', health.crypto_backend, 'PyCA cryptography (OpenSSL)'],
        ['Upload limit', formatBytes(health.limits.max_file_size), 'Enforced while streaming'],
        ['Key storage', 'Never stored', 'Private keys are used in memory only'],
      ]
    : []
  return (
    <Card title="Security status" icon={ShieldCheck} subtitle="Live configuration reported by the backend">
      {status === 'offline' ? (
        <Alert variant="danger" title="Backend offline">
          Security configuration is unavailable while the backend is unreachable.
        </Alert>
      ) : !health ? (
        <LoadingBlock label="Checking backend…" />
      ) : (
        <ul className="space-y-3">
          {items.map(([label, value, detail]) => (
            <li key={label} className="flex items-start gap-3">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-good" aria-label="OK" />
              <div className="min-w-0 text-sm">
                <p>
                  <span className="text-muted">{label}: </span>
                  <span className="font-medium">{value}</span>
                </p>
                <p className="text-xs text-muted">{detail}</p>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  )
}

function ActivityChart({ days }) {
  const totalFailed = days.reduce((s, d) => s + d.failed, 0)
  const legend = [
    { label: SERIES.encrypt.label, color: SERIES.encrypt.color },
    { label: SERIES.decrypt.label, color: SERIES.decrypt.color },
    { label: SERIES.integrity.label, color: SERIES.integrity.color },
  ]
  return (
    <ChartCard
      title="Operations per day"
      subtitle="Successful operations over the last 14 days (UTC)"
      icon={Activity}
      legend={legend}
      table={{
        columns: [
          { key: 'date', label: 'Date', format: formatShortDate },
          { key: 'encrypt', label: 'Encrypt', align: 'right' },
          { key: 'decrypt', label: 'Decrypt', align: 'right' },
          { key: 'integrity', label: 'Integrity', align: 'right' },
          { key: 'failed', label: 'Failed', align: 'right' },
        ],
        rows: days.map((d) => ({ ...d, id: d.date })),
      }}
    >
      <div className="h-64">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={days} margin={{ top: 4, right: 4, bottom: 0, left: -20 }} barCategoryGap="25%">
            <CartesianGrid {...gridProps} />
            <XAxis dataKey="date" tickFormatter={formatShortDate} {...axisProps} interval="preserveStartEnd" minTickGap={16} />
            <YAxis allowDecimals={false} {...axisProps} />
            <Tooltip
              cursor={{ fill: 'var(--grid)' }}
              content={
                <ChartTooltip
                  labelFormatter={(label, payload) => {
                    const failed = payload?.[0]?.payload?.failed ?? 0
                    return `${formatShortDate(label)}${failed ? ` · ${failed} failed` : ''}`
                  }}
                />
              }
            />
            <Bar {...markAnimation} dataKey="encrypt" name="Encrypt" stackId="ops" fill={SERIES.encrypt.color} stroke="var(--surface)" strokeWidth={2} />
            <Bar {...markAnimation} dataKey="decrypt" name="Decrypt" stackId="ops" fill={SERIES.decrypt.color} stroke="var(--surface)" strokeWidth={2} />
            <Bar {...markAnimation} dataKey="integrity" name="Integrity check" stackId="ops" fill={SERIES.integrity.color} stroke="var(--surface)" strokeWidth={2} radius={[4, 4, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <p className="mt-3 flex items-center gap-1.5 text-xs text-muted">
        {totalFailed ? (
          <>
            <AlertTriangle className="h-3.5 w-3.5 text-critical" aria-hidden />
            {totalFailed} failed operation{totalFailed === 1 ? '' : 's'} in this period (not stacked above; see the table view or history).
          </>
        ) : (
          <>
            <CheckCircle2 className="h-3.5 w-3.5 text-good" aria-hidden />
            No failed operations in this period.
          </>
        )}
      </p>
    </ChartCard>
  )
}

function SizeChart({ buckets }) {
  const hasData = buckets.some((b) => b.count > 0)
  return (
    <ChartCard
      title="Encrypted file sizes"
      subtitle="Distribution of successfully encrypted files"
      icon={HardDrive}
      table={{
        columns: [
          { key: 'bucket', label: 'Size range' },
          { key: 'count', label: 'Files', align: 'right' },
        ],
        rows: buckets.map((b) => ({ ...b, id: b.bucket })),
      }}
    >
      {hasData ? (
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={buckets} layout="vertical" margin={{ top: 4, right: 16, bottom: 0, left: 8 }}>
              <CartesianGrid {...gridProps} vertical horizontal={false} />
              <XAxis type="number" allowDecimals={false} {...axisProps} />
              <YAxis type="category" dataKey="bucket" width={96} {...axisProps} />
              <Tooltip cursor={{ fill: 'var(--grid)' }} content={<ChartTooltip />} />
              <Bar {...markAnimation} dataKey="count" name="Files" fill={SERIES.encrypt.color} radius={[0, 4, 4, 0]} barSize={18} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      ) : (
        <EmptyState icon={HardDrive} title="No encrypted files yet" description="File-size statistics appear after your first encryption." />
      )}
    </ChartCard>
  )
}

function RecentActivity({ items }) {
  const navigate = useNavigate()
  return (
    <Card
      title="Recent activity"
      icon={Activity}
      actions={
        <Link to="/history" className="text-sm font-medium text-blue-500 hover:underline">
          View all
        </Link>
      }
      bodyClassName="p-0"
    >
      {items.length === 0 ? (
        <EmptyState icon={Activity} title="No activity recorded" description="Operations appear here as soon as you encrypt, decrypt or verify a file." />
      ) : (
        <div className="relative overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-line text-xs uppercase tracking-wide text-muted">
                <th className="px-5 py-2.5 font-medium">Operation</th>
                <th className="px-3 py-2.5 font-medium">File</th>
                <th className="hidden px-3 py-2.5 text-right font-medium sm:table-cell">Size</th>
                <th className="hidden whitespace-nowrap px-3 py-2.5 text-right font-medium md:table-cell">Crypto time</th>
                <th className="px-3 py-2.5 font-medium">Status</th>
                <th className="hidden px-5 py-2.5 font-medium 2xl:table-cell">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {items.map((a) => (
                <tr
                  key={a.id}
                  className="cursor-pointer hover:bg-surface-2/60"
                  onClick={() => navigate(`/history?op=${a.id}`)}
                >
                  <td className="whitespace-nowrap px-5 py-2.5"><OperationBadge type={a.operation_type} /></td>
                  <td className="max-w-48 truncate px-3 py-2.5" title={a.filename || ''}>{a.filename || '—'}</td>
                  <td className="hidden whitespace-nowrap px-3 py-2.5 text-right tabular-nums sm:table-cell">{formatBytes(a.file_size)}</td>
                  <td className="hidden whitespace-nowrap px-3 py-2.5 text-right tabular-nums md:table-cell">{formatMs(a.duration_ms)}</td>
                  <td className="px-3 py-2.5"><StatusBadge status={a.status} /></td>
                  <td className="hidden whitespace-nowrap px-5 py-2.5 text-muted 2xl:table-cell" title={formatDateTime(a.created_at)}>{formatCompactDateTime(a.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}

export default function Dashboard() {
  const { data, error, loading, reload } = useApi(loadDashboard, [])
  const { health, status } = useHealth()
  const stats = data?.stats

  return (
    <div>
      <PageHeader
        icon={LayoutDashboard}
        title="Dashboard"
        description="Live statistics from the SecureVault activity database."
        actions={
          <>
            <QuickActions />
            <button type="button" className="btn btn-ghost" onClick={reload} aria-label="Refresh dashboard">
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </>
        }
      />

      {error && (
        <Alert variant="danger" title="Could not load statistics" className="mb-6">
          {error.message}
        </Alert>
      )}
      {loading && !data && <LoadingBlock label="Loading statistics…" />}

      {stats && (
        <div className="space-y-6">
          {stats.total_operations === 0 && (
            <Alert variant="info" title="Welcome to SecureVault">
              No operations are recorded yet. Generate an RSA key pair, then encrypt a file for that public key.
              Every operation you perform appears here.
            </Alert>
          )}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard label="Files encrypted" value={formatNumber(stats.total_encrypted)} icon={FileLock2} accent="blue"
              hint={stats.failed_encryptions ? `${stats.failed_encryptions} failed attempt(s)` : 'Successful encryptions'} />
            <StatCard label="Files decrypted" value={formatNumber(stats.total_decrypted)} icon={FileKey2} accent="cyan"
              hint={stats.failed_decryptions ? `${stats.failed_decryptions} rejected` : 'Authenticated decryptions'} />
            <StatCard label="Successful operations" value={formatNumber(stats.successful_operations)} icon={CheckCircle2} accent="green"
              hint={`${formatNumber(stats.total_operations)} operations in total`} />
            <StatCard label="Failed operations" value={formatNumber(stats.failed_operations)} icon={XCircle} accent="red"
              hint="Wrong keys, tampering, invalid input" />
            <StatCard label="Integrity checks" value={`${stats.integrity_passed} ✓ / ${stats.integrity_failed} ✗`} icon={stats.integrity_failed ? ShieldX : ShieldCheck} accent="violet"
              hint="Passed / failed AES-GCM authentication" />
            <StatCard label="Data encrypted" value={formatBytes(stats.total_bytes_encrypted)} icon={Database} accent="blue"
              hint={`${formatBytes(stats.total_bytes_decrypted)} decrypted`} />
            <StatCard label="Avg. encryption time" value={formatMs(stats.avg_encrypt_ms)} icon={Timer} accent="cyan"
              hint="Crypto time only, no network" />
            <StatCard label="Avg. decryption time" value={formatMs(stats.avg_decrypt_ms)} icon={Gauge} accent="violet"
              hint="Crypto time only, no network" />
          </div>

          <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
            <div className="xl:col-span-2">
              <ActivityChart days={stats.activity_by_day} />
            </div>
            <SecurityStatus health={health} status={status} />
          </div>

          <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
            <div className="xl:col-span-2">
              <RecentActivity items={data.recent.items} />
            </div>
            <SizeChart buckets={stats.size_buckets} />
          </div>
        </div>
      )}
    </div>
  )
}
