import { useEffect, useMemo, useState } from 'react'
import toast from 'react-hot-toast'
import {
  Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis,
} from 'recharts'
import { BarChart3, Cpu, Gauge, Info, PlayCircle, RefreshCw, Timer, Zap } from 'lucide-react'
import ChartCard from '../components/ChartCard'
import { axisProps, ChartTooltip, formatMibTick, gridProps, markAnimation, SERIES } from '../components/charts'
import { Alert, Card, EmptyState, LoadingBlock, PageHeader, Spinner, StatCard } from '../components/ui'
import { useApi } from '../hooks/useApi'
import { getBenchmarks, getPerformance, runBenchmark } from '../services/api'
import { formatBytes, formatDateTime, formatMs, formatThroughput, MIB } from '../utils/format'

const BENCH_SIZES = [1, 5, 10, 20]

// Marker: 9px circle with a 2px surface ring so overlapping points stay distinct.
function RingDot({ cx, cy, fill }) {
  if (cx === undefined || cy === undefined) return null
  return <circle cx={cx} cy={cy} r={4.5} fill={fill} stroke="var(--surface)" strokeWidth={2} />
}

const METRICS = {
  duration_ms: { label: 'Crypto time (duration_ms)', short: 'Crypto time' },
  total_ms: { label: 'Server total (total_ms)', short: 'Server total' },
}

function UserOperationsChart({ perf }) {
  const [metric, setMetric] = useState('duration_ms')
  const toPoints = (points) =>
    points
      .filter((p) => p[metric] !== null && p[metric] !== undefined)
      .map((p) => ({ x: p.file_size / MIB, y: p[metric], size: p.file_size, id: p.operation_id }))
  const enc = toPoints(perf.encrypt_points)
  const dec = toPoints(perf.decrypt_points)
  const rows = [
    ...perf.encrypt_points.map((p) => ({ ...p, op: 'Encrypt', id: p.operation_id })),
    ...perf.decrypt_points.map((p) => ({ ...p, op: 'Decrypt', id: p.operation_id })),
  ].sort((a, b) => a.file_size - b.file_size)

  return (
    <ChartCard
      title="Time vs file size: your operations"
      subtitle="Every successful encryption and decryption you have performed"
      icon={Timer}
      legend={[
        { label: 'Encrypt', color: SERIES.encrypt.color },
        { label: 'Decrypt', color: SERIES.decrypt.color },
      ]}
      actions={
        <select className="input w-auto py-1 text-xs" value={metric} onChange={(e) => setMetric(e.target.value)} aria-label="Timing metric">
          {Object.entries(METRICS).map(([k, v]) => (
            <option key={k} value={k}>{v.label}</option>
          ))}
        </select>
      }
      table={{
        columns: [
          { key: 'op', label: 'Operation' },
          { key: 'file_size', label: 'File size', align: 'right', format: (v) => formatBytes(v) },
          { key: 'duration_ms', label: 'Crypto time', align: 'right', format: formatMs },
          { key: 'total_ms', label: 'Server total', align: 'right', format: formatMs },
          { key: 'throughput_mib_s', label: 'Throughput', align: 'right', format: formatThroughput },
        ],
        rows,
      }}
    >
      {enc.length + dec.length === 0 ? (
        <EmptyState icon={Timer} title="No operations measured yet" description="Encrypt and decrypt some files, or run the benchmark below." />
      ) : (
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <ScatterChart margin={{ top: 8, right: 12, bottom: 8, left: 0 }}>
              <CartesianGrid {...gridProps} />
              <XAxis type="number" dataKey="x" name="File size" unit=" MiB" {...axisProps} tickFormatter={formatMibTick} />
              <YAxis type="number" dataKey="y" name={METRICS[metric].short} unit=" ms" {...axisProps} width={72} />
              <ZAxis range={[64, 64]} />
              <Tooltip
                cursor={{ strokeDasharray: '3 3', stroke: 'var(--muted)' }}
                content={({ active, payload }) => {
                  if (!active || !payload?.length) return null
                  const p = payload[0].payload
                  return (
                    <div className="rounded-lg border border-line bg-surface px-3 py-2 text-xs shadow-lg">
                      <p className="font-medium">{payload[0].name || ''}</p>
                      <p className="text-muted">File size: <span className="text-fg">{formatBytes(p.size)}</span></p>
                      <p className="text-muted">{METRICS[metric].short}: <span className="text-fg">{formatMs(p.y)}</span></p>
                    </div>
                  )
                }}
              />
              <Scatter {...markAnimation} name="Encrypt" data={enc} fill={SERIES.encrypt.color} shape={RingDot} />
              <Scatter {...markAnimation} name="Decrypt" data={dec} fill={SERIES.decrypt.color} shape={RingDot} />
            </ScatterChart>
          </ResponsiveContainer>
        </div>
      )}
    </ChartCard>
  )
}

function BenchmarkPanel({ benchmarks, reload }) {
  const runs = benchmarks?.runs ?? []
  const [sizes, setSizes] = useState(BENCH_SIZES)
  const [iterations, setIterations] = useState(3)
  const [running, setRunning] = useState(false)
  const [selectedId, setSelectedId] = useState(null)

  useEffect(() => {
    if (runs.length && !runs.some((r) => r.run_id === selectedId)) setSelectedId(runs[0].run_id)
  }, [runs, selectedId])

  const run = runs.find((r) => r.run_id === selectedId)

  async function onRun() {
    setRunning(true)
    try {
      const result = await runBenchmark({ sizesMb: sizes, iterations })
      toast.success(`Benchmark finished (${result.results.length} sizes × ${iterations} iterations)`)
      setSelectedId(result.run_id)
      await reload()
    } catch (err) {
      toast.error(err.message)
    } finally {
      setRunning(false)
    }
  }

  const rows = useMemo(
    () => (run?.results ?? []).map((r) => ({ ...r, id: r.file_size, sizeLabel: formatBytes(r.file_size, 0) })),
    [run],
  )
  const avgRsaWrap = rows.length ? rows.reduce((s, r) => s + r.rsa_wrap_ms, 0) / rows.length : null
  const avgRsaUnwrap = rows.length ? rows.reduce((s, r) => s + r.rsa_unwrap_ms, 0) / rows.length : null

  const benchTable = {
    columns: [
      { key: 'sizeLabel', label: 'Size' },
      { key: 'aes_encrypt_ms', label: 'AES enc', align: 'right', format: formatMs },
      { key: 'aes_decrypt_ms', label: 'AES dec', align: 'right', format: formatMs },
      { key: 'rsa_wrap_ms', label: 'RSA wrap', align: 'right', format: formatMs },
      { key: 'rsa_unwrap_ms', label: 'RSA unwrap', align: 'right', format: formatMs },
      { key: 'total_encrypt_ms', label: 'Total enc', align: 'right', format: formatMs },
      { key: 'total_decrypt_ms', label: 'Total dec', align: 'right', format: formatMs },
      { key: 'aes_encrypt_throughput_mib_s', label: 'AES enc MiB/s', align: 'right', format: formatThroughput },
      { key: 'package_size', label: 'Package', align: 'right', format: (v) => formatBytes(v) },
    ],
    rows,
  }

  return (
    <div className="space-y-6">
      <Card title="Benchmark experiment" icon={Cpu} subtitle="Real in-memory measurements on the backend: random data, a fresh RSA-2048 key pair, median of N iterations">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-end">
          <fieldset>
            <legend className="label">File sizes</legend>
            <div className="flex flex-wrap gap-2">
              {BENCH_SIZES.map((s) => {
                const checked = sizes.includes(s)
                return (
                  <label key={s} className={`flex cursor-pointer items-center gap-2 rounded-xl border px-3 py-2 text-sm ${checked ? 'border-blue-500/50 bg-blue-500/10' : 'border-line'}`}>
                    <input
                      type="checkbox"
                      className="h-4 w-4 accent-blue-600"
                      checked={checked}
                      disabled={running}
                      onChange={() => setSizes((cur) => (checked ? cur.filter((x) => x !== s) : [...cur, s].sort((a, b) => a - b)))}
                    />
                    {s} MB
                  </label>
                )
              })}
            </div>
          </fieldset>
          <div>
            <label htmlFor="iterations" className="label">Iterations</label>
            <select id="iterations" className="input w-28" value={iterations} onChange={(e) => setIterations(Number(e.target.value))} disabled={running}>
              {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </div>
          <button type="button" className="btn btn-primary" onClick={onRun} disabled={running || sizes.length === 0}>
            {running ? <Spinner label="Running benchmark…" /> : (<><PlayCircle className="h-4 w-4" /> Run benchmark</>)}
          </button>
        </div>
        {running && <p className="mt-3 text-xs text-muted">Encrypting and decrypting {sizes.join(', ')} MB × {iterations}. This usually takes a few seconds.</p>}
        {runs.length > 1 && (
          <div className="mt-4">
            <label htmlFor="bench-run" className="label">Showing run</label>
            <select id="bench-run" className="input sm:w-96" value={selectedId ?? ''} onChange={(e) => setSelectedId(e.target.value)}>
              {runs.map((r) => (
                <option key={r.run_id} value={r.run_id}>
                  {formatDateTime(r.created_at)} · {r.results.length} sizes × {r.iterations}
                </option>
              ))}
            </select>
          </div>
        )}
      </Card>

      {!run ? (
        <Card>
          <EmptyState icon={BarChart3} title="No benchmark results yet" description="Run the benchmark to measure AES-256-GCM and RSA-OAEP at 1, 5, 10 and 20 MB." />
        </Card>
      ) : (
        <>
          <Alert variant="info" title="AES processes the data; RSA only protects the key">
            RSA-OAEP took about <strong>{formatMs(avgRsaWrap)}</strong> to wrap and <strong>{formatMs(avgRsaUnwrap)}</strong> to unwrap at
            every file size, because it only ever encrypts the 32-byte AES key. AES-256-GCM time grows with file size, since it processes
            every byte of the file.
          </Alert>
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
            <ChartCard
              title="Benchmark: time vs file size"
              subtitle={`Full hybrid operation incl. .svault packaging · median of ${run.iterations}`}
              icon={Timer}
              legend={[
                { label: 'Encrypt (total)', color: SERIES.encrypt.color, shape: 'line' },
                { label: 'Decrypt (total)', color: SERIES.decrypt.color, shape: 'line' },
              ]}
              table={benchTable}
            >
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={rows} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
                    <CartesianGrid {...gridProps} />
                    <XAxis dataKey="sizeLabel" {...axisProps} />
                    <YAxis unit=" ms" width={72} {...axisProps} />
                    <Tooltip cursor={{ stroke: 'var(--muted)', strokeDasharray: '3 3' }} content={<ChartTooltip valueFormatter={formatMs} />} />
                    <Line {...markAnimation} type="monotone" dataKey="total_encrypt_ms" name="Encrypt (total)" stroke={SERIES.encrypt.color} strokeWidth={2}
                      dot={{ r: 4, fill: SERIES.encrypt.color, stroke: 'var(--surface)', strokeWidth: 2 }} activeDot={{ r: 6 }} />
                    <Line {...markAnimation} type="monotone" dataKey="total_decrypt_ms" name="Decrypt (total)" stroke={SERIES.decrypt.color} strokeWidth={2}
                      dot={{ r: 4, fill: SERIES.decrypt.color, stroke: 'var(--surface)', strokeWidth: 2 }} activeDot={{ r: 6 }} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </ChartCard>
            <ChartCard
              title="AES-256-GCM throughput"
              subtitle="MiB/s: MiB processed per second of AES time (higher is better)"
              icon={Zap}
              legend={[
                { label: 'Encrypt', color: SERIES.encrypt.color },
                { label: 'Decrypt', color: SERIES.decrypt.color },
              ]}
              table={benchTable}
            >
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={rows} margin={{ top: 8, right: 12, bottom: 0, left: 0 }} barGap={2}>
                    <CartesianGrid {...gridProps} />
                    <XAxis dataKey="sizeLabel" {...axisProps} />
                    <YAxis width={56} tickFormatter={(v) => Number(v).toLocaleString()} {...axisProps} />
                    <Tooltip cursor={{ fill: 'var(--grid)' }} content={<ChartTooltip valueFormatter={formatThroughput} />} />
                    <Bar {...markAnimation} dataKey="aes_encrypt_throughput_mib_s" name="Encrypt" fill={SERIES.encrypt.color} radius={[4, 4, 0, 0]} maxBarSize={36} />
                    <Bar {...markAnimation} dataKey="aes_decrypt_throughput_mib_s" name="Decrypt" fill={SERIES.decrypt.color} radius={[4, 4, 0, 0]} maxBarSize={36} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </ChartCard>
          </div>
        </>
      )}
    </div>
  )
}

export default function PerformancePage() {
  const perfApi = useApi(getPerformance, [])
  const benchApi = useApi(() => getBenchmarks(10), [])
  const perf = perfApi.data

  return (
    <div>
      <PageHeader
        icon={BarChart3}
        title="Performance Analytics"
        description="Measured with Python's high-resolution timer (time.perf_counter_ns) on the backend. Nothing here is simulated."
        actions={
          <button type="button" className="btn btn-ghost" onClick={() => { perfApi.reload(); benchApi.reload() }} aria-label="Refresh performance data">
            <RefreshCw className={`h-4 w-4 ${perfApi.loading || benchApi.loading ? 'animate-spin' : ''}`} />
          </button>
        }
      />

      <Alert variant="info" title="What the timings measure" className="mb-6">
        <ul className="list-disc space-y-1 pl-5">
          <li><strong>Crypto time</strong> (<code className="mono">duration_ms</code>): AES-256-GCM plus RSA-OAEP work only, timed on the server.</li>
          <li><strong>Server total</strong> (<code className="mono">total_ms</code>): server-side handling (reading the upload buffer, validation, crypto, packaging).</li>
          <li>Neither includes <strong>browser upload/download or network transfer time</strong>.</li>
        </ul>
      </Alert>

      {perfApi.error && <Alert variant="danger" title="Could not load performance data" className="mb-6">{perfApi.error.message}</Alert>}
      {perfApi.loading && !perf && <LoadingBlock />}

      {perf && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard label="Avg. encryption time" value={formatMs(perf.avg_encrypt_ms)} icon={Timer} accent="blue" hint={`${perf.encrypt_points.length} operations · crypto only`} />
            <StatCard label="Avg. decryption time" value={formatMs(perf.avg_decrypt_ms)} icon={Timer} accent="cyan" hint={`${perf.decrypt_points.length} operations · crypto only`} />
            <StatCard label="Avg. encrypt throughput" value={formatThroughput(perf.avg_encrypt_throughput_mib_s)} icon={Gauge} accent="violet" hint="File size ÷ crypto time" />
            <StatCard label="Avg. decrypt throughput" value={formatThroughput(perf.avg_decrypt_throughput_mib_s)} icon={Gauge} accent="green" hint="File size ÷ crypto time" />
          </div>
          <UserOperationsChart perf={perf} />
        </div>
      )}

      <div className="mt-6">
        {benchApi.error && <Alert variant="danger" title="Could not load benchmarks">{benchApi.error.message}</Alert>}
        {benchApi.loading && !benchApi.data ? <LoadingBlock label="Loading benchmarks…" /> : benchApi.data && <BenchmarkPanel benchmarks={benchApi.data} reload={benchApi.reload} />}
      </div>

      <p className="mt-6 flex items-start gap-2 text-xs text-muted">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
        Small files are dominated by fixed costs (RSA-OAEP, key generation, JSON packaging), so their throughput figures look low.
        Use the 5–20 MB benchmark rows to compare AES-GCM speed.
      </p>
    </div>
  )
}
