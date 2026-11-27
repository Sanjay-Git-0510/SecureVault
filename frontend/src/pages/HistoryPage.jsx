import { useCallback, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import toast from 'react-hot-toast'
import { Activity, ChevronLeft, ChevronRight, FileText, History, RefreshCw, Search, Trash2 } from 'lucide-react'
import { ConfirmDialog, Modal } from '../components/Modal'
import { Alert, Card, EmptyState, KeyValueList, LoadingBlock, OperationBadge, PageHeader, StatusBadge } from '../components/ui'
import { useApi, useDebouncedValue } from '../hooks/useApi'
import { clearHistory, getHistory, getHistoryItem } from '../services/api'
import { downloadText } from '../utils/download'
import { buildOperationReport } from '../utils/report'
import { formatBytes, formatDateTime, formatMs, formatThroughput, OPERATION_LABELS } from '../utils/format'

const PAGE_SIZE = 20

function DetailsModal({ activity, onClose }) {
  return (
    <Modal
      open={!!activity}
      onClose={onClose}
      title="Operation details"
      size="lg"
      footer={
        activity && (
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => downloadText(buildOperationReport(activity), `operation-report-${activity.id.slice(0, 8)}.txt`)}
          >
            <FileText className="h-4 w-4" /> Download operation report
          </button>
        )
      }
    >
      {activity && (
        <KeyValueList
          items={[
            { label: 'Operation ID', value: activity.id, mono: true },
            { label: 'Operation', value: <OperationBadge type={activity.operation_type} /> },
            { label: 'Status', value: <StatusBadge status={activity.status} /> },
            activity.error_code && { label: 'Error code', value: activity.error_code, mono: true },
            { label: 'Timestamp', value: formatDateTime(activity.created_at) },
            { label: 'Filename', value: activity.filename },
            { label: 'Original size', value: activity.file_size === null ? '—' : `${formatBytes(activity.file_size)} (${activity.file_size.toLocaleString()} bytes)` },
            { label: 'Package size', value: formatBytes(activity.package_size) },
            { label: 'Content type', value: activity.content_type },
            { label: 'Algorithm', value: activity.algorithm },
            { label: 'Crypto time', value: formatMs(activity.duration_ms), hint: 'duration_ms: cryptographic work only' },
            { label: 'Server total', value: formatMs(activity.total_ms), hint: 'total_ms: excludes network transfer' },
            { label: 'Throughput', value: formatThroughput(activity.throughput_mib_s) },
          ]}
        />
      )}
      <p className="mt-4 text-xs text-muted">Only metadata is stored. File contents, keys and passphrases are never recorded.</p>
    </Modal>
  )
}

export default function HistoryPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const [search, setSearch] = useState('')
  const [operationType, setOperationType] = useState('')
  const [status, setStatus] = useState('')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')
  const [page, setPage] = useState(0)
  const [selected, setSelected] = useState(null)
  const [confirmOpen, setConfirmOpen] = useState(false)
  const [clearing, setClearing] = useState(false)
  const debouncedSearch = useDebouncedValue(search, 300)

  const filters = { search: debouncedSearch.trim(), operation_type: operationType, status, date_from: dateFrom, date_to: dateTo }
  const filterKey = JSON.stringify(filters)
  const { data, error, loading, reload } = useApi(
    () => getHistory({ ...filters, limit: PAGE_SIZE, offset: page * PAGE_SIZE }),
    [filterKey, page],
  )

  useEffect(() => setPage(0), [filterKey])

  // Deep link from the dashboard: /history?op=<id>
  const opParam = searchParams.get('op')
  useEffect(() => {
    if (!opParam) return
    getHistoryItem(opParam)
      .then(setSelected)
      .catch((err) => toast.error(err.message))
  }, [opParam])

  const closeDetails = useCallback(() => {
    setSelected(null)
    if (searchParams.has('op')) {
      searchParams.delete('op')
      setSearchParams(searchParams, { replace: true })
    }
  }, [searchParams, setSearchParams])

  async function onClear() {
    setClearing(true)
    try {
      const { deleted } = await clearHistory()
      toast.success(`Deleted ${deleted} activity record${deleted === 1 ? '' : 's'}`)
      setConfirmOpen(false)
      setPage(0)
      reload()
    } catch (err) {
      toast.error(err.message)
    } finally {
      setClearing(false)
    }
  }

  const anyFilter = Object.values(filters).some(Boolean)
  const total = data?.total ?? 0
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE))

  return (
    <div>
      <PageHeader
        icon={History}
        title="Activity History"
        description="Every operation is recorded as metadata only."
        actions={
          <>
            <button type="button" className="btn btn-ghost" onClick={reload} aria-label="Refresh history">
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            </button>
            <button type="button" className="btn btn-danger" onClick={() => setConfirmOpen(true)} disabled={!total && !anyFilter}>
              <Trash2 className="h-4 w-4" /> Clear history
            </button>
          </>
        }
      />

      <Card bodyClassName="p-0">
        <div className="grid grid-cols-1 gap-3 border-b border-line p-4 sm:grid-cols-2 lg:grid-cols-6">
          <div className="relative lg:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
            <input type="search" className="input pl-9" placeholder="Search filename…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search filename" />
          </div>
          <select className="input" value={operationType} onChange={(e) => setOperationType(e.target.value)} aria-label="Filter by operation type">
            <option value="">All operations</option>
            {Object.entries(OPERATION_LABELS).map(([value, label]) => (
              <option key={value} value={value}>{label}</option>
            ))}
          </select>
          <select className="input" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status">
            <option value="">Any status</option>
            <option value="SUCCESS">Success</option>
            <option value="FAILED">Failed</option>
          </select>
          {/* min-w-0: date inputs have a large intrinsic width and would overflow on phones */}
          <div className="grid grid-cols-2 gap-2 sm:col-span-2">
            <input type="date" className="input min-w-0" value={dateFrom} max={dateTo || undefined} onChange={(e) => setDateFrom(e.target.value)} aria-label="From date" />
            <input type="date" className="input min-w-0" value={dateTo} min={dateFrom || undefined} onChange={(e) => setDateTo(e.target.value)} aria-label="To date" />
          </div>
        </div>

        {error && <div className="p-4"><Alert variant="danger" title="Could not load history">{error.message}</Alert></div>}
        {loading && !data && <LoadingBlock label="Loading history…" />}

        {data && data.items.length === 0 && (
          <EmptyState
            icon={Activity}
            title={anyFilter ? 'No matching operations' : 'No activity yet'}
            description={anyFilter ? 'Try a different search term, operation type or date range.' : 'Encrypt, decrypt or verify a file and it will be listed here.'}
          />
        )}

        {data && data.items.length > 0 && (
          <>
            <div className="relative overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-line text-xs uppercase tracking-wide text-muted">
                    <th className="px-4 py-2.5 font-medium">Time</th>
                    <th className="px-3 py-2.5 font-medium">Operation</th>
                    <th className="px-3 py-2.5 font-medium">File</th>
                    <th className="hidden px-3 py-2.5 text-right font-medium md:table-cell">Size</th>
                    <th className="hidden px-3 py-2.5 text-right font-medium lg:table-cell">Crypto time</th>
                    <th className="px-3 py-2.5 font-medium">Status</th>
                    <th className="px-4 py-2.5"><span className="sr-only">Details</span></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {data.items.map((a) => (
                    <tr key={a.id} className="hover:bg-surface-2/60">
                      <td className="whitespace-nowrap px-4 py-2.5 text-muted">{formatDateTime(a.created_at)}</td>
                      <td className="whitespace-nowrap px-3 py-2.5"><OperationBadge type={a.operation_type} /></td>
                      <td className="max-w-56 truncate px-3 py-2.5" title={a.filename || ''}>{a.filename || '—'}</td>
                      <td className="hidden px-3 py-2.5 text-right tabular-nums md:table-cell">{formatBytes(a.file_size)}</td>
                      <td className="hidden px-3 py-2.5 text-right tabular-nums lg:table-cell">{formatMs(a.duration_ms)}</td>
                      <td className="px-3 py-2.5">
                        <StatusBadge status={a.status} />
                        {a.error_code && <span className="ml-2 hidden font-mono text-[11px] text-muted xl:inline">{a.error_code}</span>}
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button type="button" className="text-sm font-medium text-blue-500 hover:underline" onClick={() => setSelected(a)} aria-label={`View details for ${a.filename || a.operation_type}`}>
                          Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between border-t border-line px-4 py-3 text-sm text-muted">
              <span>
                {total.toLocaleString()} record{total === 1 ? '' : 's'} · page {page + 1} of {pages}
              </span>
              <div className="flex gap-2">
                <button type="button" className="btn btn-secondary px-2.5 py-1.5" disabled={page === 0} onClick={() => setPage((p) => p - 1)} aria-label="Previous page">
                  <ChevronLeft className="h-4 w-4" />
                </button>
                <button type="button" className="btn btn-secondary px-2.5 py-1.5" disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)} aria-label="Next page">
                  <ChevronRight className="h-4 w-4" />
                </button>
              </div>
            </div>
          </>
        )}
      </Card>

      <DetailsModal activity={selected} onClose={closeDetails} />
      <ConfirmDialog
        open={confirmOpen}
        title="Clear all activity history?"
        message={
          <>
            This permanently deletes <strong>all</strong> activity records from the SQLite database (dashboard statistics reset too).
            Benchmark results are kept. This cannot be undone.
          </>
        }
        confirmLabel="Delete all history"
        onConfirm={onClear}
        onCancel={() => setConfirmOpen(false)}
        busy={clearing}
      />
    </div>
  )
}
