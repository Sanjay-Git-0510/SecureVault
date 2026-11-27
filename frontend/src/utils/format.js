// Display formatting helpers. Sizes use binary units (KiB/MiB), as the backend does.

const UNITS = ['B', 'KiB', 'MiB', 'GiB']

export function formatBytes(bytes, digits = 1) {
  if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return '—'
  const value = Number(bytes)
  if (value === 0) return '0 B'
  const i = Math.min(Math.floor(Math.log(Math.abs(value)) / Math.log(1024)), UNITS.length - 1)
  const scaled = value / 1024 ** i
  return `${scaled.toFixed(i === 0 ? 0 : digits)} ${UNITS[i]}`
}

export function formatMs(ms) {
  if (ms === null || ms === undefined || Number.isNaN(Number(ms))) return '—'
  const v = Number(ms)
  if (v < 1) return `${v.toFixed(3)} ms`
  if (v < 100) return `${v.toFixed(2)} ms`
  if (v < 1000) return `${v.toFixed(1)} ms`
  return `${(v / 1000).toFixed(2)} s`
}

export function formatThroughput(mibPerSecond) {
  if (mibPerSecond === null || mibPerSecond === undefined) return '—'
  return `${Number(mibPerSecond).toFixed(1)} MiB/s`
}

export function formatNumber(n) {
  if (n === null || n === undefined) return '—'
  return Number(n).toLocaleString()
}

export function formatDateTime(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
  })
}

/** "Nov 27, 14:53" for compact tables (full timestamp goes in a tooltip). */
export function formatCompactDateTime(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
}

export function formatShortDate(isoDate) {
  // "2026-11-27" -> "Nov 27" (parsed as UTC to avoid off-by-one in local time zones)
  const d = new Date(`${isoDate}T00:00:00Z`)
  if (Number.isNaN(d.getTime())) return isoDate
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' })
}

export function shortId(id) {
  return id ? String(id).slice(0, 8) : '—'
}

export function groupHex(hex, size = 4) {
  if (!hex) return '—'
  return hex.match(new RegExp(`.{1,${size}}`, 'g')).join(' ')
}

export function percentChange(from, to) {
  if (!from || to === null || to === undefined) return null
  return ((to - from) / from) * 100
}

export const OPERATION_LABELS = {
  ENCRYPT: 'Encrypt',
  DECRYPT: 'Decrypt',
  INTEGRITY_CHECK: 'Integrity check',
  KEY_GENERATE: 'Key generation',
}

export const MIB = 1024 * 1024
