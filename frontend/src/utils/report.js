// Plain-text reports users can download. They contain metadata only, never key material.

import { formatBytes, formatDateTime, formatMs, formatThroughput, OPERATION_LABELS } from './format'

const RULE = '='.repeat(64)

function lines(title, rows, footer = []) {
  const width = Math.max(...rows.map(([k]) => k.length))
  return [
    RULE,
    `SecureVault – ${title}`,
    `Generated: ${new Date().toISOString()}`,
    RULE,
    ...rows.map(([k, v]) => `${k.padEnd(width)} : ${v ?? '—'}`),
    '',
    ...footer,
  ].join('\n')
}

const TIMING_NOTE = [
  'Timing scope:',
  '  Crypto time = server-side cryptographic processing only (perf_counter_ns).',
  '  Server total = parsing, validation, crypto and packaging on the server.',
  '  Neither includes browser upload/download or network transfer time.',
]

export function buildEncryptionReport(meta, file) {
  const overhead = meta.originalSize ? ((meta.packageSize / meta.originalSize - 1) * 100).toFixed(1) + ' %' : 'n/a'
  return lines('Encryption Report', [
    ['Status', 'SUCCESS'],
    ['Operation ID', meta.operationId],
    ['Original file', file?.name],
    ['Detected type', meta.fileDescription ? `${meta.fileDescription} (${meta.contentType})` : meta.contentType],
    ['Original size', `${formatBytes(meta.originalSize)} (${meta.originalSize} bytes)`],
    ['Package file', meta.filename],
    ['Package size', `${formatBytes(meta.packageSize)} (${meta.packageSize} bytes)`],
    ['Size overhead', `${overhead} (Base64 + JSON header)`],
    ['Algorithm', meta.algorithm],
    ['Data encryption', 'AES-256-GCM, fresh 256-bit key + 96-bit nonce'],
    ['Key protection', 'RSA-OAEP (SHA-256, MGF1-SHA-256)'],
    ['Recipient key SHA-256', meta.fingerprint],
    ['Crypto time', formatMs(meta.cryptoMs)],
    ['  AES-256-GCM', formatMs(meta.aesMs)],
    ['  RSA-OAEP wrap', formatMs(meta.rsaMs)],
    ['Server total', formatMs(meta.totalMs)],
  ], TIMING_NOTE)
}

export function buildDecryptionReport(meta, packageName) {
  return lines('Decryption Report', [
    ['Status', 'SUCCESS – AES-GCM authentication passed'],
    ['Operation ID', meta.operationId],
    ['Package file', packageName],
    ['Recovered file', meta.filename],
    ['Content type', meta.contentType],
    ['Recovered size', `${formatBytes(meta.originalSize)} (${meta.originalSize} bytes)`],
    ['Package size', `${formatBytes(meta.packageSize)} (${meta.packageSize} bytes)`],
    ['Algorithm', meta.algorithm],
    ['Recipient key SHA-256', meta.fingerprint],
    ['Crypto time', formatMs(meta.cryptoMs)],
    ['  RSA-OAEP unwrap', formatMs(meta.rsaMs)],
    ['  AES-256-GCM verify+decrypt', formatMs(meta.aesMs)],
    ['Server total', formatMs(meta.totalMs)],
  ], TIMING_NOTE)
}

export function buildIntegrityReport(result, packageName) {
  const rows = [
    ['Result', result.verified ? 'VERIFIED – authentication successful' : `FAILED – ${result.status}`],
    ['Operation ID', result.operation_id],
    ['Package file', packageName],
    ['Message', result.message],
    ...result.checks.map((c) => [`Check: ${c.name}`, c.passed === null ? 'not run' : c.passed ? 'pass' : 'FAIL']),
    ['Crypto time', formatMs(result.duration_ms)],
    ['Server total', formatMs(result.total_ms)],
  ]
  if (result.package) {
    rows.push(['Original filename', result.package.original_filename])
    rows.push(['Original size', formatBytes(result.package.original_size)])
    rows.push(['Recipient key SHA-256', result.package.recipient_key_fingerprint])
  }
  return lines('Integrity Verification Report', rows, ['Note:', `  ${result.note}`])
}

export function buildOperationReport(activity) {
  return lines('Operation Report', [
    ['Operation ID', activity.id],
    ['Operation', OPERATION_LABELS[activity.operation_type] || activity.operation_type],
    ['Status', activity.status],
    ['Error code', activity.error_code],
    ['Timestamp', `${formatDateTime(activity.created_at)} (${activity.created_at})`],
    ['Filename', activity.filename],
    ['Original size', activity.file_size === null ? null : `${formatBytes(activity.file_size)} (${activity.file_size} bytes)`],
    ['Package size', activity.package_size === null ? null : `${formatBytes(activity.package_size)} (${activity.package_size} bytes)`],
    ['Content type', activity.content_type],
    ['Algorithm', activity.algorithm],
    ['Crypto time', formatMs(activity.duration_ms)],
    ['Server total', formatMs(activity.total_ms)],
    ['Throughput', formatThroughput(activity.throughput_mib_s)],
  ], TIMING_NOTE)
}
