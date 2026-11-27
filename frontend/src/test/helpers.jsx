// Test helpers: render the real app, and fake the backend at the Axios transport layer.
// Everything above the transport is the production code: services/api.js, error
// parsing, header parsing and FormData construction.

import { generateKeyPairSync } from 'node:crypto'
import { render } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { AxiosError, AxiosHeaders } from 'axios'
import { vi } from 'vitest'
import App from '../App'
import AppProviders from '../AppProviders'
import { http } from '../services/api'

export const HEALTH = {
  status: 'ok',
  app: 'SecureVault',
  version: '1.0.0',
  crypto_backend: 'OpenSSL 4.0.3',
  database: 'ok',
  limits: { max_file_size: 26214400, max_package_size: 35018072, max_key_size: 16384 },
  algorithms: { symmetric: 'AES-256-GCM', key_wrap: 'RSA-OAEP-SHA256-MGF1SHA256', min_rsa_bits: 2048, generation_sizes: [2048, 3072, 4096] },
}

const days = Array.from({ length: 14 }, (_, i) => ({ date: `2026-11-${String(14 + i).padStart(2, '0')}`, encrypt: 0, decrypt: 0, integrity: 0, failed: 0 }))

export const EMPTY_STATS = {
  total_operations: 0, total_encrypted: 0, total_decrypted: 0, successful_operations: 0, failed_operations: 0,
  successful_encryptions: 0, failed_encryptions: 0, successful_decryptions: 0, failed_decryptions: 0,
  integrity_passed: 0, integrity_failed: 0, keys_generated: 0, total_bytes_encrypted: 0, total_bytes_decrypted: 0,
  avg_encrypt_ms: null, avg_decrypt_ms: null, activity_by_day: days,
  size_buckets: [
    { bucket: '< 100 KB', count: 0 }, { bucket: '100 KB – 1 MB', count: 0 }, { bucket: '1 – 10 MB', count: 0 }, { bucket: '> 10 MB', count: 0 },
  ],
  last_operation_at: null, measurement_scope: 'Cryptographic processing time only',
}

export const EMPTY_PERFORMANCE = {
  measurement_scope: 'Cryptographic processing time only. Excludes file upload/download and network transfer.',
  encrypt_points: [], decrypt_points: [], avg_encrypt_ms: null, avg_decrypt_ms: null,
  avg_encrypt_throughput_mib_s: null, avg_decrypt_throughput_mib_s: null,
}

let keyCache
/** Real RSA-2048 key pair in PEM form (SPKI public, PKCS#8 private). */
export function rsaPems() {
  keyCache ??= generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  })
  return keyCache
}

export function ok(config, data, headers = {}, status = 200) {
  return { data, status, statusText: 'OK', headers: new AxiosHeaders(headers), config, request: {} }
}

/** Reject the way a real Axios HTTP error does. `data` may be a Blob (binary endpoints). */
export function httpError(config, status, data, headers = {}) {
  const response = { data, status, statusText: 'Error', headers: new AxiosHeaders(headers), config, request: {} }
  return Promise.reject(new AxiosError(`Request failed with status code ${status}`, 'ERR_BAD_REQUEST', config, {}, response))
}

export function jsonBlob(obj) {
  return new Blob([JSON.stringify(obj)], { type: 'application/json' })
}

function defaultRoutes(config) {
  const key = `${config.method.toUpperCase()} ${config.url}`
  switch (key) {
    case 'GET /health': return ok(config, HEALTH)
    case 'GET /stats': return ok(config, EMPTY_STATS)
    case 'GET /history': return ok(config, { total: 0, limit: 50, offset: 0, items: [] })
    case 'GET /performance': return ok(config, EMPTY_PERFORMANCE)
    case 'GET /performance/benchmarks': return ok(config, { runs: [] })
    default: return undefined
  }
}

/**
 * Install a fake backend. `handler(config)` may return a response (or a rejected
 * promise). Return undefined to fall back to the default empty-database routes.
 */
export function mockBackend(handler = () => undefined) {
  const calls = []
  const adapter = vi.fn(async (config) => {
    calls.push(config)
    const custom = await handler(config)
    if (custom !== undefined) return custom
    const fallback = defaultRoutes(config)
    if (fallback) return fallback
    throw new Error(`Unhandled request in test: ${config.method} ${config.url}`)
  })
  http.defaults.adapter = adapter
  return { adapter, calls }
}

export function renderApp(route = '/') {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <AppProviders healthPollMs={0}>
        <App />
      </AppProviders>
    </MemoryRouter>,
  )
}

export function svaultFile({ name = 'report.pdf.svault', originalName = 'report.pdf', size = 1234 } = {}) {
  const doc = {
    format: 'SVAULT',
    version: 1,
    header: {
      original_filename: originalName,
      original_size: size,
      content_type: 'application/pdf',
      file_extension: '.pdf',
      created_at: '2026-11-27T10:15:30Z',
      encryption_algorithm: 'AES-256-GCM',
      key_wrap_algorithm: 'RSA-OAEP-SHA256-MGF1SHA256',
      rsa_key_size: 2048,
      recipient_key_fingerprint: 'ab'.repeat(32),
      encrypted_key: 'QUFB',
      nonce: 'QUFBQUFBQUFBQUFB',
      tag_length: 16,
    },
    ciphertext: 'QUFB',
    tag: 'QUFBQUFBQUFBQUFBQUFBQQ==',
  }
  return new File([JSON.stringify(doc)], name, { type: 'application/json' })
}
