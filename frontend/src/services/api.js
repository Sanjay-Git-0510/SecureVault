// One function per backend endpoint. Every function either resolves with data or
// rejects with an ApiError that carries the backend's {code, message}.
//
// In development, requests go to "/api" and the Vite dev server proxies them to
// FastAPI on http://127.0.0.1:8000 (see vite.config.js). Set VITE_API_BASE_URL to
// call the backend directly instead (CORS is configured for localhost:5173).

import axios from 'axios'
import { parseApiError } from '../utils/apiError'
import { getContentDisposition, parseContentDisposition, readCryptoHeaders } from '../utils/headers'

export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || '/api'
export const DEFAULT_TIMEOUT_MS = 30_000
// Must match PROXY_TIMEOUT_MS in vite.config.js (25 MiB uploads, 20 MB benchmarks).
export const LONG_TIMEOUT_MS = 5 * 60 * 1000

export const http = axios.create({ baseURL: API_BASE_URL, timeout: DEFAULT_TIMEOUT_MS })

async function call(request) {
  try {
    return await request
  } catch (error) {
    throw await parseApiError(error)
  }
}

function keyForm(fields) {
  const form = new FormData()
  for (const [name, value] of Object.entries(fields)) {
    if (value === undefined || value === null || value === '') continue
    if (value instanceof Blob) form.append(name, value, value.name || name)
    else form.append(name, value)
  }
  return form
}

// ------------------------------------------------------------------ health & dashboard

export async function getHealth() {
  return (await call(http.get('/health', { timeout: 8000 }))).data
}

export async function getStats() {
  return (await call(http.get('/stats'))).data
}

// ------------------------------------------------------------------ keys

export async function generateKeys({ keySize = 2048, passphrase } = {}) {
  const body = { key_size: keySize }
  if (passphrase) body.passphrase = passphrase
  return (await call(http.post('/keys/generate', body, { timeout: 60_000 }))).data
}

export async function validateKey({ keyText, passphrase }) {
  return (await call(http.post('/keys/validate', keyForm({ key_text: keyText, passphrase })))).data
}

// ------------------------------------------------------------------ crypto operations (binary)

function binaryResult(response, fallbackName) {
  const meta = readCryptoHeaders(response.headers)
  const filename = parseContentDisposition(getContentDisposition(response.headers)) || meta.filename || fallbackName
  return { blob: response.data, filename, meta }
}

/** Encrypt `file` for the holder of `publicKeyPem`. Resolves with {blob, filename, meta}. */
export async function encryptFile({ file, publicKeyPem, onUploadProgress, onDownloadProgress, signal }) {
  const form = keyForm({ file, public_key_text: publicKeyPem })
  const response = await call(
    http.post('/encrypt', form, {
      responseType: 'blob',
      timeout: LONG_TIMEOUT_MS,
      onUploadProgress,
      onDownloadProgress,
      signal,
    }),
  )
  return binaryResult(response, `${file.name}.svault`)
}

/** Verify and decrypt a .svault package. Resolves with {blob, filename, meta}. */
export async function decryptFile({ packageFile, privateKeyPem, passphrase, onUploadProgress, onDownloadProgress, signal }) {
  const form = keyForm({ package: packageFile, private_key_text: privateKeyPem, passphrase })
  const response = await call(
    http.post('/decrypt', form, {
      responseType: 'blob',
      timeout: LONG_TIMEOUT_MS,
      onUploadProgress,
      onDownloadProgress,
      signal,
    }),
  )
  return binaryResult(response, packageFile.name.replace(/\.svault$/i, '') || 'decrypted.bin')
}

export async function checkIntegrity({ packageFile, privateKeyPem, passphrase, onUploadProgress }) {
  const form = keyForm({ package: packageFile, private_key_text: privateKeyPem, passphrase })
  return (await call(http.post('/integrity/check', form, { timeout: LONG_TIMEOUT_MS, onUploadProgress }))).data
}

// ------------------------------------------------------------------ history

export async function getHistory(params = {}) {
  const clean = Object.fromEntries(Object.entries(params).filter(([, v]) => v !== '' && v !== null && v !== undefined))
  return (await call(http.get('/history', { params: clean }))).data
}

export async function getHistoryItem(operationId) {
  return (await call(http.get(`/history/${encodeURIComponent(operationId)}`))).data
}

export async function clearHistory() {
  return (await call(http.delete('/history'))).data
}

// ------------------------------------------------------------------ performance

export async function getPerformance() {
  return (await call(http.get('/performance'))).data
}

export async function getBenchmarks(limit = 10) {
  return (await call(http.get('/performance/benchmarks', { params: { limit } }))).data
}

export async function runBenchmark({ sizesMb = [1, 5, 10, 20], iterations = 3 } = {}) {
  return (
    await call(http.post('/performance/benchmarks', { sizes_mb: sizesMb, iterations }, { timeout: LONG_TIMEOUT_MS }))
  ).data
}
