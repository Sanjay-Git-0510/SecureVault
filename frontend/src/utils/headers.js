// Reading metadata from download responses.
// These headers are readable cross-origin only because the backend lists them in
// CORSMiddleware(expose_headers=...). Through the Vite proxy they are same-origin.

function getHeader(headers, name) {
  if (!headers) return undefined
  if (typeof headers.get === 'function') {
    const v = headers.get(name)
    if (v !== undefined && v !== null) return String(v)
  }
  const lower = name.toLowerCase()
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) return headers[key] === undefined ? undefined : String(headers[key])
  }
  return undefined
}

/** Extract the filename from a Content-Disposition header (RFC 6266 / RFC 5987). */
export function parseContentDisposition(value) {
  if (!value) return null
  const extended = /filename\*\s*=\s*([^']*)'[^']*'([^;]+)/i.exec(value)
  if (extended) {
    try {
      return decodeURIComponent(extended[2].trim().replace(/^"|"$/g, ''))
    } catch {
      /* fall through to the plain filename */
    }
  }
  const quoted = /filename\s*=\s*"((?:[^"\\]|\\.)*)"/i.exec(value)
  if (quoted) return quoted[1].replace(/\\(.)/g, '$1')
  const bare = /filename\s*=\s*([^;]+)/i.exec(value)
  return bare ? bare[1].trim() : null
}

function decodeMaybe(value) {
  if (value === undefined || value === null) return null
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

function toNumber(value) {
  if (value === undefined || value === null || value === '') return null
  const n = Number(value)
  return Number.isFinite(n) ? n : null
}

/** All X-SecureVault-* metadata from an encrypt/decrypt response. */
export function readCryptoHeaders(headers) {
  const h = (name) => getHeader(headers, name)
  return {
    operationId: h('x-securevault-operation-id') ?? null,
    cryptoMs: toNumber(h('x-securevault-crypto-ms')),
    totalMs: toNumber(h('x-securevault-total-ms')),
    aesMs: toNumber(h('x-securevault-aes-ms')),
    rsaMs: toNumber(h('x-securevault-rsa-ms')),
    originalSize: toNumber(h('x-securevault-original-size')),
    packageSize: toNumber(h('x-securevault-package-size')),
    algorithm: h('x-securevault-algorithm') ?? null,
    fingerprint: h('x-securevault-fingerprint') ?? null,
    filename: decodeMaybe(h('x-securevault-filename')),
    contentType: decodeMaybe(h('x-securevault-content-type')),
    fileDescription: decodeMaybe(h('x-securevault-file-description')),
    authenticated: h('x-securevault-authenticated') === 'true',
  }
}

export function getContentDisposition(headers) {
  return getHeader(headers, 'content-disposition') ?? null
}
