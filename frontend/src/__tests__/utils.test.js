import { describe, expect, it } from 'vitest'
import { AxiosError, AxiosHeaders } from 'axios'
import { ApiError, parseApiError } from '../utils/apiError'
import { parseContentDisposition, readCryptoHeaders } from '../utils/headers'
import { checkPemFor, inspectPem } from '../utils/pem'
import { formatBytes, formatMs } from '../utils/format'
import { readPackageHeader } from '../utils/svault'
import { rsaPems, svaultFile } from '../test/helpers'

function axiosErrorWith(data, status = 400) {
  return new AxiosError('Request failed with status code ' + status, 'ERR_BAD_REQUEST', {}, {}, {
    status, data, headers: new AxiosHeaders(), config: {}, statusText: '',
  })
}

describe('parseApiError (API error handling)', () => {
  it('reads the JSON error envelope from a Blob body (responseType: blob)', async () => {
    const blob = new Blob([JSON.stringify({ error: { code: 'AUTHENTICATION_FAILED', message: 'Authentication failed: tag mismatch' } })], { type: 'application/json' })
    const err = await parseApiError(axiosErrorWith(blob))
    expect(err).toBeInstanceOf(ApiError)
    expect(err.code).toBe('AUTHENTICATION_FAILED')
    expect(err.message).toBe('Authentication failed: tag mismatch')
    expect(err.status).toBe(400)
  })

  it('handles plain JSON objects, ArrayBuffers and FastAPI {detail}', async () => {
    expect((await parseApiError(axiosErrorWith({ error: { code: 'NOT_FOUND', message: 'No operation' } }, 404))).code).toBe('NOT_FOUND')
    const buf = new TextEncoder().encode(JSON.stringify({ error: { code: 'X', message: 'from buffer' } })).buffer
    expect((await parseApiError(axiosErrorWith(buf))).message).toBe('from buffer')
    expect((await parseApiError(axiosErrorWith({ detail: 'Content Too Large' }, 413))).message).toBe('Content Too Large')
  })

  it('falls back to meaningful messages for empty / HTML bodies and network failures', async () => {
    const empty = await parseApiError(axiosErrorWith(new Blob([]), 413))
    expect(empty.message).toMatch(/larger than the server allows/)
    const html = await parseApiError(axiosErrorWith('<html>Bad gateway</html>', 502))
    expect(html.message).toMatch(/unreachable/)
    const network = await parseApiError(new AxiosError('Network Error', 'ERR_NETWORK', {}, {}))
    expect(network.code).toBe('NETWORK_ERROR')
    expect(network.message).toMatch(/Cannot reach the SecureVault backend/)
    const timeout = await parseApiError(new AxiosError('timeout', 'ECONNABORTED', {}, {}))
    expect(timeout.code).toBe('TIMEOUT')
  })
})

describe('response headers', () => {
  it('parses RFC 5987 and plain Content-Disposition filenames', () => {
    expect(parseContentDisposition(`attachment; filename="_____.txt"; filename*=UTF-8''%D1%84%D0%B0%D0%B9%D0%BB.txt`)).toBe('файл.txt')
    expect(parseContentDisposition('attachment; filename="report.pdf.svault"')).toBe('report.pdf.svault')
    expect(parseContentDisposition('attachment; filename=plain.bin')).toBe('plain.bin')
    expect(parseContentDisposition(null)).toBeNull()
  })

  it('reads X-SecureVault-* metadata case-insensitively', () => {
    const meta = readCryptoHeaders(new AxiosHeaders({
      'X-SecureVault-Crypto-Ms': '4.812', 'x-securevault-original-size': '1000', 'X-SecureVault-Package-Size': '1400',
      'X-SecureVault-Algorithm': 'AES-256-GCM + RSA-OAEP-2048 (SHA-256)', 'X-SecureVault-Content-Type': 'application/pdf',
      'X-SecureVault-Filename': '%D1%84.txt', 'X-SecureVault-Authenticated': 'true',
    }))
    expect(meta).toMatchObject({ cryptoMs: 4.812, originalSize: 1000, packageSize: 1400, contentType: 'application/pdf', filename: 'ф.txt', authenticated: true })
    expect(meta.totalMs).toBeNull()
  })
})

describe('PEM validation', () => {
  it('accepts real RSA PEM keys and detects their type', () => {
    const { publicKey, privateKey } = rsaPems()
    expect(inspectPem(publicKey)).toMatchObject({ ok: true, kind: 'public' })
    expect(inspectPem(privateKey)).toMatchObject({ ok: true, kind: 'private', encrypted: false })
  })

  it('rejects wrong key kinds, garbage and truncated keys', () => {
    const { publicKey, privateKey } = rsaPems()
    expect(checkPemFor(privateKey, 'public')).toMatchObject({ ok: false })
    expect(checkPemFor(privateKey, 'public').message).toMatch(/PRIVATE key/)
    expect(checkPemFor(publicKey, 'private').message).toMatch(/PUBLIC key/)
    expect(inspectPem('hello').message).toMatch(/Not PEM format/)
    expect(inspectPem('-----BEGIN PUBLIC KEY-----\n@@@@\n-----END PUBLIC KEY-----').message).toMatch(/not valid Base64/)
    expect(inspectPem('-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----').message).toMatch(/Unsupported PEM block/)
    expect(inspectPem('-----BEGIN ENCRYPTED PRIVATE KEY-----\n' + 'A'.repeat(400) + '\n-----END ENCRYPTED PRIVATE KEY-----')).toMatchObject({ ok: true, encrypted: true })
  })
})

describe('formatting and package preview', () => {
  it('formats sizes and durations', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(25 * 1024 * 1024)).toBe('25.0 MiB')
    expect(formatMs(0.4567)).toBe('0.457 ms')
    expect(formatMs(1234)).toBe('1.23 s')
    expect(formatMs(null)).toBe('—')
  })

  it('reads a .svault header and rejects non-packages', async () => {
    const good = await readPackageHeader(svaultFile())
    expect(good).toMatchObject({ ok: true, version: 1 })
    expect(good.header.originalFilename).toBe('report.pdf')
    expect((await readPackageHeader(new File(['not json'], 'x.svault'))).ok).toBe(false)
    expect((await readPackageHeader(new File([JSON.stringify({ format: 'SVAULT', version: 2 })], 'x.svault'))).error).toMatch(/version 2/)
  })
})

describe('untrusted package header display', () => {
  it('strips bidi overrides, zero-width and control characters from the previewed filename', async () => {
    const { displaySafeName } = await import('../utils/svault')
    expect(displaySafeName('‮gnp.exe')).toBe('gnp.exe')
    expect(displaySafeName('inv​oice⁦.pdf⁩')).toBe('invoice.pdf')
    expect(displaySafeName('a\u0000b\u001fc\r\n.txt')).toBe('abc.txt')
    const preview = await readPackageHeader(svaultFile({ originalName: '‮txt.exe' }))
    expect(preview.header.originalFilename).toBe('txt.exe')
  })
})

describe('chart axis ticks', () => {
  it('formats MiB ticks without duplicate labels', async () => {
    const { formatMibTick } = await import('../components/charts')
    const ticks = [0, 0.75, 1.5, 2.25, 3].map(formatMibTick)
    expect(ticks).toEqual(['0', '0.75', '1.5', '2.3', '3'])
    expect(new Set(ticks).size).toBe(ticks.length)
  })
})
