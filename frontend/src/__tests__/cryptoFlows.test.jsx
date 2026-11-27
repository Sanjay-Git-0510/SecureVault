import { describe, expect, it, vi } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { httpError, jsonBlob, mockBackend, ok, renderApp, rsaPems, svaultFile } from '../test/helpers'

async function pasteKey(user, pem) {
  await user.click(screen.getByRole('tab', { name: /Paste PEM/ }))
  await user.click(screen.getByRole('textbox'))
  await user.paste(pem)
}

const ENCRYPT_HEADERS = {
  'content-disposition': `attachment; filename="report.pdf.svault"; filename*=UTF-8''report.pdf.svault`,
  'x-securevault-operation-id': '3d5c1a2b-0000-4000-8000-000000000001',
  'x-securevault-crypto-ms': '4.812',
  'x-securevault-total-ms': '11.204',
  'x-securevault-aes-ms': '3.100',
  'x-securevault-rsa-ms': '0.250',
  'x-securevault-original-size': '1048576',
  'x-securevault-package-size': '1398530',
  'x-securevault-algorithm': 'AES-256-GCM + RSA-OAEP-2048 (SHA-256)',
  'x-securevault-fingerprint': 'ab'.repeat(32),
  'x-securevault-content-type': 'application/pdf',
  'x-securevault-file-description': 'PDF document',
}

describe('encrypt flow', () => {
  it('encrypts, shows header metadata and downloads the .svault package', async () => {
    const { calls } = mockBackend((config) =>
      config.url === '/encrypt' ? ok(config, new Blob(['{"format":"SVAULT"}']), ENCRYPT_HEADERS) : undefined,
    )
    const createUrl = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:pkg')
    const user = userEvent.setup()
    renderApp('/encrypt')
    await screen.findByRole('heading', { level: 1, name: 'Encrypt File' })

    await user.upload(screen.getByTestId('encrypt-file-input'), new File(['%PDF-1.7'], 'report.pdf', { type: 'application/pdf' }))
    await pasteKey(user, rsaPems().publicKey)
    await user.click(screen.getByRole('button', { name: /Encrypt file/ }))

    const result = await screen.findByTestId('encrypt-result')
    // request: multipart with the file and the PEM text, binary response
    const request = calls.find((c) => c.url === '/encrypt')
    expect(request.responseType).toBe('blob')
    expect(request.data.get('file').name).toBe('report.pdf')
    expect(request.data.get('public_key_text')).toContain('BEGIN PUBLIC KEY')
    // metadata read from X-SecureVault-* and Content-Disposition
    expect(result).toHaveTextContent('report.pdf.svault')
    expect(result).toHaveTextContent('AES-256-GCM + RSA-OAEP-2048 (SHA-256)')
    expect(result).toHaveTextContent('1.0 MiB')
    expect(result).toHaveTextContent('1.3 MiB')
    expect(result).toHaveTextContent('+33.4% Base64/JSON overhead')
    expect(result).toHaveTextContent('4.81 ms')
    expect(result).toHaveTextContent('11.20 ms')
    expect(result).toHaveTextContent('PDF document (application/pdf)')

    await user.click(within(result).getByRole('button', { name: /Download .svault package/ }))
    expect(createUrl).toHaveBeenCalledTimes(1)
    expect(createUrl.mock.calls[0][0]).toBeInstanceOf(Blob)
  })

  it('shows the real backend error parsed from a Blob error body', async () => {
    mockBackend((config) =>
      config.url === '/encrypt'
        ? httpError(config, 400, jsonBlob({ error: { code: 'WEAK_KEY', message: 'RSA key is 1024 bits; the minimum accepted size is 2048 bits.' } }))
        : undefined,
    )
    const user = userEvent.setup()
    renderApp('/encrypt')
    await screen.findByRole('heading', { level: 1, name: 'Encrypt File' })
    await user.upload(screen.getByTestId('encrypt-file-input'), new File(['x'], 'a.txt'))
    await pasteKey(user, rsaPems().publicKey)
    await user.click(screen.getByRole('button', { name: /Encrypt file/ }))
    const alert = await screen.findByText('Encryption failed (WEAK_KEY)')
    expect(alert.closest('[role="alert"]')).toHaveTextContent('RSA key is 1024 bits; the minimum accepted size is 2048 bits.')
    expect(screen.queryByTestId('encrypt-result')).not.toBeInTheDocument()
  })

  it('reports an unreachable backend clearly', async () => {
    mockBackend((config) => {
      if (config.url === '/encrypt') {
        const err = new Error('Network Error')
        err.code = 'ERR_NETWORK'
        err.isAxiosError = true
        err.request = {}
        return Promise.reject(err)
      }
      return undefined
    })
    const user = userEvent.setup()
    renderApp('/encrypt')
    await screen.findByRole('heading', { level: 1, name: 'Encrypt File' })
    await user.upload(screen.getByTestId('encrypt-file-input'), new File(['x'], 'a.txt'))
    await pasteKey(user, rsaPems().publicKey)
    await user.click(screen.getByRole('button', { name: /Encrypt file/ }))
    expect(await screen.findByText('Encryption failed (NETWORK_ERROR)')).toBeInTheDocument()
  })
})

describe('decrypt flow', () => {
  it('previews the package, decrypts, shows authentication success and downloads the file', async () => {
    const { calls } = mockBackend((config) =>
      config.url === '/decrypt'
        ? ok(config, new Blob(['%PDF-1.7 recovered']), {
            'content-disposition': `attachment; filename="report.pdf"; filename*=UTF-8''report.pdf`,
            'x-securevault-operation-id': '9f00aa00-0000-4000-8000-000000000002',
            'x-securevault-crypto-ms': '3.299',
            'x-securevault-total-ms': '8.5',
            'x-securevault-rsa-ms': '1.2',
            'x-securevault-aes-ms': '2.0',
            'x-securevault-original-size': '1234',
            'x-securevault-package-size': '2000',
            'x-securevault-algorithm': 'AES-256-GCM + RSA-OAEP-2048 (SHA-256)',
            'x-securevault-content-type': 'application/pdf',
            'x-securevault-authenticated': 'true',
          })
        : undefined,
    )
    const createUrl = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:plain')
    const user = userEvent.setup()
    renderApp('/decrypt')
    await screen.findByRole('heading', { level: 1, name: 'Decrypt File' })

    await user.upload(screen.getByTestId('decrypt-package-input'), svaultFile())
    const preview = await screen.findByTestId('package-preview')
    expect(preview).toHaveTextContent('report.pdf')
    expect(preview).toHaveTextContent('RSA-OAEP-SHA256-MGF1SHA256 (RSA-2048)')

    await pasteKey(user, rsaPems().privateKey)
    await user.click(screen.getByRole('button', { name: /Decrypt file/ }))

    expect(await screen.findByTestId('auth-success')).toHaveTextContent('Authentication successful')
    const request = calls.find((c) => c.url === '/decrypt')
    expect(request.data.get('package').name).toBe('report.pdf.svault')
    expect(request.data.get('private_key_text')).toContain('BEGIN PRIVATE KEY')
    const result = screen.getByTestId('decrypt-result')
    expect(result).toHaveTextContent('3.30 ms')
    expect(result).toHaveTextContent('1.2 KiB')

    await user.click(within(result).getByRole('button', { name: /Download report.pdf/ }))
    expect(createUrl).toHaveBeenCalled()
  })

  it('shows an authentication failure from a tampered package (Blob error) and releases nothing', async () => {
    mockBackend((config) =>
      config.url === '/decrypt'
        ? httpError(config, 400, jsonBlob({ error: { code: 'AUTHENTICATION_FAILED', message: 'Authentication failed: the AES-GCM tag did not verify.' } }))
        : undefined,
    )
    const user = userEvent.setup()
    renderApp('/decrypt')
    await screen.findByRole('heading', { level: 1, name: 'Decrypt File' })
    await user.upload(screen.getByTestId('decrypt-package-input'), svaultFile())
    await screen.findByTestId('package-preview')
    await pasteKey(user, rsaPems().privateKey)
    await user.click(screen.getByRole('button', { name: /Decrypt file/ }))

    const failure = await screen.findByTestId('auth-failure')
    expect(failure).toHaveTextContent('Authentication failed: decryption rejected')
    expect(failure).toHaveTextContent('the AES-GCM tag did not verify')
    expect(failure).toHaveTextContent('No decrypted data was released')
    expect(screen.queryByTestId('decrypt-result')).not.toBeInTheDocument()
  })
})

describe('integrity verification', () => {
  it('shows the failed GCM check and the sender-identity note', async () => {
    mockBackend((config) =>
      config.url === '/integrity/check'
        ? ok(config, {
            operation_id: 'abcdef12-0000-4000-8000-000000000003', verified: false, status: 'AUTHENTICATION_FAILED',
            message: 'Authentication failed', duration_ms: null, total_ms: 3.1, package: { original_filename: 'report.pdf', original_size: 1234 },
            checks: [
              { name: 'Package structure', passed: true, detail: '' },
              { name: 'RSA-OAEP key unwrap', passed: true, detail: '' },
              { name: 'AES-256-GCM tag verification', passed: false, detail: 'Tag mismatch' },
            ],
            note: 'AES-GCM does not prove who created it.',
          })
        : undefined,
    )
    const user = userEvent.setup()
    renderApp('/integrity')
    await screen.findByRole('heading', { level: 1, name: 'Integrity Verification' })
    expect(screen.getByText('What AES-GCM does not prove')).toBeInTheDocument()
    await user.upload(screen.getByTestId('integrity-package-input'), svaultFile())
    await pasteKey(user, rsaPems().privateKey)
    await user.click(screen.getByRole('button', { name: /Verify integrity/ }))

    const result = await screen.findByTestId('integrity-result')
    expect(within(result).getByTestId('auth-failure')).toHaveTextContent('Decryption rejected')
    expect(result).toHaveTextContent('AES-256-GCM tag verification')
    expect(result).toHaveTextContent('Fail')
  })
})

describe('key management', () => {
  it('generates a key pair, hides the private key until revealed, and downloads both', async () => {
    const { publicKey, privateKey } = rsaPems()
    mockBackend((config) =>
      config.url === '/keys/generate'
        ? ok(config, {
            algorithm: 'RSA', key_size: 2048, public_exponent: 65537, public_key_pem: publicKey, private_key_pem: privateKey,
            private_key_encrypted: false, fingerprint: 'cd'.repeat(32), created_at: '2026-11-27T10:00:00.000Z',
            warning: 'The private key is shown once and is NOT stored on the server.',
          }, {}, 201)
        : undefined,
    )
    const createUrl = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:key')
    const user = userEvent.setup()
    renderApp('/keys')
    await user.click(await screen.findByRole('button', { name: /Generate key pair/ }))
    const panel = await screen.findByTestId('generated-keys')
    expect(within(panel).getByLabelText('Public key PEM')).toHaveValue(publicKey)
    expect(within(panel).queryByLabelText('Private key PEM')).not.toBeInTheDocument()
    expect(panel).toHaveTextContent('You have not downloaded the private key yet')
    await user.click(within(panel).getByRole('button', { name: 'Reveal' }))
    expect(within(panel).getByLabelText('Private key PEM')).toHaveValue(privateKey)
    await user.click(within(panel).getByRole('button', { name: /Download public key/ }))
    await user.click(within(panel).getByRole('button', { name: /Download private key/ }))
    expect(createUrl).toHaveBeenCalledTimes(2)
    await waitFor(() => expect(panel).not.toHaveTextContent('You have not downloaded the private key yet'))
  })
})
