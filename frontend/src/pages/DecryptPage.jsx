import { useMemo, useState } from 'react'
import toast from 'react-hot-toast'
import { Download, FileKey2, FileText, KeyRound, Package, RotateCcw, ShieldCheck, Unlock } from 'lucide-react'
import AuthStatus from '../components/AuthStatus'
import FileDropzone from '../components/FileDropzone'
import KeyInput from '../components/KeyInput'
import PackagePreview from '../components/PackagePreview'
import PassphraseField from '../components/PassphraseField'
import { Alert, Card, KeyValueList, PageHeader, ProgressBar, Spinner } from '../components/ui'
import { useHealth } from '../hooks/useHealth'
import { useTransfer } from '../hooks/useTransfer'
import { usePackageFile } from '../hooks/usePackageFile'
import { decryptFile } from '../services/api'
import { checkPemFor } from '../utils/pem'
import { downloadBlob, downloadText } from '../utils/download'
import { buildDecryptionReport } from '../utils/report'
import { formatBytes, formatMs, groupHex } from '../utils/format'

const FAILURE_TITLES = {
  AUTHENTICATION_FAILED: 'Authentication failed: decryption rejected',
  KEY_MISMATCH: 'Wrong private key',
  KEY_UNWRAP_FAILED: 'AES key could not be unwrapped',
  MALFORMED_PACKAGE: 'Invalid .svault package',
  UNSUPPORTED_VERSION: 'Unsupported package version',
  PASSPHRASE_REQUIRED: 'Passphrase required',
  INVALID_PRIVATE_KEY: 'Invalid private key',
}

export default function DecryptPage() {
  const { limits } = useHealth()
  const transfer = useTransfer()
  const { packageFile, preview, select } = usePackageFile()
  const [keyText, setKeyText] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)

  const keyCheck = useMemo(() => (keyText ? checkPemFor(keyText, 'private') : null), [keyText])
  const needsPassphrase = keyCheck?.encrypted || error?.code === 'PASSPHRASE_REQUIRED'
  const problems = []
  if (!packageFile) problems.push('Select a .svault package.')
  else if (preview && !preview.ok) problems.push('The selected file is not a valid package.')
  if (!keyText) problems.push('Provide your private key.')
  else if (!keyCheck?.ok) problems.push('Fix the private key format.')
  if (needsPassphrase && !passphrase) problems.push('Enter the private key passphrase.')
  const canSubmit = problems.length === 0 && !transfer.busy && (preview === null || preview.ok)

  async function onSubmit(event) {
    event.preventDefault()
    if (!canSubmit) return
    setError(null)
    setResult(null)
    transfer.start()
    try {
      const res = await decryptFile({
        packageFile,
        privateKeyPem: keyText,
        passphrase: needsPassphrase ? passphrase : undefined,
        onUploadProgress: transfer.onUploadProgress,
        onDownloadProgress: transfer.onDownloadProgress,
      })
      setResult({ ...res, packageName: packageFile.name })
      toast.success(`Authenticated and decrypted ${res.filename}`)
    } catch (err) {
      setError(err)
      toast.error(err.message)
    } finally {
      transfer.reset()
    }
  }

  function resetAll() {
    select(null)
    setKeyText('')
    setPassphrase('')
    setResult(null)
    setError(null)
  }

  const meta = result?.meta
  const cryptoFailure = error && ['AUTHENTICATION_FAILED', 'KEY_MISMATCH', 'KEY_UNWRAP_FAILED'].includes(error.code)

  return (
    <div>
      <PageHeader
        icon={FileKey2}
        title="Decrypt File"
        description="Unwrap the AES key with your RSA private key, verify the AES-GCM tag, and recover the original file."
      />
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-6 xl:col-span-2">
          <Card title="1. Package and private key" icon={Unlock}>
            <form onSubmit={onSubmit} className="space-y-5" noValidate>
              <FileDropzone
                label="Encrypted package (.svault)"
                file={packageFile}
                onChange={(f) => {
                  select(f)
                  setResult(null)
                  setError(null)
                }}
                accept=".svault,application/json,application/vnd.securevault+json"
                maxSize={limits.max_package_size}
                hint={`.svault files up to ${formatBytes(limits.max_package_size)}`}
                icon={Package}
                disabled={transfer.busy}
                testId="decrypt-package"
              />
              <PackagePreview preview={preview} />
              <KeyInput
                label="Your private key (PEM)"
                expected="private"
                value={keyText}
                onChange={setKeyText}
                disabled={transfer.busy}
                testId="decrypt-key"
              />
              {needsPassphrase && (
                <PassphraseField value={passphrase} onChange={setPassphrase} disabled={transfer.busy} hint="This private key is passphrase-protected." />
              )}
              <Alert variant="warning" title="Private key handling (academic prototype)">
                Your private key is sent to the <strong>local</strong> SecureVault backend over localhost, used in memory for this one request,
                and never stored or logged. A production system would decrypt in the browser instead.
              </Alert>

              {transfer.view && <ProgressBar value={transfer.view.value} label={transfer.view.label} />}

              <div className="flex flex-wrap items-center gap-3">
                <button type="submit" className="btn btn-primary" disabled={!canSubmit}>
                  {transfer.busy ? <Spinner label="Decrypting…" /> : (<><KeyRound className="h-4 w-4" /> Decrypt file</>)}
                </button>
                {(packageFile || keyText || result || error) && !transfer.busy && (
                  <button type="button" className="btn btn-ghost" onClick={resetAll}>
                    <RotateCcw className="h-4 w-4" /> Reset
                  </button>
                )}
                {!canSubmit && !transfer.busy && <p className="text-xs text-muted">{problems[0]}</p>}
              </div>
            </form>
          </Card>

          {error && (
            cryptoFailure ? (
              <AuthStatus ok={false} title={FAILURE_TITLES[error.code]}>
                <p>{error.message}</p>
                <p className="mt-2 text-xs text-muted">No decrypted data was released. Error code: {error.code}</p>
              </AuthStatus>
            ) : (
              <Alert variant="danger" title={FAILURE_TITLES[error.code] || `Decryption failed (${error.code})`}>
                {error.message}
              </Alert>
            )
          )}

          {result && (
            <Card title="2. File recovered" icon={ShieldCheck}>
              <div className="space-y-5" data-testid="decrypt-result">
                <AuthStatus ok title="Authentication successful">
                  The AES-256-GCM tag verified, so the ciphertext and header were not modified. The original file has been recovered.
                </AuthStatus>
                <KeyValueList
                  items={[
                    { label: 'Recovered file', value: result.filename },
                    { label: 'Size', value: formatBytes(meta.originalSize) },
                    { label: 'Content type', value: meta.contentType },
                    { label: 'Algorithm', value: meta.algorithm },
                    { label: 'Decryption time', value: formatMs(meta.cryptoMs), hint: 'Crypto only (server)' },
                    { label: 'RSA-OAEP / AES-256-GCM', value: `${formatMs(meta.rsaMs)} / ${formatMs(meta.aesMs)}`, hint: 'Unwrap / verify + decrypt' },
                    { label: 'Server total', value: formatMs(meta.totalMs), hint: 'Excludes upload/download' },
                    { label: 'Package size', value: formatBytes(meta.packageSize) },
                    { label: 'Recipient key', value: groupHex(meta.fingerprint), mono: true },
                    { label: 'Operation ID', value: meta.operationId, mono: true },
                  ]}
                />
                <div className="flex flex-wrap gap-3">
                  <button type="button" className="btn btn-primary" onClick={() => downloadBlob(result.blob, result.filename)}>
                    <Download className="h-4 w-4" /> Download {result.filename}
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => downloadText(buildDecryptionReport({ ...meta, filename: result.filename }, result.packageName), `decryption-report-${meta.operationId?.slice(0, 8)}.txt`)}
                  >
                    <FileText className="h-4 w-4" /> Download report
                  </button>
                </div>
              </div>
            </Card>
          )}
        </div>

        <div className="space-y-6">
          <Card title="Decryption steps" icon={FileKey2}>
            <ol className="list-decimal space-y-2 pl-5 text-sm text-fg/85">
              <li>Validate the package structure and version.</li>
              <li>Check that your key matches the recipient fingerprint (this only improves the error message).</li>
              <li>Unwrap the AES key with RSA-OAEP (SHA-256).</li>
              <li>Verify the 128-bit AES-GCM tag over the ciphertext <em>and</em> header.</li>
              <li>Release the plaintext only if verification succeeds.</li>
            </ol>
          </Card>
          <Alert variant="info" title="No partial output">
            If authentication fails, SecureVault returns an error and no decrypted bytes at all, not even a partial file.
          </Alert>
        </div>
      </div>
    </div>
  )
}
