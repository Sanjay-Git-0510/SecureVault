import { useMemo, useState } from 'react'
import toast from 'react-hot-toast'
import { CheckCircle2, Download, FileLock2, FileText, Lock, RotateCcw } from 'lucide-react'
import FileDropzone from '../components/FileDropzone'
import KeyInput from '../components/KeyInput'
import { Alert, Card, KeyValueList, PageHeader, ProgressBar, Spinner } from '../components/ui'
import { useHealth } from '../hooks/useHealth'
import { useTransfer } from '../hooks/useTransfer'
import { encryptFile } from '../services/api'
import { checkPemFor } from '../utils/pem'
import { downloadBlob, downloadText } from '../utils/download'
import { buildEncryptionReport } from '../utils/report'
import { formatBytes, formatMs, groupHex } from '../utils/format'

const STEPS = [
  'A fresh, cryptographically random 256-bit AES key is generated for this file.',
  'A fresh 96-bit nonce is generated (never reused).',
  "The AES key is encrypted with the recipient's RSA public key (RSA-OAEP, SHA-256, MGF1-SHA-256).",
  'The file is encrypted with AES-256-GCM. The package header (filename, size, algorithms, wrapped key, recipient fingerprint) is authenticated as associated data.',
  'Everything is packed into a versioned .svault JSON container. The plaintext AES key is discarded and never stored.',
]

export default function EncryptPage() {
  const { limits } = useHealth()
  const transfer = useTransfer()
  const [file, setFile] = useState(null)
  const [keyText, setKeyText] = useState('')
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)

  const keyCheck = useMemo(() => (keyText ? checkPemFor(keyText, 'public') : null), [keyText])
  const problems = []
  if (!file) problems.push('Select a file to encrypt.')
  if (!keyText) problems.push("Provide the recipient's public key.")
  else if (!keyCheck?.ok) problems.push('Fix the public key format.')
  const canSubmit = problems.length === 0 && !transfer.busy

  async function onSubmit(event) {
    event.preventDefault()
    if (!canSubmit) return
    setError(null)
    setResult(null)
    transfer.start()
    try {
      const res = await encryptFile({
        file,
        publicKeyPem: keyText,
        onUploadProgress: transfer.onUploadProgress,
        onDownloadProgress: transfer.onDownloadProgress,
      })
      setResult({ ...res, sourceName: file.name })
      toast.success(`Encrypted ${file.name} in ${formatMs(res.meta.cryptoMs)}`)
    } catch (err) {
      setError(err)
      toast.error(err.message)
    } finally {
      transfer.reset()
    }
  }

  function resetAll() {
    setFile(null)
    setKeyText('')
    setResult(null)
    setError(null)
  }

  const meta = result?.meta
  const overhead = meta?.originalSize ? ((meta.packageSize / meta.originalSize - 1) * 100).toFixed(1) : null

  return (
    <div>
      <PageHeader
        icon={FileLock2}
        title="Encrypt File"
        description="Hybrid encryption: AES-256-GCM protects the file, RSA-OAEP protects the AES key."
      />
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-6 xl:col-span-2">
          <Card title="1. File and recipient" icon={Lock}>
            <form onSubmit={onSubmit} className="space-y-5" noValidate>
              <FileDropzone
                label="File to encrypt"
                file={file}
                onChange={(f) => {
                  setFile(f)
                  setResult(null)
                }}
                maxSize={limits.max_file_size}
                hint={`Any file type · maximum ${formatBytes(limits.max_file_size)} · empty files allowed`}
                disabled={transfer.busy}
                testId="encrypt-file"
              />
              <KeyInput
                label="Recipient public key (PEM)"
                expected="public"
                value={keyText}
                onChange={setKeyText}
                disabled={transfer.busy}
                testId="encrypt-key"
              />

              {transfer.view && <ProgressBar value={transfer.view.value} label={transfer.view.label} />}

              {error && (
                <Alert variant="danger" title={`Encryption failed (${error.code})`}>
                  {error.message}
                </Alert>
              )}

              <div className="flex flex-wrap items-center gap-3">
                <button type="submit" className="btn btn-primary" disabled={!canSubmit}>
                  {transfer.busy ? <Spinner label="Encrypting…" /> : (<><Lock className="h-4 w-4" /> Encrypt file</>)}
                </button>
                {(file || keyText || result) && !transfer.busy && (
                  <button type="button" className="btn btn-ghost" onClick={resetAll}>
                    <RotateCcw className="h-4 w-4" /> Reset
                  </button>
                )}
                {!canSubmit && !transfer.busy && <p className="text-xs text-muted">{problems[0]}</p>}
              </div>
            </form>
          </Card>

          {result && (
            <Card
              title="2. Encrypted package ready"
              icon={CheckCircle2}
              subtitle="The .svault file can only be decrypted with the matching private key."
              actions={
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-600 dark:text-emerald-400">
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden /> Encrypted
                </span>
              }
            >
              <div data-testid="encrypt-result">
                <KeyValueList
                  items={[
                    { label: 'Package file', value: result.filename },
                    { label: 'Algorithm', value: meta.algorithm },
                    { label: 'Detected file type', value: meta.fileDescription ? `${meta.fileDescription} (${meta.contentType})` : meta.contentType },
                    { label: 'Original size', value: formatBytes(meta.originalSize) },
                    { label: 'Package size', value: `${formatBytes(meta.packageSize)}${overhead !== null ? ` (+${overhead}% Base64/JSON overhead)` : ''}` },
                    { label: 'Encryption time', value: formatMs(meta.cryptoMs), hint: 'Crypto only (server)' },
                    { label: 'AES-256-GCM / RSA-OAEP', value: `${formatMs(meta.aesMs)} / ${formatMs(meta.rsaMs)}`, hint: 'Breakdown' },
                    { label: 'Server total', value: formatMs(meta.totalMs), hint: 'Excludes upload/download' },
                    { label: 'Recipient key', value: groupHex(meta.fingerprint), mono: true, hint: 'SHA-256 fingerprint' },
                    { label: 'Operation ID', value: meta.operationId, mono: true },
                  ]}
                />
                <div className="mt-5 flex flex-wrap gap-3">
                  <button type="button" className="btn btn-primary" onClick={() => downloadBlob(result.blob, result.filename)}>
                    <Download className="h-4 w-4" /> Download .svault package
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => downloadText(buildEncryptionReport({ ...meta, filename: result.filename }, { name: result.sourceName }), `encryption-report-${meta.operationId?.slice(0, 8)}.txt`)}
                  >
                    <FileText className="h-4 w-4" /> Download report
                  </button>
                </div>
              </div>
            </Card>
          )}
        </div>

        <div className="space-y-6">
          <Card title="What happens when you encrypt" icon={FileLock2}>
            <ol className="space-y-3 text-sm">
              {STEPS.map((step, i) => (
                <li key={step} className="flex gap-3">
                  <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-blue-500/10 text-xs font-semibold text-blue-500">
                    {i + 1}
                  </span>
                  <span className="text-fg/85">{step}</span>
                </li>
              ))}
            </ol>
          </Card>
          <Alert variant="info" title="Why hybrid?">
            AES is fast enough to encrypt the whole file. RSA can only encrypt a few hundred bytes, so it protects just the 32-byte AES key.
          </Alert>
        </div>
      </div>
    </div>
  )
}
