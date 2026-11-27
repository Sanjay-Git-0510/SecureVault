import { useMemo, useState } from 'react'
import toast from 'react-hot-toast'
import { CheckCircle2, CircleDashed, FileText, Info, Package, RotateCcw, ShieldCheck, XCircle } from 'lucide-react'
import FileDropzone from '../components/FileDropzone'
import KeyInput from '../components/KeyInput'
import PackagePreview from '../components/PackagePreview'
import PassphraseField from '../components/PassphraseField'
import { Alert, Card, KeyValueList, PageHeader, ProgressBar, Spinner } from '../components/ui'
import AuthStatus from '../components/AuthStatus'
import { useHealth } from '../hooks/useHealth'
import { useTransfer } from '../hooks/useTransfer'
import { usePackageFile } from '../hooks/usePackageFile'
import { checkIntegrity } from '../services/api'
import { checkPemFor } from '../utils/pem'
import { downloadText } from '../utils/download'
import { buildIntegrityReport } from '../utils/report'
import { formatBytes, formatMs } from '../utils/format'

function CheckRow({ check }) {
  const Icon = check.passed === null ? CircleDashed : check.passed ? CheckCircle2 : XCircle
  const color = check.passed === null ? 'text-muted' : check.passed ? 'text-good' : 'text-critical'
  const word = check.passed === null ? 'Not run' : check.passed ? 'Pass' : 'Fail'
  return (
    <li className="flex items-start gap-3 py-2.5">
      <Icon className={`mt-0.5 h-5 w-5 shrink-0 ${color}`} aria-hidden />
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium">{check.name}</p>
        {check.detail && <p className="text-xs text-muted">{check.detail}</p>}
      </div>
      <span className={`text-xs font-semibold uppercase ${color}`}>{word}</span>
    </li>
  )
}

export default function IntegrityPage() {
  const { limits } = useHealth()
  const transfer = useTransfer()
  const { packageFile, preview, select } = usePackageFile()
  const [keyText, setKeyText] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)

  const keyCheck = useMemo(() => (keyText ? checkPemFor(keyText, 'private') : null), [keyText])
  const needsPassphrase = keyCheck?.encrypted || error?.code === 'PASSPHRASE_REQUIRED'
  const canSubmit = !!packageFile && !!keyCheck?.ok && (!needsPassphrase || !!passphrase) && !transfer.busy

  async function onSubmit(event) {
    event.preventDefault()
    if (!canSubmit) return
    setError(null)
    setResult(null)
    transfer.start()
    try {
      const res = await checkIntegrity({
        packageFile,
        privateKeyPem: keyText,
        passphrase: needsPassphrase ? passphrase : undefined,
        onUploadProgress: transfer.onUploadProgress,
      })
      setResult({ ...res, packageName: packageFile.name })
      if (res.verified) toast.success('Integrity verified: AES-GCM authentication passed')
      else toast.error(`Integrity check failed: ${res.status}`)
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

  return (
    <div>
      <PageHeader
        icon={ShieldCheck}
        title="Integrity Verification"
        description="Runs the real RSA-OAEP unwrap and AES-256-GCM tag verification. The decrypted data is discarded, never returned."
      />
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
        <div className="space-y-6 xl:col-span-2">
          <Card title="Verify a package" icon={ShieldCheck}>
            <form onSubmit={onSubmit} className="space-y-5" noValidate>
              <FileDropzone
                label="Encrypted package (.svault)"
                file={packageFile}
                onChange={(f) => {
                  select(f)
                  setResult(null)
                }}
                accept=".svault,application/json,application/vnd.securevault+json"
                maxSize={limits.max_package_size}
                icon={Package}
                disabled={transfer.busy}
                hint="Even a modified or corrupted package can be checked: that is the point."
                testId="integrity-package"
              />
              {preview && !preview.ok ? (
                <Alert variant="warning" title="The package header could not be read in the browser">
                  {preview.error} You can still run the check: the server will report exactly what fails.
                </Alert>
              ) : (
                <PackagePreview preview={preview} />
              )}
              <KeyInput label="Matching private key (PEM)" expected="private" value={keyText} onChange={setKeyText} disabled={transfer.busy} testId="integrity-key" />
              {needsPassphrase && <PassphraseField value={passphrase} onChange={setPassphrase} disabled={transfer.busy} />}

              {transfer.view && <ProgressBar value={transfer.view.value} label={transfer.view.label} />}
              {error && (
                <Alert variant="danger" title={`Check could not run (${error.code})`}>
                  {error.message}
                </Alert>
              )}

              <div className="flex flex-wrap items-center gap-3">
                <button type="submit" className="btn btn-primary" disabled={!canSubmit}>
                  {transfer.busy ? <Spinner label="Verifying…" /> : (<><ShieldCheck className="h-4 w-4" /> Verify integrity</>)}
                </button>
                {(packageFile || keyText || result) && !transfer.busy && (
                  <button type="button" className="btn btn-ghost" onClick={resetAll}>
                    <RotateCcw className="h-4 w-4" /> Reset
                  </button>
                )}
              </div>
            </form>
          </Card>

          {result && (
            <Card title="Verification result" icon={result.verified ? CheckCircle2 : XCircle}
              actions={
                <button type="button" className="btn btn-secondary py-1.5 text-xs"
                  onClick={() => downloadText(buildIntegrityReport(result, result.packageName), `integrity-report-${result.operation_id.slice(0, 8)}.txt`)}>
                  <FileText className="h-3.5 w-3.5" /> Report
                </button>
              }
            >
              <div className="space-y-5" data-testid="integrity-result">
                {result.verified ? (
                  <AuthStatus ok title="Authentication successful">
                    <ul className="list-disc space-y-0.5 pl-5">
                      <li>Encrypted data passed AES-256-GCM authentication.</li>
                      <li>No modification was detected by the GCM authentication check (ciphertext and header).</li>
                    </ul>
                  </AuthStatus>
                ) : (
                  <AuthStatus ok={false} title="Authentication failed">
                    <ul className="list-disc space-y-0.5 pl-5">
                      <li>The data may have been modified or corrupted, or the supplied key may be incorrect.</li>
                      <li>Decryption rejected. No plaintext was produced.</li>
                    </ul>
                    <p className="mt-2 text-xs text-muted">
                      {result.status}: {result.message}
                    </p>
                  </AuthStatus>
                )}
                <div>
                  <p className="mb-1 text-sm font-semibold">Verification steps</p>
                  <ul className="divide-y divide-line">
                    {result.checks.map((c) => (
                      <CheckRow key={c.name} check={c} />
                    ))}
                  </ul>
                </div>
                <KeyValueList
                  items={[
                    result.package && { label: 'Original file', value: result.package.original_filename },
                    result.package && { label: 'Original size', value: formatBytes(result.package.original_size) },
                    { label: 'Verification time', value: formatMs(result.duration_ms), hint: 'Crypto only (server)' },
                    { label: 'Server total', value: formatMs(result.total_ms), hint: 'Excludes upload' },
                    { label: 'Operation ID', value: result.operation_id, mono: true },
                  ]}
                />
              </div>
            </Card>
          )}
        </div>

        <div className="space-y-6">
          <Alert variant="warning" title="What AES-GCM does not prove">
            AES-GCM authentication shows that the package was not modified by anyone who lacks the key. It does <strong>not</strong> establish
            the identity of the sender: anyone with your public key can create a valid package. Sender authentication needs digital
            signatures (for example RSA-PSS or Ed25519), which are planned as a future enhancement.
          </Alert>
          <Card title="Demonstrating tampering" icon={Info}>
            <ol className="list-decimal space-y-2 pl-5 text-sm text-fg/85">
              <li>Encrypt any file and download the .svault package.</li>
              <li>Open it in a text editor and change one character inside <code className="mono">"ciphertext"</code>, or rename
                <code className="mono"> "original_filename"</code>.</li>
              <li>Save the file and verify it here with the correct private key.</li>
              <li>The GCM tag check fails and the package is rejected.</li>
            </ol>
          </Card>
        </div>
      </div>
    </div>
  )
}
