import { Package } from 'lucide-react'
import { Alert, KeyValueList } from './ui'
import { formatBytes, formatDateTime, groupHex } from '../utils/format'

/** Shows the (non-secret, authenticated) header of a selected .svault package. */
export default function PackagePreview({ preview }) {
  if (!preview) return null
  if (!preview.ok) {
    return (
      <Alert variant="danger" title="Invalid package">
        {preview.error}
      </Alert>
    )
  }
  const h = preview.header
  return (
    <div className="rounded-xl border border-line bg-surface-2/50 p-4" data-testid="package-preview">
      <p className="mb-1 flex items-center gap-2 text-sm font-semibold">
        <Package className="h-4 w-4 text-cyan-500" aria-hidden /> Package information
      </p>
      <p className="mb-2 text-xs text-muted">
        Read from the package header. The header is not encrypted, but it is authenticated: any change makes decryption fail.
      </p>
      <KeyValueList
        items={[
          { label: 'Format', value: `SVAULT v${preview.version}` },
          { label: 'Original file', value: h.originalFilename },
          { label: 'Original size', value: `${formatBytes(h.originalSize)} (${Number(h.originalSize).toLocaleString()} bytes)` },
          { label: 'Content type', value: h.contentType },
          { label: 'Encrypted', value: formatDateTime(h.createdAt) },
          { label: 'Encryption', value: h.encryptionAlgorithm },
          { label: 'Key wrapping', value: `${h.keyWrapAlgorithm} (RSA-${h.rsaKeySize})` },
          { label: 'Recipient key', value: groupHex(h.fingerprint), mono: true, hint: 'SHA-256 fingerprint' },
        ]}
      />
    </div>
  )
}
