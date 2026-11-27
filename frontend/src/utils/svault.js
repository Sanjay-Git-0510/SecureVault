// Reads the (non-secret) header of a .svault package in the browser for a preview.
// No decryption happens here. Full structural validation and authentication
// are always done by the backend.

// The header is written by whoever created the package. Strip control and invisible
// bidi/format characters before display, so "\u202egnp.exe" cannot show as "exe.png".
export function displaySafeName(name) {
  return String(name ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, '')
}

const REQUIRED_HEADER_FIELDS = [
  'original_filename', 'original_size', 'content_type', 'encryption_algorithm',
  'key_wrap_algorithm', 'rsa_key_size', 'recipient_key_fingerprint', 'encrypted_key', 'nonce',
]

export async function readPackageHeader(file) {
  let doc
  try {
    doc = JSON.parse(await file.text())
  } catch {
    return { ok: false, error: 'This file is not valid JSON, so it is not a .svault package.' }
  }
  if (!doc || typeof doc !== 'object' || doc.format !== 'SVAULT') {
    return { ok: false, error: 'Not a SecureVault package (missing "format": "SVAULT").' }
  }
  if (doc.version !== 1) {
    return { ok: false, error: `Unsupported package version ${JSON.stringify(doc.version)} (supported: 1).` }
  }
  const header = doc.header
  const missing = REQUIRED_HEADER_FIELDS.filter((f) => !(header && f in header))
  if (missing.length) return { ok: false, error: `Package header is missing: ${missing.join(', ')}.` }
  if (typeof doc.ciphertext !== 'string' || typeof doc.tag !== 'string') {
    return { ok: false, error: 'Package is missing its ciphertext or authentication tag.' }
  }
  return {
    ok: true,
    version: doc.version,
    header: {
      originalFilename: displaySafeName(header.original_filename),
      originalSize: header.original_size,
      contentType: header.content_type,
      fileExtension: header.file_extension,
      createdAt: header.created_at,
      encryptionAlgorithm: header.encryption_algorithm,
      keyWrapAlgorithm: header.key_wrap_algorithm,
      rsaKeySize: header.rsa_key_size,
      fingerprint: header.recipient_key_fingerprint,
      tagLength: header.tag_length,
    },
  }
}
