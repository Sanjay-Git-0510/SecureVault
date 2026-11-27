// Client-side PEM format checks, run before submitting.
// These are only fast format checks: the backend parses the key and fully validates it
// (RSA, >= 2048 bits, consistent key material).

const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/

const LABEL_KINDS = {
  'PUBLIC KEY': 'public',
  'RSA PUBLIC KEY': 'public',
  'PRIVATE KEY': 'private',
  'RSA PRIVATE KEY': 'private',
  'ENCRYPTED PRIVATE KEY': 'private',
}

export const MAX_KEY_BYTES = 16 * 1024

export function inspectPem(text) {
  const trimmed = (text || '').replace(/^﻿/, '').trim()
  if (!trimmed) return { ok: false, kind: null, message: 'No key provided.' }
  if (new Blob([trimmed]).size > MAX_KEY_BYTES) {
    return { ok: false, kind: null, message: 'Key is larger than 16 KiB; this is not a PEM key.' }
  }
  const match = PEM_BLOCK.exec(trimmed)
  if (!match) {
    return {
      ok: false,
      kind: null,
      message: 'Not PEM format. Expected a "-----BEGIN … KEY-----" line and a matching "-----END … KEY-----" line.',
    }
  }
  const label = match[1]
  const kind = LABEL_KINDS[label]
  if (!kind) {
    return { ok: false, kind: null, label, message: `Unsupported PEM block "${label}". Expected an RSA public or private key.` }
  }
  const legacyEncrypted = /Proc-Type:\s*4,ENCRYPTED/.test(match[2])
  const body = match[2].replace(/^[A-Za-z-]+:.*$/gm, '').replace(/\s+/g, '')
  if (!body || body.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(body)) {
    return { ok: false, kind, label, message: 'The PEM body is not valid Base64. The key may be truncated or corrupted.' }
  }
  if (body.length < 200) {
    return { ok: false, kind, label, message: 'The key is too short to be an RSA key of 2048 bits or more.' }
  }
  const encrypted = label === 'ENCRYPTED PRIVATE KEY' || legacyEncrypted
  return {
    ok: true,
    kind,
    label,
    encrypted,
    message: `PEM ${kind} key detected${encrypted ? ' (passphrase-protected)' : ''}.`,
  }
}

/** Format check for a key that must be a specific kind ('public' | 'private'). */
export function checkPemFor(text, expected) {
  const info = inspectPem(text)
  if (!info.ok || !expected) return info
  if (expected === 'public' && info.kind === 'private') {
    return {
      ...info,
      ok: false,
      message: "This is a PRIVATE key. Encryption needs the recipient's PUBLIC key. Never share your private key.",
    }
  }
  if (expected === 'private' && info.kind === 'public') {
    return { ...info, ok: false, message: 'This is a PUBLIC key. Decryption needs the matching PRIVATE key.' }
  }
  return info
}
