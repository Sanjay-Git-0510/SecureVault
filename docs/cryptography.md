# SecureVault – Cryptographic Design

> Matches the implementation in `backend/app/crypto/`. All primitives come from PyCA
> `cryptography` 50.0.2 backed by OpenSSL 4.0.3. **No cryptographic algorithm is implemented by hand.**

## 1. Why hybrid cryptography?

| | AES-256-GCM (symmetric) | RSA-2048 OAEP (asymmetric) |
|---|---|---|
| Speed | Very fast (AES-NI); measured ~1.1 GiB/s at 5–20 MiB | Slow per operation; measured ~0.5 ms per private-key unwrap |
| Data size | Any size (whole file) | At most **190 bytes** per operation (2048-bit key, OAEP-SHA-256) |
| Key distribution | Hard: both sides need the same secret | Easy: the public key can be published |

SecureVault uses each for what it does well. **AES encrypts the file contents; RSA encrypts only
the 32-byte AES key.** PGP, S/MIME, age and TLS key transport use the same pattern.

## 2. Parameters

| Item | Value | Implementation |
|------|-------|----------------|
| Symmetric cipher | AES-256 in GCM mode | `AESGCM` (`aes_gcm.py`) |
| AES key | 256 bits, **new for every file** | `AESGCM.generate_key(bit_length=256)` (OS CSPRNG) |
| Nonce | 96 bits, new for every encryption | `os.urandom(12)` |
| Authentication tag | 128 bits | Split from the GCM output, stored separately |
| Associated data (AAD) | Canonical JSON of `format`, `version` and the **whole header** | `package.canonical_aad()` |
| Key wrapping | RSA-OAEP, SHA-256, MGF1-SHA-256, empty label | `rsa_keys._oaep()` |
| RSA generation | 2048 (default), 3072 or 4096 bits; e = 65537 | `rsa.generate_private_key` |
| Accepted RSA sizes | 2048 to 16384 bits; smaller keys are rejected (`WEAK_KEY`) | `_check_strength()` |
| Private key format | PKCS#8 PEM, optionally passphrase-encrypted (`BestAvailableEncryption`) | `generate_keypair()` |
| Key fingerprint | SHA-256 of the DER `SubjectPublicKeyInfo`, 64 lowercase hex characters | `rsa_keys.fingerprint()` |

**Nonce reuse is impossible by design.** Every file gets a brand-new random AES key, so each
(key, nonce) pair is used exactly once, and the random nonce is an independent second safeguard.

## 3. Encryption workflow

```mermaid
flowchart TD
    A["Original file, max 25 MiB"] --> B["Sanitise filename,<br/>detect content type"]
    PK["Recipient public key PEM"] --> PV["Load and validate:<br/>RSA, at least 2048 bits"]
    K["K = fresh random 256-bit AES key"] --> W["RSA-OAEP-SHA256 wrap K<br/>= encrypted_key"]
    PV --> W
    N["nonce = fresh random 96 bits"] --> H
    B --> H["Build header: filename, size, type,<br/>algorithms, rsa_key_size,<br/>recipient fingerprint, encrypted_key, nonce"]
    W --> H
    H --> AAD["AAD = canonical JSON of<br/>format + version + header"]
    A --> E["AES-256-GCM encrypt<br/>key K, nonce, plaintext, AAD"]
    K --> E
    AAD --> E
    E --> CT["ciphertext + 128-bit tag"]
    CT --> P[".svault JSON v1, Base64 fields"]
    H --> P
    K -. "discarded: never stored, logged or returned" .-> X(("x"))
```

Timing (`hybrid.py`): `rsa_ms` = OAEP wrap; `aes_ms` = GCM encryption; `crypto_ms` = key and
nonce generation, wrap, header, AAD and GCM; `packaging_ms` = JSON and Base64 serialisation.

## 4. Decryption and integrity workflow

```mermaid
flowchart TD
    S[".svault upload"] --> V{"Strict parse: UTF-8 JSON, no duplicate keys,<br/>exact fields and types, canonical Base64,<br/>nonce 12 B, tag 16 B, key length = rsa_key_size/8,<br/>ciphertext length = original_size"}
    V -- "fails" --> R1["MALFORMED_PACKAGE"]
    V -- "version is not 1" --> R0["UNSUPPORTED_VERSION"]
    V -- "ok" --> F["Compare private key's fingerprint<br/>with header fingerprint<br/>(diagnostic only, never a shortcut)"]
    F --> U["RSA-OAEP unwrap encrypted_key<br/>(always attempted)"]
    U -- "fails, fingerprint differed" --> R2["KEY_MISMATCH"]
    U -- "fails, fingerprint matched" --> R3["KEY_UNWRAP_FAILED"]
    U -- "ok" --> G["AES-256-GCM verify tag over<br/>ciphertext + AAD, then decrypt"]
    G -- "InvalidTag" --> R4["AUTHENTICATION_FAILED<br/>no plaintext released"]
    G -- "ok" --> OK["/decrypt: return the original file<br/>/integrity/check: verified=true, plaintext discarded"]
```

PyCA's `AESGCM.decrypt` checks the tag **before** returning any data. If the check fails it raises
`InvalidTag` and produces no bytes, so partial plaintext can never be released.

### The fingerprint check is never trusted on its own

| Situation | Fingerprint | RSA-OAEP unwrap | GCM tag | Result |
|---|---|---|---|---|
| Correct key, intact package | match | ✅ | ✅ | success |
| Wrong key | mismatch | ❌ (really attempted) | not run | `KEY_MISMATCH` |
| Wrong key, fingerprint forged to match it | match | ❌ | not run | `KEY_UNWRAP_FAILED` |
| Correct key, fingerprint field edited | mismatch | ✅ | ❌ (fingerprint is in the AAD) | `AUTHENTICATION_FAILED` |

All four rows are covered by unit tests (`tests/test_crypto_package_and_hybrid.py`), and the
last one also by the live integration test.

## 5. `.svault` package format, version 1

UTF-8 JSON (pretty-printed for readability). Binary values are standard, padded Base64 (RFC 4648).
Served as `application/vnd.securevault+json`.

```json
{
  "format": "SVAULT",
  "version": 1,
  "header": {
    "original_filename": "report.pdf",
    "original_size": 482113,
    "content_type": "application/pdf",
    "file_extension": ".pdf",
    "created_at": "2026-11-27T10:15:30Z",
    "encryption_algorithm": "AES-256-GCM",
    "key_wrap_algorithm": "RSA-OAEP-SHA256-MGF1SHA256",
    "rsa_key_size": 2048,
    "recipient_key_fingerprint": "9f2c…(64 hex chars)",
    "encrypted_key": "<Base64, rsa_key_size/8 bytes>",
    "nonce": "<Base64, 12 bytes>",
    "tag_length": 16
  },
  "ciphertext": "<Base64, exactly original_size bytes>",
  "tag": "<Base64, 16 bytes>"
}
```

### Schema rules enforced by `package.parse()`

| Field | Type | Rule |
|---|---|---|
| `format` | string | must equal `"SVAULT"` |
| `version` | integer (not boolean) | must be `1`, otherwise `UNSUPPORTED_VERSION` |
| `header` | object | exactly the 12 fields shown, no more, no fewer |
| `original_size`, `rsa_key_size`, `tag_length` | integer | size ≥ 0; RSA size 2048–16384 and a multiple of 8; tag length 16 |
| `encryption_algorithm` | string | `"AES-256-GCM"` |
| `key_wrap_algorithm` | string | `"RSA-OAEP-SHA256-MGF1SHA256"` |
| `recipient_key_fingerprint` | string | 64 lowercase hex characters |
| `encrypted_key`, `nonce`, `ciphertext`, `tag` | string | strict **canonical** Base64 with exact decoded lengths |
| top level | object | exactly `format`, `version`, `header`, `ciphertext`, `tag`; duplicate keys rejected |

### Header authentication (AAD)

```
AAD = json.dumps({"format": "SVAULT", "version": 1, "header": <header>},
                 sort_keys=True, separators=(",", ":"), ensure_ascii=True)
```

Because the **entire header**, including the recipient fingerprint, the wrapped key and the
nonce, is bound into GCM, any edit to it fails tag verification exactly like an edit to the
ciphertext. For example, renaming `report.pdf` to `invoice.exe` inside the package is detected.

**Why canonical Base64?** Decoders ignore the unused low bits of the last Base64 character, so
`…AA==` and `…AB==` can decode to the same bytes. Re-encoding the decoded value and comparing it
with the input rejects such variants. Every accepted character change therefore changes the
authenticated bytes.

## 6. Filename and metadata safety

Filenames come from the uploader, and on decryption from whoever created the package. They are
sanitised in `backend/app/core/security.py`:

1. Unicode NFC normalisation.
2. **Invisible Unicode format characters are removed** (categories Cf, Zl, Zp, Co, Cs). These
   include the **right-to-left override U+202E** (RTLO), bidi isolates and zero-width characters.
   Without this, `"‮gnp.exe"` would display as `exe.png`, which is extension spoofing. This
   was found and fixed during Phase 5 testing.
3. Only the final path component is kept (both `/` and `\`), which defeats `../../etc/passwd`
   and `..\..\Windows\…`.
4. Control characters (C0 and C1), and the characters `< > : " / \ | ? *`, are replaced with `_`.
5. Leading and trailing dots and spaces are stripped. Empty or all-dot names become `file`.
   Windows device names are prefixed (`CON.txt` becomes `_CON.txt`).
6. Names are limited to **200 UTF-8 bytes**, keeping the extension and never splitting a
   multi-byte character.

Downloads use `Content-Disposition: attachment; filename="<ASCII fallback>"; filename*=UTF-8''<encoded>`,
and decrypted files are always served as `application/octet-stream`; the original type is only
reported in `X-SecureVault-Content-Type`. The browser preview of a package header strips the same
invisible characters before display (`displaySafeName` in `frontend/src/utils/svault.js`).

## 7. Threat model

| Property | Provided? | How |
|----------|-----------|-----|
| Confidentiality of file contents | ✅ | AES-256-GCM |
| Confidentiality of the AES key | ✅ | RSA-OAEP; only the private-key holder can unwrap it |
| Integrity of ciphertext **and** header | ✅ | 128-bit GCM tag + AAD over the whole header |
| Detection of a wrong private key | ✅ | OAEP failure (the fingerprint only improves the message) |
| **Sender authenticity / non-repudiation** | ❌ | Anyone with the recipient's *public* key can create a valid package. Needs digital signatures. |
| Confidentiality of metadata | ❌ | Filename, size, type and recipient fingerprint are readable (authenticated, not encrypted) |
| Forward secrecy | ❌ | A leaked private key decrypts every package ever sent to it |

## 8. Honest limitations of this academic prototype

1. **Private keys are processed by the local backend.** For decryption and integrity checks, the
   private key PEM (and passphrase) is sent over localhost to FastAPI, used in memory for that one
   request, and never stored or logged. Tests verify this for the SQLite file, server logs and
   application logs. It is still **not end-to-end**: a production design would decrypt in the
   browser with WebCrypto, which supports AES-GCM with AAD and RSA-OAEP-SHA-256. The `.svault`
   format and the framework-free `app/crypto/` package were designed to allow that move.
2. **Plain HTTP on localhost.** Any deployment beyond `127.0.0.1` must use HTTPS (TLS-terminating
   reverse proxy). Otherwise keys and files would cross the network unencrypted.
3. **Memory-bound processing.** Whole files (≤ 25 MiB) are processed in memory, and uploads are kept
   in memory deliberately so plaintext never reaches OS temp files. Larger files would need chunked
   or streaming AEAD (for example the STREAM construction).
4. **Python cannot reliably wipe memory.** Key references are dropped promptly, but copies may stay
   in memory until garbage collection.
5. **No PKI, user accounts, key revocation or hardware-backed key storage (HSM/TPM).** Users must
   exchange public keys out-of-band and compare fingerprints themselves.
6. **Base64 overhead.** Packages are about 33.4% larger than the original file. The format favours
   readability (useful for the tampering demo) over compactness.
7. **No rate limiting or authentication on the API.** That is acceptable only because it binds to
   localhost.
