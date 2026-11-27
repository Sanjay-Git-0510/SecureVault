# SecureVault – API Reference

> Verified against the final implementation (FastAPI OpenAPI schema plus source) and exercised by
> `backend/tests/` and `scripts/integration_test.py`.

- **Base URL:** `http://127.0.0.1:8000/api`. From the browser it is `/api` through the Vite proxy on `:5173`.
- **Interactive docs:** Swagger UI at `http://127.0.0.1:8000/docs`, ReDoc at `/redoc`, schema at `/openapi.json`.
- **Format:** JSON fields are `snake_case`. Timestamps are ISO-8601 UTC with milliseconds and `Z`, e.g. `2026-11-27T10:15:30.123Z`.
- **Caching:** every `/api/` response carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `X-Frame-Options: DENY`.

## Endpoint summary

| Method | Path | Success | Purpose |
|--------|------|---------|---------|
| GET | `/api/health` | 200 | Service status, limits, algorithms |
| GET | `/api/stats` | 200 | Dashboard statistics |
| POST | `/api/keys/generate` | 201 | Generate an RSA key pair (not stored) |
| POST | `/api/keys/validate` | 200 | Validate a public or private PEM key |
| POST | `/api/encrypt` | 200 | Encrypt a file, return the `.svault` package |
| POST | `/api/decrypt` | 200 | Verify and decrypt a package, return the original file |
| POST | `/api/integrity/check` | 200 | Full RSA-OAEP plus AES-GCM verification, plaintext discarded |
| GET | `/api/history` | 200 | Filterable, paginated activity list |
| GET | `/api/history/{operation_id}` | 200 / 404 | One activity record |
| DELETE | `/api/history` | 200 | Delete all activity records |
| GET | `/api/performance` | 200 | Timing points from real user operations |
| GET | `/api/performance/benchmarks` | 200 | Stored benchmark runs |
| POST | `/api/performance/benchmarks` | 201 | Run a new benchmark experiment |

## Errors

Every error, from validation, crypto, size limits or unexpected failures, uses one format and
never includes a stack trace or echoes submitted values (keys, passphrases):

```json
{ "error": { "code": "AUTHENTICATION_FAILED", "message": "Authentication failed: the AES-GCM tag did not verify. ..." } }
```

| Status | Codes | When |
|--------|-------|------|
| 400 | `INVALID_PUBLIC_KEY`, `INVALID_PRIVATE_KEY`, `INVALID_KEY` | Not PEM, corrupted, wrong key kind (public vs private), non-RSA, or larger than 16384 bits |
| 400 | `WEAK_KEY` | RSA key smaller than 2048 bits |
| 400 | `PASSPHRASE_REQUIRED` | Encrypted private key sent without a passphrase (a wrong passphrase gives `INVALID_PRIVATE_KEY`) |
| 400 | `MALFORMED_PACKAGE`, `UNSUPPORTED_VERSION` | Package fails strict parsing / version is not 1 (`/api/decrypt`) |
| 400 | `KEY_MISMATCH`, `KEY_UNWRAP_FAILED` | RSA-OAEP could not unwrap the AES key (`/api/decrypt`) |
| 400 | `AUTHENTICATION_FAILED` | AES-GCM tag did not verify. **No plaintext bytes are returned.** (`/api/decrypt`) |
| 400 | `BAD_REQUEST` | Unparseable multipart body |
| 404 | `NOT_FOUND` | Unknown operation ID or route |
| 405 | `METHOD_NOT_ALLOWED` | Wrong HTTP method |
| 413 | `FILE_TOO_LARGE`, `PACKAGE_TOO_LARGE`, `KEY_TOO_LARGE` | A field exceeded its exact limit (recorded as a `FAILED` activity for file and package uploads) |
| 413 | `PAYLOAD_TOO_LARGE` | Whole request rejected by the streaming body limit before the handler ran (not recorded) |
| 422 | `VALIDATION_ERROR` | Missing or invalid fields, empty forms, both or neither key inputs, `date_from > date_to`, invalid JSON |
| 500 | `INTERNAL_ERROR` | Unexpected server error. Generic message only |

**Codes produced outside the backend:**
- **Vite dev proxy** (`frontend/vite.config.js`):
  - `BACKEND_UNREACHABLE` (502) when the backend is down.
  - `PAYLOAD_TOO_LARGE` (413) when the backend closes the connection during an oversized upload.
  - `TIMEOUT` and `PROXY_ERROR` (502).
- **Frontend client** (`src/utils/apiError.js`): `NETWORK_ERROR`, `TIMEOUT`, `CANCELLED`,
  `CLIENT_ERROR`, and `HTTP_<status>` for responses without the JSON error format.

## Size limits (enforced while the upload streams in)

| Endpoint | Whole-request limit | Field limit (read in 1 MiB chunks) |
|----------|---------------------|------------------------------------|
| `POST /api/encrypt` | 26,296,320 B (25 MiB + 16 KiB + 64 KiB) | `file` ≤ 26,214,400 B (25 MiB, inclusive) → `FILE_TOO_LARGE` |
| `POST /api/decrypt`, `POST /api/integrity/check` | 35,099,992 B | `package` ≤ 35,018,072 B → `PACKAGE_TOO_LARGE` |
| all other endpoints | 1,048,576 B | keys ≤ 16,384 B → `KEY_TOO_LARGE` |

An oversized `Content-Length` is rejected immediately. Chunked uploads are counted as they
arrive and reading stops at the limit. A 25 MiB file produces a package of about 33.3 MiB, which
fits (tested). Multipart forms are limited to 2 files, 4 text fields and 64 KiB per text field.

---

## Health

### `GET /api/health`
```json
{
  "status": "ok",
  "app": "SecureVault",
  "version": "1.0.0",
  "crypto_backend": "OpenSSL 4.0.3 29 Sep 2026",
  "database": "ok",
  "limits": { "max_file_size": 26214400, "max_package_size": 35018072, "max_key_size": 16384 },
  "algorithms": {
    "symmetric": "AES-256-GCM",
    "key_wrap": "RSA-OAEP-SHA256-MGF1SHA256",
    "min_rsa_bits": 2048,
    "generation_sizes": [2048, 3072, 4096]
  }
}
```
`status` is `"degraded"` and `database` is `"unavailable"` if the database query fails.

## Dashboard

### `GET /api/stats`
Computed from `activities` only; benchmark runs never affect it.
```json
{
  "total_operations": 29, "total_encrypted": 5, "total_decrypted": 5,
  "successful_operations": 14, "failed_operations": 15,
  "successful_encryptions": 5, "failed_encryptions": 0,
  "successful_decryptions": 5, "failed_decryptions": 8,
  "integrity_passed": 1, "integrity_failed": 7, "keys_generated": 3,
  "total_bytes_encrypted": 12650195, "total_bytes_decrypted": 12650195,
  "avg_encrypt_ms": 2.526, "avg_decrypt_ms": 1.481,
  "activity_by_day": [ { "date": "2026-11-27", "encrypt": 5, "decrypt": 5, "integrity": 1, "failed": 15 } ],
  "size_buckets": [ { "bucket": "< 100 KB", "count": 4 }, { "bucket": "100 KB – 1 MB", "count": 0 },
                    { "bucket": "1 – 10 MB", "count": 0 }, { "bucket": "> 10 MB", "count": 1 } ],
  "last_operation_at": "2026-11-27T15:11:…Z",
  "measurement_scope": "Cryptographic processing time only, measured on the server with time.perf_counter_ns. Excludes file upload/download and network transfer."
}
```
- `activity_by_day` always has 14 zero-filled UTC days. `failed` counts failures of every operation type.
- `integrity_failed` counts only checks that **ran and failed** (`MALFORMED_PACKAGE`, `UNSUPPORTED_VERSION`, `KEY_MISMATCH`, `KEY_UNWRAP_FAILED`, `AUTHENTICATION_FAILED`). A check that could not run because the private key was unusable counts only in `failed_operations`.
- Averages cover `SUCCESS` rows only and are `null` when there are none.

The counter values above are the real ones from the recorded integration run of 2026-11-27 (see [testing.md](testing.md)).

## Key management

### `POST /api/keys/generate` → 201
Body (JSON, optional; an empty body means RSA-2048 with no passphrase):
```json
{ "key_size": 2048, "passphrase": "optional, 8–1024 characters" }
```
`key_size` must be one of 2048, 3072 or 4096 (anything else gives 422). An empty-string passphrase
is treated as none.
```json
{
  "algorithm": "RSA", "key_size": 2048, "public_exponent": 65537,
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\n…",
  "private_key_pem": "-----BEGIN PRIVATE KEY-----\n…",
  "private_key_encrypted": false,
  "fingerprint": "e4821f2c…(64 hex)",
  "created_at": "2026-11-27T15:11:00.123Z",
  "warning": "The private key is shown once and is NOT stored on the server. …"
}
```
With a passphrase, `private_key_pem` starts with `-----BEGIN ENCRYPTED PRIVATE KEY-----`. Only
a `KEY_GENERATE` activity row is written; it contains no key data.

### `POST /api/keys/validate` → 200
`multipart/form-data`: **exactly one** of `key_file` (upload) or `key_text` (pasted PEM), plus an
optional `passphrase`. Neither or both gives 422; a key over 16 KiB gives 413 `KEY_TOO_LARGE`. Keys
that are checked and rejected still return **200** with `valid: false`.
```json
{
  "valid": true, "key_type": "private", "algorithm": "RSA", "key_size": 2048,
  "public_exponent": 65537, "fingerprint": "e4821f2c…", "encrypted": false, "error_code": null,
  "message": "Valid RSA-2048 private key.",
  "warnings": ["Private keys must be kept secret. SecureVault does not store this key.",
               "This private key is not passphrase-protected."]
}
```
`key_type` is `"public"`, `"private"` or `null` (not recognisable). Examples of invalid results:
`error_code` = `WEAK_KEY` (with `key_size: 1024`), `PASSPHRASE_REQUIRED` (with `encrypted: true`),
`INVALID_PRIVATE_KEY` (wrong passphrase) or `INVALID_PUBLIC_KEY`. Nothing is recorded in history.

## Encryption

### `POST /api/encrypt` → 200 (body is the `.svault` package)
`multipart/form-data`:

| Field | Required | Notes |
|-------|----------|-------|
| `file` | ✅ | Any type, 0 B to 25 MiB inclusive |
| `public_key` | one of | PEM file |
| `public_key_text` | one of | Pasted PEM (what the web UI sends) |

Response headers:
```
Content-Type: application/vnd.securevault+json
Content-Disposition: attachment; filename="report.pdf.svault"; filename*=UTF-8''report.pdf.svault
X-SecureVault-Operation-Id: 3d5c…                    # activity ID
X-SecureVault-Crypto-Ms: 4.812                        # key/nonce generation + RSA wrap + AES-GCM
X-SecureVault-Aes-Ms: 3.100                           # AES-256-GCM encryption only
X-SecureVault-Rsa-Ms: 0.250                           # RSA-OAEP wrap only
X-SecureVault-Total-Ms: 11.204                        # server-side handling; excludes network
X-SecureVault-Original-Size: 482113
X-SecureVault-Package-Size: 643381
X-SecureVault-Algorithm: AES-256-GCM + RSA-OAEP-2048 (SHA-256)
X-SecureVault-Fingerprint: 9f2c…                      # recipient public-key SHA-256
X-SecureVault-Filename: report.pdf.svault             # percent-encoded
X-SecureVault-Content-Type: application/pdf           # detected type, percent-encoded
X-SecureVault-File-Description: PDF document          # percent-encoded
```
The filename is sanitised (see [cryptography.md §6](cryptography.md#6-filename-and-metadata-safety)).
Errors: 400 `INVALID_PUBLIC_KEY` / `INVALID_KEY` / `WEAK_KEY`, 413 `FILE_TOO_LARGE` / `KEY_TOO_LARGE` /
`PAYLOAD_TOO_LARGE`, 422 `VALIDATION_ERROR`.

## Decryption

### `POST /api/decrypt` → 200 (body is the recovered original file)
`multipart/form-data`: `package` (`.svault` file, required), and one of `private_key` (file) or
`private_key_text`, plus an optional `passphrase`.

```
Content-Type: application/octet-stream                # always; never the attacker-controlled type
Content-Disposition: attachment; filename="report.pdf"; filename*=UTF-8''report.pdf
X-SecureVault-Operation-Id, -Crypto-Ms, -Aes-Ms, -Rsa-Ms, -Total-Ms,
X-SecureVault-Original-Size, -Package-Size, -Algorithm, -Fingerprint, -Filename, -Content-Type
X-SecureVault-Authenticated: true
```
`Rsa-Ms` here is the OAEP unwrap and `Aes-Ms` is GCM verification plus decryption.
On any failure the response is a 400 error in the JSON format, containing **no plaintext**,
and a `FAILED` activity is recorded: `PASSPHRASE_REQUIRED`, `INVALID_PRIVATE_KEY`, `WEAK_KEY`,
`MALFORMED_PACKAGE`, `UNSUPPORTED_VERSION`, `KEY_MISMATCH`, `KEY_UNWRAP_FAILED` or
`AUTHENTICATION_FAILED`.

## Integrity verification

### `POST /api/integrity/check` → 200
Same inputs as `/api/decrypt`. It performs the **real** RSA-OAEP unwrap and AES-256-GCM tag
verification, then discards the plaintext.

```json
{
  "operation_id": "…",
  "verified": false,
  "status": "AUTHENTICATION_FAILED",
  "message": "Authentication failed: the AES-GCM tag did not verify. …",
  "checks": [
    { "name": "Package structure", "passed": true, "detail": "" },
    { "name": "Supported package version", "passed": true, "detail": "" },
    { "name": "Private key matches recipient fingerprint", "passed": true, "detail": "" },
    { "name": "RSA-OAEP key unwrap", "passed": true, "detail": "" },
    { "name": "AES-256-GCM tag verification", "passed": false, "detail": "Tag mismatch: ciphertext or header was altered." }
  ],
  "package": { "original_filename": "report.pdf", "original_size": 482113, "content_type": "application/pdf",
               "file_extension": ".pdf", "created_at": "…", "encryption_algorithm": "AES-256-GCM",
               "key_wrap_algorithm": "RSA-OAEP-SHA256-MGF1SHA256", "rsa_key_size": 2048,
               "recipient_key_fingerprint": "…", "tag_length": 16 },
  "duration_ms": null,
  "total_ms": 3.91,
  "note": "AES-GCM authentication proves the package was not modified by anyone who lacks the key. It does not prove who created it: … Sender authentication requires digital signatures (planned enhancement)."
}
```
- `status` is `VERIFIED` on success, otherwise the failure code. `passed: null` means a step did not
  run. `package` (which never includes `encrypted_key` or `nonce`) is `null` when the package could
  not be parsed. `duration_ms` (crypto time) is only set on success.
- **Package problems return 200 with `verified: false`** (`MALFORMED_PACKAGE`, `UNSUPPORTED_VERSION`,
  `KEY_MISMATCH`, `KEY_UNWRAP_FAILED`, `AUTHENTICATION_FAILED`): the check ran and the package
  failed it.
- **An unusable private key returns 400** (`INVALID_PRIVATE_KEY`, `PASSPHRASE_REQUIRED`, `WEAK_KEY`),
  because no check could run. A missing package gives 422.

## History

### `GET /api/history`

| Query parameter | Type | Default | Notes |
|-----------------|------|---------|-------|
| `operation_type` | `ENCRYPT` \| `DECRYPT` \| `INTEGRITY_CHECK` \| `KEY_GENERATE` | — | any other value gives 422 |
| `status` | `SUCCESS` \| `FAILED` | — | |
| `search` | string, ≤ 255 characters | — | case-insensitive filename substring; `%` and `_` match literally |
| `date_from`, `date_to` | `YYYY-MM-DD` | — | inclusive, UTC; `date_from > date_to` gives 422 |
| `limit` | 1–200 | 50 | |
| `offset` | ≥ 0 | 0 | |

```json
{ "total": 29, "limit": 50, "offset": 0, "items": [ {
    "id": "…", "operation_type": "ENCRYPT", "filename": "report.pdf",
    "file_size": 482113, "package_size": 643381, "content_type": "application/pdf",
    "algorithm": "AES-256-GCM + RSA-OAEP-2048 (SHA-256)",
    "duration_ms": 4.812, "total_ms": 11.204, "status": "SUCCESS", "error_code": null,
    "created_at": "2026-11-27T15:11:00.512Z", "throughput_mib_s": 95.55 } ] }
```
Newest first. `throughput_mib_s` = `file_size` ÷ `duration_ms` in MiB/s (null for 0-byte or untimed rows).

### `GET /api/history/{operation_id}` → one item (same shape), or 404 `NOT_FOUND`.

### `DELETE /api/history` → `{ "deleted": 29 }`
Deletes all activity rows. Benchmark results are kept. The UI asks for confirmation first.

## Performance

### `GET /api/performance`
Up to the 500 most recent **successful** encrypt and decrypt operations, oldest first:
```json
{
  "measurement_scope": "Cryptographic processing time only, measured on the server with time.perf_counter_ns. Excludes file upload/download and network transfer.",
  "encrypt_points": [ { "operation_id": "…", "file_size": 12582912, "duration_ms": 10.47, "total_ms": 76.04,
                        "throughput_mib_s": 1145.97, "created_at": "…" } ],
  "decrypt_points": [ … ],
  "avg_encrypt_ms": 2.526, "avg_decrypt_ms": 1.481,
  "avg_encrypt_throughput_mib_s": …, "avg_decrypt_throughput_mib_s": …
}
```

### `GET /api/performance/benchmarks?limit=5`
`limit` 1–50 (default 5). Returns `{ "runs": [BenchmarkRun, …] }`, newest first.

### `POST /api/performance/benchmarks` → 201
Body (optional): `{ "sizes_mb": [1, 5, 10, 20], "iterations": 3 }`. `sizes_mb` has 1–6 entries,
each 1–25 (deduplicated and sorted); `iterations` is 1–10. Runs in the server process with random
in-memory data (`os.urandom`), a fresh RSA-2048 key pair, one warm-up, and the **median** of N
iterations. It also checks that each round trip recovers the data.
```json
{
  "run_id": "…", "created_at": "…", "iterations": 3,
  "measurement_scope": "In-memory benchmark: random data from os.urandom, median of N iterations. aes_* = AES-256-GCM only; rsa_* = RSA-OAEP on the 32-byte key only; total_* = full hybrid operation including .svault JSON/Base64 packaging. No disk or network I/O.",
  "results": [ { "file_size": 1048576, "rsa_key_size": 2048,
                 "aes_encrypt_ms": 0.3712, "aes_decrypt_ms": 0.3673, "rsa_wrap_ms": 0.0623, "rsa_unwrap_ms": 0.5134,
                 "total_encrypt_ms": 3.5712, "total_decrypt_ms": 4.6645, "package_size": 1399061,
                 "aes_encrypt_throughput_mib_s": 2693.97, "aes_decrypt_throughput_mib_s": 2722.57 } ]
}
```
`POST` on the same path as the `GET`: the `GET` stays safe and idempotent, while running the
experiment creates new data.

> **About the example values:** the `/api/stats` counters, the 12 MiB performance point and the 1 MiB benchmark row are
> real values from the recorded run in [testing.md](testing.md). Per-file examples (`report.pdf`, 482,113 B and its
> timings, fingerprints and IDs) are illustrative. `…` marks values that were not recorded.
