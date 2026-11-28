# SecureVault – Testing Report

> Every number in this report was produced by an actual run. Nothing is estimated. Timings vary
> from run to run and machine to machine; the relationships between them (AES grows with file
> size, RSA stays flat) are what matter.

## 1. Summary

| Suite | Tool | Result | Command |
|-------|------|--------|---------|
| Backend unit + API tests | pytest 9.2 | **164 / 164 passed** (WSL and Windows) | `cd backend && python -m pytest -q` (venv activated) |
| Frontend component + flow tests | Vitest 5.1 + React Testing Library 16 | **38 / 38 passed** | `cd frontend && npm test` |
| Production build | Vite 8.4 | **Clean** (no warnings; pages code-split) | `cd frontend && npm run build` |
| Live end-to-end integration | `scripts/integration_test.py` through the Vite proxy | **48 / 48 checks** + 4 / 4 shutdown checks | `scripts/run_integration.sh` |
| Responsive / theme UI check | Headless Chromium 156 (Playwright, outside the repo) | **172 / 172 checks** | see §6 |

The one recurring warning is a deprecation notice from Starlette's test client (it prefers the
`httpx2` package). It does not affect the application. Installing `httpx2` was declined during
development, so `httpx` is kept.

**Test environment:** 12th Gen Intel Core i5-12450HX (12 threads), 7 GiB RAM available to WSL2
(Linux 6.18), Python 3.14.4, Node 26.13, cryptography 50.0.2 / OpenSSL 4.0.3, FastAPI 0.165,
React 19.3. The recorded integration run is from **2026-11-27 15:11 UTC**.

## 2. How to reproduce

```bash
# Backend (from the repository root)
cd backend
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                                      # 164 tests, about 6 s (WSL) / 40 s (Windows)

# Frontend
cd ../frontend
npm install
npm test                                                 # 38 tests
npm run build                                            # production bundle in dist/

# Live integration (Linux/WSL: needs bash, curl, ss, setsid; ports 8000 and 5173 must be free)
cd ..
scripts/run_integration.sh                               # add --json summary.json for a machine-readable report
```

`run_integration.sh` exports a temporary `SECUREVAULT_DB_URL` **before** starting Uvicorn. It
runs each server in its own process group, stops both afterwards (with a port-based fallback),
deletes the temporary directory, and verifies that `backend/securevault.db` was not touched.

> ⚠️ `integration_test.py` calls `DELETE /api/history`. Run it only against a throwaway database.
> The launcher always uses one.

## 3. Backend tests (pytest) – 164

| File | Tests | Covers |
|------|------:|--------|
| `tests/test_crypto_aes.py` | 13 | AES-256-GCM round trips (0 B to 1 MiB+3), key/nonce sizes and uniqueness, tampered ciphertext, tag, AAD, nonce and key, AES-128 key rejected |
| `tests/test_crypto_rsa.py` | 14 | Key generation, passphrase-encrypted PKCS#8, OAEP wrap/unwrap, randomised OAEP, wrong or corrupted wrapped key, SPKI/PKCS#1/BOM/CRLF PEMs, EC and 1024-bit keys rejected, key inspection |
| `tests/test_crypto_package_and_hybrid.py` | 44 | 5 file types including empty, package contents (no plaintext key), fresh key/nonce per file, wrong key, **forged and edited fingerprint**, tampered ciphertext, tag, nonce, 4 header fields and swapped wrapped key, 16 malformed-package cases, unsupported version, garbage input, **non-canonical Base64**, deterministic AAD |
| `tests/test_api_crypto.py` | 25 | Encrypt headers and history row, pasted keys, path traversal, bad public keys, missing fields, round trips (PDF, empty, Unicode name), passphrase keys, wrong key, tampered package (no plaintext leaked), malicious header filename, integrity success, 4 tampering variants, wrong key or malformed package, unusable key, **exactly 25 MiB round trip**, **25 MiB + 1 byte = 413** |
| `tests/test_api_general.py` | 20 | Health, key generation and validation (no secrets echoed), **private keys never in the DB file**, history filters/search/LIKE escaping/date range/pagination/404, clear history, stats, performance, benchmark run/list/validation (does not affect stats), **CORS preflight and exposed headers**, **413 with CORS by Content-Length**, **chunked upload cut off while streaming** (ASGI-level), no stack traces |
| `tests/test_compat.py` | 2 | The pinned FastAPI has every feature the routers need; an older FastAPI produces an actionable error instead of a `TypeError` |
| `tests/test_security_edge_cases.py` | 46 | 19 filename sanitisation cases (traversal, NUL, C0/C1 controls, CRLF, `CON`, **RTLO U+202E**, zero-width, bidi isolates, NFC), long names, header-safe `Content-Disposition`, unsafe names end to end, raw NUL in multipart, empty forms on 4 endpoints, corrupt public/private key files, whitespace keys, garbage multipart/JSON, empty file, **package 1 byte over limit = JSON 413**, forced 500 without stack trace, **application logs contain no key material** |

### Mapping to the project's required cryptography tests

| Requirement | Tests |
|-------------|-------|
| 1. AES round trip recovers the file | `test_roundtrip_recovers_plaintext`, `test_roundtrip_different_file_types`, `test_encrypt_then_decrypt_roundtrip` |
| 2. RSA wrap/unwrap recovers the AES key | `test_oaep_wrap_unwrap_recovers_aes_key` |
| 3. Wrong private key fails | `test_unwrap_with_wrong_private_key_fails`, `test_wrong_private_key_is_rejected`, `test_decrypt_with_wrong_private_key` |
| 4. Modified ciphertext fails | `test_modified_ciphertext_fails_authentication`, `test_modified_ciphertext_fails`, `test_integrity_detects_tampering[ciphertext]` |
| 5. Modified tag fails | `test_modified_tag_fails_authentication`, `test_modified_tag_fails`, `test_integrity_detects_tampering[tag]` |
| 6. Malformed packages rejected | `test_malformed_packages_are_rejected` (16 cases), `test_garbage_input_is_rejected`, `test_unsupported_version_is_rejected` |
| 7. Different file types | `test_roundtrip_different_file_types` (text, PNG, ZIP, binary, empty) |
| 8. Empty files | `test_roundtrip_different_file_types[empty.txt…]`, `test_empty_file_round_trip` |
| 9. Oversized files rejected | `test_file_over_limit_is_rejected`, `test_package_one_byte_over_limit_is_rejected_as_json_413`, `test_oversized_request_rejected_by_content_length_with_cors`, `test_chunked_upload_without_content_length_is_cut_off` |

### 3.1 Windows verification (PowerShell, native Windows Python 3.14 and Node 24.12)
Run after the Windows setup fix (see §7):
- `backend\.venv` activated via `Activate.ps1` (execution policy `RemoteSigned`).
- **164 / 164** pytest tests pass.
- Uvicorn started; `GET /api/health` returned `status=ok`, `database=ok`, OpenSSL 4.0.3; RSA key generation worked.
- **`GET http://127.0.0.1:5173/api/health` through the Vite dev proxy** returned `ok`.
- Both servers stopped cleanly with the ports freed, and no Smart App Control blocks occurred.
- `npm test`: **38 / 38**.

## 4. Frontend tests (Vitest) – 38

| File | Tests | Covers |
|------|------:|--------|
| `src/__tests__/utils.test.js` | 11 | **Blob error-body parsing** (`await blob.text()`), ArrayBuffer and `{detail}` bodies, empty/HTML/network/timeout fallbacks; RFC 5987 `Content-Disposition`; `X-SecureVault-*` parsing; PEM checks with real RSA keys; formatting; `.svault` preview; **RTLO stripping in the preview**; duplicate-free axis ticks |
| `src/__tests__/navigation.test.jsx` | 5 | 8 sidebar links, navigation to every page (`aria-current`), mobile drawer, empty-database states, 404 page |
| `src/__tests__/fileSelection.test.jsx` | 4 | Browse, drag-and-drop, oversize rejection, removal |
| `src/__tests__/formValidation.test.jsx` | 5 | Encrypt disabled until file + valid public key, private key refused as public key, invalid `.svault` blocked, passphrase rules, **empty forms send no request** |
| `src/__tests__/cryptoFlows.test.jsx` | 7 | **Encrypt flow** (multipart contents, headers → summary, download), **Blob error shown in UI**, network failure, **decrypt flow** (preview, authentication success, download), tampered package (no result shown), integrity failure UI, key generation (hidden private key, both downloads) |
| `src/__tests__/historyAndSettings.test.jsx` | 6 | History filters sent to the API, details modal, clear-with-confirmation (cancel sends nothing), theme toggle persisted, live health/config, offline state, benchmark run with real Recharts output (2 lines, 800 px SVG) and table view |

The tests exercise the real `src/services/api.js`. Only Axios's transport adapter is replaced
(`src/test/helpers.jsx`), so FormData building, header parsing and Blob error parsing are tested
for real. RSA keys in the tests are real 2048-bit keys from Node's `crypto`.

## 5. Live integration test – 48 checks (recorded 2026-11-27 15:11 UTC)

Both servers ran against a temporary SQLite database. Every request went through the Vite proxy
(`http://127.0.0.1:5173/api`), as the browser's do. The script keeps a ledger of each operation
it performs and compares `/api/stats` and `/api/history` with it field by field.

### 5.1 Key lifecycle (9 checks) – all passed
Generated RSA-2048 key pair A, passphrase-protected pair P and unrelated pair B. A's public
and private keys validate with the same fingerprint. P without a passphrase gives
`PASSPHRASE_REQUIRED`; with a wrong passphrase it is invalid; with the correct one it is valid.

### 5.2 Round trips (SHA-256 identical)

| File | Size | Package | Crypto enc / dec | Wall time enc / dec (through proxy) |
|------|------|---------|------------------|-------------------------------------|
| empty.txt | 0 B | 933 B | 1.510 / 0.964 ms | 0.02 / 0.04 s |
| notes.txt (Unicode) | 1,680 B | 3,176 B | 0.183 / 0.791 ms | 0.00 / 0.03 s |
| sample.bin | 65,536 B | 88,336 B | 0.276 / 0.804 ms | 0.01 / 0.03 s |
| large-12MiB.bin | 12,582,912 B | 16,778,176 B | 10.472 / 4.044 ms | 0.14 / 0.16 s |

Also passed: a round trip with the passphrase key; the same key without a passphrase (400
`PASSPHRASE_REQUIRED`, no plaintext); and an integrity check on an intact package (`verified`,
all checks pass).

### 5.3 Failure and tampering cases (each sent to both endpoints)

| Case | `/api/decrypt` | `/api/integrity/check` |
|------|----------------|------------------------|
| Wrong private key | 400 `KEY_MISMATCH` | `verified: false`, `KEY_MISMATCH` |
| 1-byte flip in ciphertext | 400 `AUTHENTICATION_FAILED` | `verified: false`; unwrap ✅, tag ❌ |
| 1-byte flip in tag | 400 `AUTHENTICATION_FAILED` | `verified: false`; unwrap ✅, tag ❌ |
| `original_filename` → `invoice.exe` (AAD) | 400 `AUTHENTICATION_FAILED` | `verified: false`; unwrap ✅, tag ❌ |
| Recipient fingerprint edited (AAD) | 400 `AUTHENTICATION_FAILED` | `verified: false`; unwrap ✅, tag ❌ |
| Truncated JSON | 400 `MALFORMED_PACKAGE` | `verified: false`, `MALFORMED_PACKAGE` |
| `version: 2` | 400 `UNSUPPORTED_VERSION` | `verified: false`, `UNSUPPORTED_VERSION` |

For every case, the `/decrypt` body contained only `{"error": …}`, and a unique plaintext marker
appeared in **no** response.

### 5.4 Dashboard and history sync, and secret scan

- All **14** `/api/stats` counters matched the ledger exactly:
  - 29 operations: 14 successful + 15 failed.
  - 5 encryptions and 5 decryptions; 8 failed decryptions.
  - Integrity: 1 passed, 7 failed. 3 keys generated.
  - 12,650,195 bytes encrypted and decrypted.
- Today's chart bar, the size buckets, every history filter combination and every error code
  matched. All 18 returned operation IDs resolved via `/api/history/{operation_id}`.
- **Secret scan (passed).** The raw SQLite file and `backend.log` were searched for every Base64
  line of the 3 private keys, for all 5 AES keys (raw, hex and Base64; the test recovered them
  independently), for the passphrase and for the plaintext marker. Nothing was found.

### 5.5 Benchmark (POST `/api/performance/benchmarks`, 1/5/10/20 MB × 3, median) – 1.25 s wall time

| Size | AES-GCM enc | AES-GCM dec | RSA wrap | RSA unwrap | Total enc | Total dec | Package | AES enc throughput |
|------|------------:|------------:|---------:|-----------:|----------:|----------:|--------:|-------------------:|
| 1 MiB | 0.371 ms | 0.367 ms | 0.062 ms | 0.513 ms | 3.57 ms | 4.66 ms | 1,399,061 B | 2,694 MiB/s |
| 5 MiB | 4.058 ms | 1.853 ms | 0.084 ms | 0.562 ms | 25.95 ms | 22.31 ms | 6,991,465 B | 1,232 MiB/s |
| 10 MiB | 8.579 ms | 2.701 ms | 0.085 ms | 0.516 ms | 52.98 ms | 49.57 ms | 13,981,974 B | 1,166 MiB/s |
| 20 MiB | 17.846 ms | 5.748 ms | 0.087 ms | 0.507 ms | 100.04 ms | 101.47 ms | 27,962,986 B | 1,121 MiB/s |

**Observations:**
1. **AES time scales with size** (48× from 1 MiB to 20 MiB), while **RSA wrap varies only 1.4×**.
   RSA only ever encrypts the 32-byte AES key. This is the central point of hybrid encryption.
2. RSA **unwrap** (~0.5 ms) costs about 6–8× more than wrap (~0.06–0.09 ms; measured ratio 5.8–8.3×). Unwrap uses the private
   exponent; wrap uses the small public exponent e = 65537.
3. **Total time is dominated by packaging**, not cryptography. At 20 MiB, AES took 17.8 ms but the
   whole operation took 100 ms; the rest is Base64 and JSON. For the 12 MiB user operation, crypto
   was 10.47 ms while server-side handling was 76.04 ms. This is why the app reports `duration_ms`
   and `total_ms` separately.
4. Packages are ~33.3% larger than the input (Base64 4/3 + header).
5. In this run and the Phase 4 run, AES-GCM decryption measured faster than encryption at ≥ 5 MiB
   (5.7 vs 17.8 ms at 20 MiB). In an earlier Phase 3 run the two were almost equal at 5 MiB (1.91 vs
   1.96 ms). This is reported as measured; it was **not investigated**, so no cause is claimed.
6. `/api/stats` was byte-for-byte identical before and after the benchmark.

An earlier Phase 4 run on the same machine gave closely matching figures (20 MiB AES enc 17.37 ms,
RSA wrap 0.083 ms), so the results are consistent between runs.

### 5.6 Clear history and shutdown
`DELETE /api/history` → `deleted: 29`. Afterwards stats were all zero with null averages, history
and performance points were empty, and benchmarks were kept (by design). Shutdown checks: ports
8000 and 5173 free, no server processes left, temporary DB deleted, `backend/securevault.db`
untouched.

### 5.7 Negative control
To prove the exact-count checks can fail, the test was pointed at a database already holding
one extra `KEY_GENERATE` row. It correctly failed 6 checks (e.g. `total_operations` 30 ≠ 29,
`keys_generated` 4 ≠ 3) while the cryptographic checks still passed.

## 6. Responsive and theme UI check – 172 checks

Run in headless Chromium 156 against both live servers, with a temporary database seeded through
the real API. The harness used `playwright-core` from a scratch directory and was deliberately
**not added to the repository**, to keep the project free of a Playwright dependency. This
section records its results; it cannot be re-run from the repo.

- **Matrix:** 8 pages × 3 viewports (desktop 1440×900, tablet 820×1180, mobile 390×844) × 2 themes.
- **Per page:** no horizontal page scroll; elements stay inside the viewport (content inside table
  scroll containers excluded); correct navigation mode (full 256 px sidebar, 80 px icon rail or
  drawer); charts no wider than their cards; WCAG contrast of heading, body, muted text and the
  primary button (gradient stops measured separately).
- **Interactive states per viewport and theme:**
  - The History details modal and the clear-history confirmation fit on screen.
  - A real encryption through the UI, with a long filename, still fits the viewport.
  - No console errors.
  - On mobile: the drawer opens and closes after navigating.
- **Final result: 172 / 172.**

**Worst measured contrast ratios:**

| Token | Dark | Light |
|-------|-----:|------:|
| Heading | 15.27 | 16.48 |
| Body text | 6.96 | 5.43 |
| Muted text | 7.34 | 5.01 |
| Primary button (worst gradient stop) | 5.25 | 5.25 |

All are ≥ 4.5:1. Real window resizes at 1600, 1280, 1024 and 700 px confirmed that every chart
stays inside its card.

## 7. Bugs found by testing, and how they were fixed

| Phase | Issue | Fix |
|-------|-------|-----|
| 2 | `X-SecureVault-Content-Type` percent-encoded the `/` (`application%2Fpdf`) | Allow `/;=` in header encoding |
| 2 | Starlette's streaming body limit answered 413 in **plain text** | `PayloadTooLargeJSONMiddleware` converts it to the JSON error format |
| 3 | Error bodies from another JS realm (ArrayBuffer/Blob) were not recognised by `instanceof` | Detect by shape (`text()` + `size`, `Object.prototype.toString`) |
| 3 | A static warning panel had `role="alert"` (screen readers announce it as urgent) | Changed to `role="note"` |
| 3 | 903 kB JS bundle (chunk-size warning) | Route-level code splitting with `React.lazy` |
| 3 | Oversized upload through the Vite proxy returned a bare **502**: FastAPI rejected it early and closed the socket mid-stream | Proxy error handler returns the JSON error format (`PAYLOAD_TOO_LARGE`, `BACKEND_UNREACHABLE`) |
| 3 | Test flakiness (about 1 run in 5): mocking `recharts` raced with concurrent lazy imports | Removed the mock; test `ResizeObserver` polyfill reports a real size; pages preloaded in `beforeAll` (8/8 consecutive green runs afterwards) |
| 4 | A manually started test server survived `kill $PID` (different process group) | Launcher also stops our own server processes still listening on 8000/5173 |
| 5 | **Security: RTLO filename spoofing**: `"‮gnp.exe"` would display as `exe.png` | Strip Unicode format characters (Cf/Zl/Zp/Co/Cs) on the backend; `displaySafeName` in the browser preview |
| 5 | History page scrolled horizontally at every width (721 px on a 390 px phone): date inputs could not shrink, and an `sr-only` table label escaped its scroll container | `min-w-0` grid for the dates; table wrappers made `relative` |
| 5 | Performance page overflowed on mobile: card header actions could not wrap | `flex-wrap` card headers |
| 5 | Primary button white text on cyan-600 measured **3.7:1** | Gradient now blue-600 → cyan-700 (≥ 5.25:1) |
| 5 | Duplicate x-axis labels ("2 MiB, 2 MiB"); throughput axis labels wrapping; clipped dashboard timestamp | `formatMibTick`; unit moved to the subtitle; compact timestamp shown only at ≥ 1536 px |
| 5 | Chart animation ignored `prefers-reduced-motion` | `markAnimation` disables Recharts animation for those users |
| Windows | Backend crashed under PowerShell: the `.venv` had been created by WSL (`bin/`, no `Scripts\`), so the global Python with **FastAPI 0.141.1** was used, which lacks per-route `max_body_size` | Windows venv in `backend\.venv` (WSL venv moved to `.venv-linux`); `app/core/compat.py` checks for the required FastAPI features and prints the fix instead of a `TypeError` |
| Windows | First start in the new venv: **Smart App Control** blocked SQLAlchemy's freshly downloaded `_util_cy…pyd` (Code Integrity events 3033/3077); it loaded fine on retry | Environment issue, not code. Documented in README troubleshooting (retry, or run the backend in WSL); Smart App Control left enabled |

Mistakes in the tests themselves were corrected rather than counted as application bugs: an
expected casing, Starlette's `TestClient` buffering request bodies, an expected sanitised name,
and seeding code that parsed `application/vnd.securevault+json` as JSON. One process mistake
during development (a test server started before its temp-DB variable was exported) created the
real `backend/securevault.db` with one test row. It was deleted, and the launcher now exports the
variable first and verifies the real database is untouched.
