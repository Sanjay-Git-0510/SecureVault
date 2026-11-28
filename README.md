# SecureVault

**Design and Implementation of a Hybrid Cryptographic Secure File Sharing System Using AES-256-GCM and RSA**

*College Cryptography AAT project · Domain: Cryptography and Network Security*

SecureVault is a working full-stack web application for encrypting, sharing and decrypting files
with **hybrid cryptography**:
- **AES-256-GCM** encrypts and authenticates the file.
- **RSA-2048 with OAEP (SHA-256, MGF1-SHA-256)** protects the per-file AES key.

All cryptography uses the PyCA `cryptography` library (OpenSSL); nothing is simulated or
hand-written.

| Verification (recorded results) | |
|---|---|
| Backend tests (pytest) | **164 / 164** |
| Frontend tests (Vitest + React Testing Library) | **38 / 38** |
| Live end-to-end integration checks | **48 / 48** |
| Responsive / theme UI checks (3 viewports × 2 themes) | **172 / 172** |

Documentation: [Architecture](docs/architecture.md) · [Cryptography](docs/cryptography.md) ·
[API reference](docs/api_documentation.md) · [Testing report](docs/testing.md) ·
[AAT presentation and viva guide](docs/aat_presentation.md)

---

## Contents
1. [Project introduction](#1-project-introduction)
2. [Problem statement](#2-problem-statement)
3. [Objectives](#3-objectives)
4. [Scope](#4-scope)
5. [Technical stack](#5-technical-stack)
6. [System architecture](#6-system-architecture)
7. [AES-256-GCM](#7-aes-256-gcm)
8. [RSA-2048 with OAEP](#8-rsa-2048-with-oaep)
9. [Hybrid cryptography workflow](#9-hybrid-cryptography-workflow)
10. [Frontend modules](#10-frontend-modules)
11. [Backend APIs](#11-backend-apis)
12. [Database design](#12-database-design)
13. [Installation](#13-installation)
14. [Running the application](#14-running-the-application)
15. [Testing procedure](#15-testing-procedure)
16. [Sample usage (including the tampering demo)](#16-sample-usage-including-the-tampering-demo)
17. [Security limitations](#17-security-limitations)
18. [Future enhancements](#18-future-enhancements)

---

## 1. Project introduction

SecureVault lets a user:
- generate an RSA key pair
- encrypt any file (up to 25 MiB) for a recipient's public key, producing a portable `.svault`
  package
- decrypt that package with the matching private key

Every decryption **authenticates** the package first, so a modified, corrupted or mis-keyed
package is rejected and no plaintext is released.

The application also:
- records every operation as metadata in SQLite
- shows live statistics on a dashboard
- runs real performance benchmarks
- provides a dedicated integrity-verification module for demonstrating tamper detection

## 2. Problem statement

Files shared over email, cloud storage or USB drives can be read or silently altered by anyone
who intercepts them. Each kind of cryptography alone is impractical here:

- **Symmetric encryption alone** (AES) is fast, but sender and recipient must already share a
  secret key, which is the key-distribution problem.
- **Asymmetric encryption alone** (RSA) solves key distribution, but it can only encrypt a few
  hundred bytes per operation and is slow.
- **Encryption without authentication** (e.g. AES-CBC without a MAC) does not detect tampering
  and has enabled padding-oracle attacks.

The project needs a scheme that is fast for whole files, needs no pre-shared secret, and detects
any modification. That scheme is authenticated hybrid encryption.

## 3. Objectives

1. Encrypt file contents with **AES-256-GCM** using a fresh random key and nonce per file.
2. Protect the AES key with **RSA-2048 OAEP (SHA-256 / MGF1-SHA-256)**.
3. Provide RSA key generation, download and validation.
4. Detect any modification of the ciphertext *or* its metadata through GCM authentication, with
   the whole header as associated data.
5. Record operation history without storing any secret.
6. Measure and visualise real encryption and decryption performance.
7. Deliver a professional, responsive, accessible web interface backed by a documented REST API
   and automated tests.

## 4. Scope

**In scope:**
- Local single-user web application (browser + FastAPI on localhost)
- Files up to 25 MiB
- RSA-2048/3072/4096 key generation, with optional passphrase-protected PKCS#8 private keys
- Versioned `.svault` v1 container
- Integrity verification, activity history and performance analytics
- Automated unit, API, frontend and live integration tests

**Out of scope** (see [§17](#17-security-limitations) and [§18](#18-future-enhancements)):
- User accounts, PKI and certificate validation, key revocation
- Sender digital signatures
- Client-side (in-browser) decryption
- Files larger than memory
- Internet deployment and HTTPS configuration
- Hardware-backed key storage

## 5. Technical stack

| Layer | Technology (tested versions) |
|-------|------------------------------|
| Frontend | React 19.3, Vite 8.4, Tailwind CSS 4.3 (`@tailwindcss/vite`), React Router 7, Axios 1.21, Recharts 3.11 (+ `react-is` 19.3), Lucide React, React Hot Toast |
| Backend | Python 3.14.4 (3.12+ intended), FastAPI 0.165 / Starlette 1.10, Uvicorn 0.54, Pydantic 2.14, pydantic-settings, python-multipart |
| Cryptography | PyCA `cryptography` 50.0.2 on OpenSSL 4.0.3: `AESGCM`, RSA, OAEP, MGF1, SHA-256 |
| Database | SQLite via SQLAlchemy 2.1 |
| Testing | pytest 9.2 + httpx (FastAPI TestClient); Vitest 5.1 + React Testing Library 16 + jsdom; a live integration script |
| Tools | VS Code, Git, Python venv, npm |

## 6. System architecture

```mermaid
flowchart LR
    B["Browser<br/>React SPA, 8 pages"] -- "/api via Vite proxy :5173" --> A["FastAPI :8000<br/>routers, services"]
    A --> C["app/crypto<br/>AES-256-GCM, RSA-OAEP, .svault"]
    A --> D[("SQLite<br/>metadata only")]
```

- The React SPA talks to FastAPI through the Vite dev proxy (same origin, 5-minute timeout for
  large files).
- Uploads are `multipart/form-data`. Encrypted packages and decrypted files come back as binary
  downloads, with timings and sizes in `X-SecureVault-*` headers.
- Every error uses a single JSON format: `{"error": {"code", "message"}}`.
- The crypto core (`backend/app/crypto/`) has no web or database dependencies, so it can be unit
  tested on its own and later ported to the browser.

Full details, diagrams and the folder tree: **[docs/architecture.md](docs/architecture.md)**.

```
securevault/
├── backend/   app/{api,core,crypto,database,models,schemas,services}, tests/, requirements.txt
├── frontend/  src/{pages,components,layouts,hooks,services,utils,test,__tests__}, vite.config.js
├── docs/      architecture, cryptography, api_documentation, testing, aat_presentation
└── scripts/   run_integration.sh, integration_test.py
```

## 7. AES-256-GCM

AES (Advanced Encryption Standard) is a 128-bit block cipher; **AES-256** uses a 256-bit key.
**GCM (Galois/Counter Mode)** turns it into an *authenticated encryption with associated data*
(AEAD) scheme:

- **Counter mode** encrypts the data: AES encrypts successive counter blocks derived from the
  nonce, and the result is XORed with the plaintext. There is no padding, and it is parallelisable.
- **GHASH**, a polynomial MAC over GF(2¹²⁸), authenticates the ciphertext **and** any associated
  data (AAD), producing a **128-bit tag**.
- Decryption recomputes the tag and **rejects the message before releasing any plaintext** if
  even one bit changed.

How SecureVault uses it:
- A **new random 256-bit key and 96-bit nonce for every file**, so a key/nonce pair is never reused.
- The tag is stored separately from the ciphertext in the package.
- The AAD is the canonical JSON of the whole package header.

## 8. RSA-2048 with OAEP

RSA security rests on the difficulty of factoring the product of two large primes. The public key
(n, e = 65537) encrypts; only the private key (d) decrypts. Raw ("textbook") RSA is deterministic
and malleable, so it must be used with padding:

- **OAEP** (Optimal Asymmetric Encryption Padding) randomises every encryption and gives
  IND-CCA2 security. SecureVault uses **SHA-256** as the OAEP hash and **MGF1-SHA-256** as the
  mask generation function. With a 2048-bit key, OAEP-SHA-256 can encrypt at most 190 bytes,
  which is plenty for a 32-byte AES key.
- **PKCS#1 v1.5 encryption padding is deliberately not used**, because it is vulnerable to
  Bleichenbacher's padding-oracle attack.
- Keys smaller than 2048 bits are rejected. 3072- and 4096-bit keys can be generated.
- Private keys are PKCS#8 PEM, optionally passphrase-encrypted.
- Each public key is identified by a SHA-256 **fingerprint** of its DER encoding.

## 9. Hybrid cryptography workflow

**Encryption** (`POST /api/encrypt`):
1. Validate the upload (≤ 25 MiB) and the recipient's RSA public key (≥ 2048 bits); sanitise
   the filename.
2. Generate a fresh 256-bit AES key **K** and a 96-bit nonce from the OS CSPRNG.
3. Wrap K with RSA-OAEP-SHA-256 using the recipient's public key.
4. Build the header: filename, size, type, algorithms, RSA size, recipient fingerprint, wrapped
   key, nonce.
5. Encrypt the file with AES-256-GCM, using the canonical header as **AAD**.
6. Write the `.svault` JSON (Base64 fields) and discard K. It is never stored, logged or returned.

**Decryption** (`POST /api/decrypt`):
1. Parse the package strictly and check the version.
2. Unwrap K with the private key (RSA-OAEP).
3. Verify the GCM tag over the ciphertext and header.
4. Only if verification succeeds, return the original file. Otherwise reject with an error code
   such as `KEY_MISMATCH` or `AUTHENTICATION_FAILED`, and release **no partial plaintext**.

```mermaid
flowchart LR
    F["File"] --> E["AES-256-GCM<br/>fresh key K + nonce,<br/>AAD = header"]
    K["K"] --> W["RSA-OAEP-SHA256<br/>with recipient public key"]
    E --> P[".svault v1:<br/>header + ciphertext + tag"]
    W --> P
    P --> U["Recipient: RSA-OAEP unwrap K<br/>with private key"]
    U --> V{"GCM tag valid?"}
    V -- "yes" --> O["Original file"]
    V -- "no" --> X["Rejected, no plaintext"]
```

The `.svault` format, the AAD construction, the fingerprint logic and the full diagrams are in
**[docs/cryptography.md](docs/cryptography.md)**.

## 10. Frontend modules

| Page | What it does |
|------|--------------|
| **Dashboard** | 8 live stat cards (encrypted, decrypted, successes, failures, integrity pass/fail, data volume, average encrypt/decrypt time), operations-per-day chart, file-size distribution, recent activity, live security status, quick actions |
| **Encrypt File** | Drag-and-drop file + recipient public key (upload or paste, PEM checked before submit), upload/processing progress, result summary (timings, sizes, overhead, algorithm, fingerprint), `.svault` download, downloadable report |
| **Decrypt File** | `.svault` drop with header preview, private key (+ passphrase if encrypted), large pass/fail authentication panel, recovered-file download, report |
| **Key Management** | Generate RSA-2048/3072/4096 (optional passphrase), copy or download the public key, private key hidden until revealed with a "not yet downloaded" reminder, server-side key validation, security warnings |
| **Integrity Verification** | Full RSA-OAEP + GCM check with each step shown (pass/fail/not run), plaintext discarded, a note that GCM does not prove the sender's identity, a tampering how-to |
| **Activity History** | Filename search, operation type/status/date filters, pagination, details window with a downloadable operation report, clear-history with confirmation |
| **Performance Analytics** | Time-vs-size scatter (switch between crypto-only `duration_ms` and server `total_ms`), 1/5/10/20 MB benchmark runner, time and AES-throughput charts, an explanation that RSA cost stays flat |
| **Settings** | Dark/light theme, live backend connection and latency, server limits and crypto configuration, data management, limitations |

The layout is responsive: full sidebar on desktop, icon rail on tablet, drawer on mobile. Dark is
the default theme. The chart palette is validated for colour-vision deficiency, and every chart
has a **Table** view; animations respect `prefers-reduced-motion`.

## 11. Backend APIs

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/api/health` | Status, limits, algorithms, OpenSSL version |
| GET | `/api/stats` | Dashboard statistics |
| POST | `/api/keys/generate` | Generate an RSA key pair (not stored) |
| POST | `/api/keys/validate` | Validate a public or private PEM key |
| POST | `/api/encrypt` | Encrypt a file and return the `.svault` package |
| POST | `/api/decrypt` | Authenticate and decrypt a package |
| POST | `/api/integrity/check` | Full verification, plaintext discarded |
| GET | `/api/history` | Filterable, paginated activity |
| GET | `/api/history/{operation_id}` | One activity record |
| DELETE | `/api/history` | Clear activity history |
| GET | `/api/performance` | Timing points from real operations |
| GET | `/api/performance/benchmarks` | Stored benchmark runs |
| POST | `/api/performance/benchmarks` | Run the 1/5/10/20 MB benchmark |

Interactive docs: **http://127.0.0.1:8000/docs** (Swagger UI). The complete reference, including
every `X-SecureVault-*` header, status code and error code, is in
**[docs/api_documentation.md](docs/api_documentation.md)**.

## 12. Database design

SQLite (`backend/securevault.db`, created automatically at startup). Two tables:

- **`activities`**: one row per operation: `id` (UUID), `operation_type`, sanitised `filename`,
  `file_size`, `package_size`, `content_type`, `algorithm`, `duration_ms` (crypto only),
  `total_ms` (server-side handling), `status`, `error_code`, `created_at`.
- **`benchmark_results`**: one row per size per run: `run_id`, `file_size`, `iterations`,
  `rsa_key_size`, AES encrypt/decrypt ms, RSA wrap/unwrap ms, total encrypt/decrypt ms,
  `package_size`, `created_at`. It is a separate table, so benchmarks never inflate dashboard
  statistics.

**Never stored:** files, ciphertext, packages, private or public keys, AES keys, nonces,
passphrases. The integration test scans the database file to verify this. Column details are in
[docs/architecture.md §5](docs/architecture.md#5-database-design).

## 13. Installation

**Prerequisites**
- Python 3.12+ (tested on 3.14).
- Node.js with npm. The dev server needs Node ≥ 20.19; the test tooling (Vitest + jsdom) declares
  Node 22.22+, 24.15+ or 26+. Tested with Node 24.12 (Windows) and 26.13 (WSL).

> **Use the project's virtual environment, not a global Python.** The backend needs the pinned
> FastAPI 0.165.0 for per-route upload limits. Older versions crash at startup; the app now detects
> that and prints the exact fix. A virtual environment only works on the OS that created it:
> Windows creates `.venv\Scripts\`, Linux/macOS/WSL creates `.venv/bin/`.

### Windows (PowerShell)

```powershell
# 1. Backend
cd D:\securevault\backend            # your clone location
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # prompt now starts with (.venv)
python -m pip install -r requirements.txt

# 2. Frontend
cd ..\frontend
npm install
```

If `Activate.ps1` is blocked by the execution policy, allow local scripts once for your user:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

### Linux / macOS

```bash
# 1. Backend
cd backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

# 2. Frontend
cd ../frontend
npm install
```

**Using both Windows and WSL on one checkout:** keep the Windows venv in `backend\.venv` and create
a separate Linux one with `cd backend && python3 -m venv .venv-linux && .venv-linux/bin/pip install -r requirements.txt`
(git ignores `.venv-*/`; `scripts/run_integration.sh` finds it automatically). `frontend/node_modules`
contains native binaries for **one** OS (whichever ran `npm install`), so run the frontend from that OS.

Optional configuration uses environment variables prefixed `SECUREVAULT_` (or a `backend/.env`
file), e.g. `SECUREVAULT_MAX_FILE_SIZE`, `SECUREVAULT_DB_URL`, `SECUREVAULT_CORS_ORIGINS`. See
[docs/architecture.md §6](docs/architecture.md#6-configuration).

## 14. Running the application

Start the **backend first**, in its own terminal, then the frontend in a second terminal.

### Windows (PowerShell)

```powershell
# Terminal 1 – backend (API on http://127.0.0.1:8000, Swagger UI at /docs)
cd D:\securevault\backend
.\.venv\Scripts\Activate.ps1
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# Terminal 2 – frontend (UI on http://127.0.0.1:5173)
cd D:\securevault\frontend
npm run dev
```

Quick check from any PowerShell window: `Invoke-RestMethod http://127.0.0.1:8000/api/health`
should return `status : ok`.

### Linux / macOS

```bash
# Terminal 1 – backend
cd backend
source .venv/bin/activate
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

# Terminal 2 – frontend
cd frontend
npm run dev
```

Open **http://127.0.0.1:5173**. The top bar should show *Backend online*. The frontend calls
`/api/...`, and Vite proxies those requests to FastAPI, so no CORS setup is needed in
development. For a production build, run `npm run build` (output in `frontend/dist/`) and
`npm run preview`, which serves it on http://127.0.0.1:4173 with the same `/api` proxy.
`python -m uvicorn` is used instead of plain `uvicorn` so the server always runs with the
activated venv's Python.

### Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| Vite shows `http proxy error … ECONNREFUSED 127.0.0.1:8000`, or the UI says *Backend offline* | The backend is not running, or it crashed on startup | Start Terminal 1 first and check its output |
| `.\.venv\Scripts\Activate.ps1` not found | The venv is missing, or was created by Linux/WSL (it then has `bin/`, not `Scripts\`) | Create it in PowerShell: `python -m venv .venv`, then install requirements |
| `TypeError: … unexpected keyword argument 'max_body_size'`, or the *"SecureVault needs FastAPI 0.165.0"* error | Running a global Python with an older FastAPI | Activate `.venv` and run `python -m pip install -r requirements.txt` |
| `ImportError: DLL load failed … An Application Control policy has blocked this file` | Windows **Smart App Control** checks the reputation of newly downloaded compiled Python extensions (`.pyd`), and can block the first load | Wait a minute and start again. This was seen once with SQLAlchemy's extension, and loaded fine on retry. If a block persists, run the backend inside WSL instead (Linux venv). The Windows frontend still proxies to `127.0.0.1:8000`. Avoid turning Smart App Control off: Windows cannot re-enable it without a reinstall |
| Vite: `Found another Vite dev process for this project` | A dev server is already running | Use the open one at http://127.0.0.1:5173, or stop it first |
| `[winerror 10048] … only one usage of each socket address` | Port 8000 is already in use (often another backend) | Stop the other server; to find it: `Get-NetTCPConnection -LocalPort 8000 -State Listen` |
| Vite fails to load a native `@rolldown/binding-*` or `lightningcss-*` module | `node_modules` was installed on another OS | `npm ci` on the OS you run the frontend from |

## 15. Testing procedure

**Windows (PowerShell)**
```powershell
cd D:\securevault\backend; .\.venv\Scripts\Activate.ps1; python -m pytest -q    # 164 tests
cd D:\securevault\frontend; npm test; npm run build                              # 38 tests + production build
```

**Linux / macOS / WSL**
```bash
cd backend && source .venv/bin/activate && python -m pytest -q    # 164 tests (crypto, API, security edge cases, compatibility)
cd frontend && npm test && npm run build                            # 38 tests (navigation, files, validation, errors, flows)

# Live integration: 48 end-to-end checks through the Vite proxy (bash; stop dev servers first)
scripts/run_integration.sh          # optional: --json summary.json
```

`run_integration.sh` is a bash script for Linux/WSL. It needs a Linux venv (`backend/.venv` or
`backend/.venv-linux`) and a `node_modules` installed on Linux; it explains what is missing if not.
It starts both servers on a **temporary database**, then checks:
- key lifecycle
- SHA-256-identical round trips (0 B, small, 64 KiB, 12 MiB, passphrase key)
- wrong key, ciphertext/tag/header/fingerprint tampering, malformed packages and unsupported
  versions against both `/decrypt` and `/integrity/check`
- exact `/api/stats` and `/api/history` counts, plus a raw scan of the database and logs for key
  material
- the benchmark and history clearing

It then shuts everything down and verifies nothing was left behind. Recorded results, benchmark
numbers and the bugs found by testing are in **[docs/testing.md](docs/testing.md)**.

## 16. Sample usage (including the tampering demo)

**Through the web UI** (the full script with talking points is in
[docs/aat_presentation.md](docs/aat_presentation.md)):

1. **Key Management** → *Generate key pair* → download `securevault_public_<id>.pem` and
   `securevault_private_<id>.pem`.
2. **Encrypt File** → drop `secret-note.txt` → upload the public key → *Encrypt file* →
   *Download .svault package*.
3. **Decrypt File** → drop the `.svault` → upload the private key → *Decrypt file*. You should see
   *Authentication successful*; download the identical original.
4. **Tamper:** open the `.svault` in a text editor, change **one character in the middle of
   `"ciphertext"`** (or rename `"original_filename"`), and save.
5. **Integrity Verification** → the tampered package + the correct private key → *Authentication
   failed*. The steps show RSA-OAEP unwrap **Pass** and the AES-256-GCM tag **Fail**. Decrypting
   it returns `AUTHENTICATION_FAILED` and no data.
6. **Activity History** and **Dashboard** show the failures. **Performance Analytics** →
   *Run benchmark* shows AES time growing with size while RSA stays flat.

**Through the API** (curl):

```bash
API=http://127.0.0.1:8000/api
curl -s -X POST $API/keys/generate -H 'Content-Type: application/json' -d '{}' > keys.json
python3 -c "import json;k=json.load(open('keys.json'));open('public.pem','w').write(k['public_key_pem']);open('private.pem','w').write(k['private_key_pem'])"

curl -s -D - -o note.txt.svault -F file=@note.txt -F public_key=@public.pem $API/encrypt   # see X-SecureVault-* headers
curl -s -o recovered.txt -F package=@note.txt.svault -F private_key=@private.pem $API/decrypt
cmp note.txt recovered.txt && echo "identical"
curl -s -F package=@note.txt.svault -F private_key=@private.pem $API/integrity/check       # {"verified": true, ...}
```

> Treat `private.pem` as a secret, and delete the test keys and packages afterwards.
> `.gitignore` already excludes `*.pem`, `*.svault` and `*.db`.

## 17. Security limitations

This is an academic prototype. Its limitations, stated plainly:

- **Private keys are processed by the local backend.** Decryption and integrity checks send the
  private key PEM (and passphrase) over localhost to FastAPI. It is used in memory for that single
  request and never stored or logged (verified by tests), but this is **not end-to-end**: the key
  leaves the browser.
- **No sender authentication or non-repudiation.** AES-GCM proves a package was not modified by
  anyone without the key, but anyone holding the recipient's *public* key can create a valid
  package. Proving the sender requires digital signatures.
- **Plain HTTP on localhost.** The servers bind to 127.0.0.1 without TLS. Any other deployment
  must use HTTPS, and should add authentication and rate limiting.
- **Metadata is visible.** Filename, size, content type and recipient fingerprint are
  authenticated but not encrypted.
- **No forward secrecy, PKI, key revocation or hardware-backed key storage.** Users exchange
  public keys out-of-band and compare fingerprints manually.
- **Memory-bound, 25 MiB limit.** Files are processed whole in memory; Python cannot guarantee
  that key material is wiped from memory.
- **About 33% size overhead** from Base64 inside JSON (chosen for readability).

## 18. Future enhancements

1. **Client-side decryption with WebCrypto.** WebCrypto supports RSA-OAEP-SHA-256 and AES-GCM
   with AAD, so private keys would never leave the browser. The `.svault` format and the
   framework-free crypto core were designed for this.
2. **Digital signatures** (RSA-PSS or Ed25519) by the sender over the header and ciphertext, for
   authenticity and non-repudiation.
3. **Chunked / streaming AEAD** (e.g. the STREAM construction) for files larger than memory,
   with constant memory use.
4. **HTTPS deployment** with user accounts, a public-key directory with fingerprint verification,
   and key revocation.
5. **A compact binary container** to remove the Base64 overhead.
6. **Post-quantum key encapsulation** (e.g. ML-KEM, alone or hybrid with RSA/ECDH) for the
   key-wrapping step.
7. **Hardware-backed key storage** (OS keystore, TPM or HSM) and encrypted key backup.
