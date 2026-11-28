# SecureVault – System Architecture

> Final architecture, matching the implemented code. See also [cryptography.md](cryptography.md),
> [api_documentation.md](api_documentation.md) and [testing.md](testing.md).

## 1. Overview

SecureVault is a **local, two-tier web application**:

| Tier | Technology | Responsibility |
|------|-----------|----------------|
| Presentation | React 19 + Vite 8 + Tailwind CSS v4 + Recharts 3 | UI, file selection, PEM pre-checks, charts, downloads |
| Application / crypto | FastAPI 0.165 + PyCA `cryptography` 50 (OpenSSL) | Validation, AES-256-GCM, RSA-OAEP, `.svault` packaging, timing |
| Persistence | SQLite via SQLAlchemy 2.1 | Operation metadata and benchmark results only, **never secrets** |

```mermaid
flowchart LR
    subgraph Browser["Browser - http://127.0.0.1:5173"]
        UI["React SPA<br/>8 pages, Recharts"]
        AX["Axios client<br/>src/services/api.js"]
        UI --> AX
    end

    subgraph Vite["Vite dev server :5173"]
        PX["/api proxy<br/>5-min timeout<br/>JSON error on proxy failure"]
    end

    subgraph Server["FastAPI backend - 127.0.0.1:8000"]
        MW["Middleware<br/>CORS, security headers, JSON 413"]
        R["Routers app/api/*<br/>per-route body limits"]
        S["Services app/services/*<br/>timing, activity log"]
        C["Crypto core app/crypto/*<br/>no web or DB imports"]
        MW --> R --> S --> C
    end

    DB[("SQLite<br/>activities<br/>benchmark_results")]

    AX -- "multipart / JSON" --> PX
    PX -- "HTTP" --> MW
    S -- "SQLAlchemy" --> DB
```

## 2. How the frontend and backend communicate

1. **Same-origin through the Vite proxy.** The SPA calls relative URLs (`/api/...`). Vite proxies
   `/api` to `http://127.0.0.1:8000` with a 5-minute timeout (`frontend/vite.config.js`), long
   enough for 25 MiB uploads and 20 MB benchmarks. Set `VITE_API_BASE_URL` to call the backend
   directly instead; CORS allows `http://localhost:5173` and `http://127.0.0.1:5173`.
2. **Uploads** are `multipart/form-data`. Keys are sent as text fields (`public_key_text`,
   `private_key_text`), because the browser reads `.pem` files locally to run a format check first.
3. **Binary results.** `/api/encrypt` returns the `.svault` bytes and `/api/decrypt` returns the
   recovered file (Axios `responseType: 'blob'`). Metadata travels in `X-SecureVault-*` response
   headers. The filename travels in `Content-Disposition` (RFC 6266 with an RFC 5987 UTF-8 name).
   All of these headers are listed in CORS `expose_headers`, so the browser lets JavaScript read them.
4. **Errors** always use one JSON format: `{"error": {"code", "message"}}`. For blob requests the
   frontend reads the body with `await blob.text()` (`src/utils/apiError.js`). If the proxy itself
   fails (backend down, or an oversized upload cut off mid-stream), `vite.config.js` replies with the
   same format (`BACKEND_UNREACHABLE` or `PAYLOAD_TOO_LARGE`).
5. **Health.** The UI polls `GET /api/health` every 30 s for connection status and server limits.

```mermaid
sequenceDiagram
    participant U as User
    participant FE as React (Encrypt page)
    participant VP as Vite proxy
    participant API as FastAPI /api/encrypt
    participant CR as app/crypto
    participant DB as SQLite

    U->>FE: drop file + recipient public key
    FE->>FE: size <= 25 MiB? PEM block is a PUBLIC key?
    FE->>VP: POST multipart (file, public_key_text)
    VP->>API: forward (route limit enforced while streaming)
    API->>API: bounded 1 MiB-chunk read, sanitise filename, detect type, load RSA key (>= 2048 bits)
    API->>CR: hybrid_encrypt(...)
    CR-->>API: .svault bytes + rsa_ms / aes_ms / crypto_ms
    API->>DB: INSERT activities (metadata only)
    API-->>FE: 200 + X-SecureVault-* + Content-Disposition
    FE-->>U: summary card, Download .svault, Download report
```

## 3. Request pipeline and protections (backend)

Order of middleware, outermost first (`backend/app/main.py`):

| Layer | Purpose |
|-------|---------|
| `CORSMiddleware` | Allowed origins from `SECUREVAULT_CORS_ORIGINS`; exposes all `X-SecureVault-*` headers and `Content-Disposition`. Outermost, so even 413/500 responses carry CORS headers. |
| `SecurityHeadersMiddleware` | `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and `Cache-Control: no-store` on every `/api/` response (they can contain private keys or plaintext). |
| `PayloadTooLargeJSONMiddleware` | Rewrites Starlette's plain-text 413 into the JSON error format. |
| Route-level `max_body_size` | Starlette `RequestBodyLimitMiddleware`: rejects immediately on an oversized `Content-Length`, otherwise counts bytes as they stream in and stops reading at the limit. |
| `form_limits` | At most 2 files, 4 text fields and 64 KiB per text field per form. |
| Exception handlers | `SecureVaultError`, `CryptoError`, validation errors (without echoing submitted values), HTTP errors, and a generic 500 with no stack trace. |

Uploads are kept **in memory**: `MultiPartParser.spool_max_size` is raised to the largest request
limit, so Starlette never spools uploaded plaintext into OS temp files.

## 4. Folder structure (final)

```
securevault/
├── README.md
├── .gitignore                        # ignores *.db, *.pem, *.key, *.svault, .env, node_modules, .venv, dist
├── scripts/
│   ├── run_integration.sh            # starts both servers on a temp DB, runs the live test, cleans up
│   └── integration_test.py           # 48 live end-to-end checks through the Vite proxy
├── docs/
│   ├── architecture.md               # this file
│   ├── cryptography.md               # algorithms, .svault v1 format, threat model, limitations
│   ├── api_documentation.md          # every endpoint, header, status and error code
│   ├── testing.md                    # recorded test results and how to reproduce them
│   └── aat_presentation.md           # slide outline, demo script, viva Q&A
├── backend/
│   ├── requirements.txt              # pinned, tested on Python 3.14.4
│   ├── pytest.ini
│   ├── app/
│   │   ├── main.py                   # app factory, middleware, routers, DB init
│   │   ├── api/
│   │   │   ├── deps.py               # bounded chunked upload reader, key input (file or text)
│   │   │   ├── health.py             # GET  /api/health
│   │   │   ├── stats.py              # GET  /api/stats, /api/performance, GET|POST /api/performance/benchmarks
│   │   │   ├── keys.py               # POST /api/keys/generate, /api/keys/validate
│   │   │   ├── crypto_ops.py         # POST /api/encrypt, /api/decrypt, /api/integrity/check (+ header names)
│   │   │   └── history.py            # GET /api/history, GET /api/history/{operation_id}, DELETE /api/history
│   │   ├── core/
│   │   │   ├── config.py             # Settings (SECUREVAULT_* env vars), derived size limits
│   │   │   ├── compat.py             # fail fast with a fix-it message if FastAPI is too old
│   │   │   ├── errors.py             # SecureVaultError + JSON error handlers
│   │   │   ├── logging.py            # metadata-only logging
│   │   │   └── security.py           # filename sanitising, file-type detection, Content-Disposition
│   │   ├── crypto/                   # pure crypto: no FastAPI or SQLAlchemy imports
│   │   │   ├── aes_gcm.py            # AES-256-GCM encrypt / verify+decrypt
│   │   │   ├── rsa_keys.py           # keygen, PEM loading/validation, fingerprint, OAEP wrap/unwrap
│   │   │   ├── package.py            # .svault v1: build, strict parse, canonical AAD
│   │   │   ├── hybrid.py             # hybrid_encrypt / hybrid_decrypt + timing + verification checks
│   │   │   └── errors.py             # CryptoError hierarchy with stable codes
│   │   ├── database/                 # base.py (DeclarativeBase), session.py (engine, init_db, get_db)
│   │   ├── models/                   # activity.py, benchmark.py
│   │   ├── schemas/                  # Pydantic: common, keys, activity, stats, performance, crypto, health
│   │   └── services/                 # activity_service, crypto_service, stats_service, benchmark_service
│   └── tests/                        # 164 pytest tests (see testing.md)
└── frontend/
    ├── package.json, vite.config.js, index.html
    └── src/
        ├── main.jsx, App.jsx (lazy-loaded routes), AppProviders.jsx, index.css (theme tokens)
        ├── layouts/AppLayout.jsx     # sidebar / icon rail / mobile drawer + top bar
        ├── pages/                    # Dashboard, Encrypt, Decrypt, KeyManagement, Integrity, History, Performance, Settings, NotFound
        ├── components/               # ui.jsx, FileDropzone, KeyInput, PassphraseField, PackagePreview, AuthStatus,
        │                             # ChartCard, charts.jsx, Modal (+ConfirmDialog), ThemeToggle, ConnectionStatus
        ├── services/api.js           # one function per endpoint; all errors become ApiError
        ├── hooks/                    # useTheme, useHealth, useApi (+useDebouncedValue), useTransfer, usePackageFile
        ├── utils/                    # apiError, headers, pem, svault, format, download, report, fileType, navigation
        ├── test/                     # setupTests.jsx, helpers.jsx (fake backend at the Axios adapter)
        └── __tests__/                # 38 Vitest + React Testing Library tests
```

## 5. Database design

SQLite, created automatically at startup by `init_db()` (`Base.metadata.create_all`). Default file:
`backend/securevault.db` (override with `SECUREVAULT_DB_URL`). There are no foreign keys between the
tables.

### `activities`: one row per user operation (success or failure)

| Column | Type | Notes |
|--------|------|-------|
| `id` | VARCHAR(36), PK | UUID4. Returned to the UI as the operation ID |
| `operation_type` | VARCHAR(20), indexed | `ENCRYPT`, `DECRYPT`, `INTEGRITY_CHECK`, `KEY_GENERATE` |
| `filename` | VARCHAR(255), nullable | **Sanitised** original filename (NULL for key generation) |
| `file_size` | BIGINT, nullable | Original (plaintext) size in bytes, when known |
| `package_size` | BIGINT, nullable | `.svault` size produced (encrypt) or submitted (decrypt / integrity) |
| `content_type` | VARCHAR(127), nullable | Detected MIME type (magic bytes, then extension) |
| `algorithm` | VARCHAR(80) | e.g. `AES-256-GCM + RSA-OAEP-2048 (SHA-256)` |
| `duration_ms` | FLOAT, nullable | **Cryptographic time only** (`time.perf_counter_ns`) |
| `total_ms` | FLOAT, nullable | Server-side handling time (read, validate, crypto, packaging); **excludes network transfer** |
| `status` | VARCHAR(10), indexed | `SUCCESS` or `FAILED` |
| `error_code` | VARCHAR(40), nullable | Stable code only, e.g. `AUTHENTICATION_FAILED` |
| `created_at` | DATETIME, indexed | UTC (stored naive, serialised with a `Z`) |

Throughput (`throughput_mib_s`) is **computed** in the API from `file_size` and `duration_ms`, not stored.

### `benchmark_results`: one row per file size per benchmark run

| Column | Type | Notes |
|--------|------|-------|
| `id` | INTEGER, PK autoincrement | |
| `run_id` | VARCHAR(36), indexed | Groups the rows of one run |
| `file_size` | BIGINT | 1, 5, 10, 20 MiB by default |
| `iterations` | INTEGER | Repetitions per size; the median is stored |
| `rsa_key_size` | INTEGER | 2048 |
| `aes_encrypt_ms`, `aes_decrypt_ms` | FLOAT | AES-256-GCM only |
| `rsa_wrap_ms`, `rsa_unwrap_ms` | FLOAT | RSA-OAEP on the 32-byte key only |
| `total_encrypt_ms`, `total_decrypt_ms` | FLOAT | Full hybrid operation including `.svault` JSON/Base64 work |
| `package_size` | BIGINT | Resulting package size |
| `created_at` | DATETIME, indexed | UTC |

Benchmarks have their own table, so synthetic runs never change the dashboard statistics. The
integration test verifies this, and `DELETE /api/history` intentionally keeps them.

### Never stored anywhere
Plaintext files, ciphertext, `.svault` packages, private keys, public keys, AES keys, nonces and
passphrases. The integration test scans the raw SQLite file and the server log for all of these.

## 6. Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `SECUREVAULT_MAX_FILE_SIZE` | `26214400` (25 MiB) | Plaintext upload limit |
| *(derived)* `max_package_size` | `4·⌈max_file/3⌉ + 64 KiB` = **35,018,072 B** | `.svault` upload limit (Base64 is ~33.4% larger) |
| `SECUREVAULT_MAX_KEY_SIZE` | `16384` | PEM key limit |
| `SECUREVAULT_DEFAULT_REQUEST_SIZE` | `1048576` | Body limit for endpoints without file payloads |
| `SECUREVAULT_DB_URL` | `sqlite:///<backend>/securevault.db` | Database |
| `SECUREVAULT_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Allowed browser origins |
| `SECUREVAULT_LOG_LEVEL` | `INFO` | Logging level |
| `VITE_BACKEND_URL` (frontend) | `http://127.0.0.1:8000` | Proxy target |
| `VITE_API_BASE_URL` (frontend) | `/api` | Axios base URL |

Whole-request limits: encrypt = max file + max key + 64 KiB = **26,296,320 B**; decrypt and
integrity = max package + max key + 64 KiB = **35,099,992 B**; all other endpoints 1 MiB.

## 7. Frontend structure

| Route | Page | Backend calls |
|-------|------|---------------|
| `/` | Dashboard | `GET /api/stats`, `GET /api/history?limit=8`, health |
| `/encrypt` | Encrypt File | `POST /api/encrypt` |
| `/decrypt` | Decrypt File | `POST /api/decrypt` |
| `/keys` | Key Management | `POST /api/keys/generate`, `POST /api/keys/validate` |
| `/integrity` | Integrity Verification | `POST /api/integrity/check` |
| `/history` | Activity History | `GET /api/history`, `GET /api/history/{operation_id}`, `DELETE /api/history` |
| `/performance` | Performance Analytics | `GET /api/performance`, `GET`/`POST /api/performance/benchmarks` |
| `/settings` | Settings | `GET /api/health`, `DELETE /api/history` |

Responsive shell: full sidebar at ≥ 1024 px, an 80 px icon rail at 768–1023 px, and a top bar
with a slide-in drawer below 768 px. Pages are lazy-loaded (`React.lazy`), so Recharts only
downloads with the chart pages. Dark theme by default; the theme choice is stored in `localStorage`
(`sv-theme`) and applied before first paint by an inline script in `index.html`.

Chart colours are the validated categorical palette (blue `Encrypt`, orange `Decrypt`, aqua
`Integrity`). Blue and violet together failed the colour-vision-deficiency (CVD) check, so violet
stays a UI accent only. Every chart has a legend, a hover tooltip and a **Table** view, and
animations are disabled under `prefers-reduced-motion`.
