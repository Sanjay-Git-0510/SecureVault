# SecureVault – AAT Presentation and Viva Guide

**Title:** Design and Implementation of a Hybrid Cryptographic Secure File Sharing System Using
AES-256-GCM and RSA
**Domain:** Cryptography and Network Security

Details behind every claim: [cryptography.md](cryptography.md) · [architecture.md](architecture.md) ·
[testing.md](testing.md) · [api_documentation.md](api_documentation.md)

---

## 1. Slide outline (10 slides, about 12 minutes plus demo)

| # | Slide | Key points (keep the slide text short) |
|---|-------|----------------------------------------|
| 1 | **Title** | Project name, team, guide. One line: *"Files encrypted with AES-256-GCM; the AES key protected with RSA-2048-OAEP."* |
| 2 | **Problem and objectives** | Sharing files over untrusted channels needs confidentiality **and** integrity. Symmetric crypto is fast but key exchange is hard; RSA solves key exchange but can't encrypt files. Objectives: hybrid encryption, tamper detection, key management, performance evaluation, activity monitoring. |
| 3 | **Cryptographic building blocks** | AES-256-GCM: an AEAD cipher (confidentiality + 128-bit authentication tag), 96-bit nonce. RSA-OAEP with SHA-256/MGF1-SHA-256: randomised, chosen-ciphertext-secure padding. SHA-256 fingerprints. All from PyCA `cryptography` (OpenSSL); **no custom crypto**. |
| 4 | **Hybrid workflow** | Show the encryption diagram from cryptography.md §3: fresh AES key + nonce per file → encrypt file → wrap AES key with the recipient's public key → `.svault`. Decryption is the reverse, with tag verification **before** any plaintext is released. |
| 5 | **The `.svault` package** | Show a real package opened in an editor: versioned JSON header plus Base64 ciphertext and tag. Highlight: the **whole header is authenticated as AAD** (filename, size, wrapped key, nonce, recipient fingerprint), and the plaintext AES key is never included. |
| 6 | **System architecture** | React + Vite → (proxy) → FastAPI → crypto core → SQLite (metadata only). 8 modules. REST API with 13 operations. Errors in one JSON format. Uploads limited while they stream in. |
| 7 | **Security engineering** | Strict package parsing (canonical Base64, no duplicate fields); wrong-key detection; filename sanitisation (path traversal, **RTLO spoofing**); no keys, plaintext or passphrases in the DB or logs (verified by scanning); `no-store` responses; no stack traces. |
| 8 | **Live demo** | See §2. |
| 9 | **Results** | 162 backend + 38 frontend tests, 48/48 live integration checks, 172/172 responsive UI checks. Benchmark table (testing.md §5.5): **AES 0.37 → 17.8 ms (1 → 20 MiB); RSA wrap 0.06 → 0.09 ms, flat.** |
| 10 | **Limitations, future work, conclusion** | Private key processed by the local backend; no sender authentication; HTTP on localhost only; in-memory 25 MiB limit. Future: WebCrypto client-side decryption, RSA-PSS/Ed25519 signatures, chunked streaming AEAD, HTTPS, post-quantum key encapsulation (ML-KEM). |

Tip: put the benchmark chart from the Performance page on slide 9 (screenshot after running the
benchmark during rehearsal). It shows the hybrid argument visually.

---

## 2. Live demo script (about 6 minutes)

### Before the presentation
1. Verify the system: `scripts/run_integration.sh` must end with `INTEGRATION: ALL CHECKS PASSED`.
   Run it while your dev servers are **stopped**, because it needs ports 8000 and 5173.
2. Optional, for a clean dashboard: stop the backend and delete `backend/securevault.db`. It is
   recreated empty on the next start.
3. Start the servers in two terminals:
   ```bash
   cd backend && source .venv/bin/activate && uvicorn app.main:app --port 8000
   cd frontend && npm run dev
   ```
4. Open **http://127.0.0.1:5173**. Check that the top bar shows *Backend online*.
5. Prepare a small text file, e.g. `secret-note.txt` containing *"Exam answers are in drawer 3"*.
   Small files keep the `.svault` JSON readable during the tampering step.
6. Have a plain-text editor ready (VS Code or Notepad).

### Demo steps

| Step | Action | What to say |
|------|--------|-------------|
| 1. Dashboard | Show the empty states and the *Security status* card | "Every number here comes from the SQLite activity log. Nothing is hard-coded." |
| 2. Key generation | **Key Management** → RSA-2048 → *Generate key pair* → *Download public key* and *Download private key* → point at the fingerprint | "Keys are generated with the OS cryptographic RNG. The private key is shown once and never stored. The fingerprint is the SHA-256 of the public key." |
| 3. Validate | Paste the public key under *Validate a key* → *Validate with server* | "The server confirms it is RSA, at least 2048 bits, and shows the same fingerprint." |
| 4. Encrypt | **Encrypt File** → drop `secret-note.txt` → upload the public `.pem` → *Encrypt file* | Point at: algorithm, crypto time vs server total, original vs package size (Base64 overhead), recipient fingerprint. "A fresh AES-256 key and a 96-bit nonce were generated just for this file." |
| 5. Download | *Download .svault package*, open it in the editor | Show `format`, `version`, `header` (filename, `encrypted_key`, `nonce`, fingerprint), `ciphertext`, `tag`. "The AES key appears only RSA-encrypted. The header is readable but authenticated." |
| 6. Decrypt | **Decrypt File** → drop the `.svault` (the header preview appears) → upload the private key → *Decrypt file* | Green *Authentication successful*. Download the file and show its text is identical. |
| 7. Wrong key | Generate a second key pair, then decrypt with that private key | Red *Wrong private key* (`KEY_MISMATCH`). "RSA-OAEP cannot unwrap the AES key." |
| 8. **Tamper** | In the editor, change **one character in the middle of `"ciphertext"`** (e.g. a `k` to an `m`). Save as `tampered.svault`. | "An attacker flips one bit in transit." |
| 9. Integrity failure | **Integrity Verification** → `tampered.svault` + the correct private key → *Verify integrity* | Red *Authentication failed*. Steps: RSA-OAEP unwrap **Pass**, AES-256-GCM tag **Fail**. "The key was correct; the data was modified, and GCM caught it. Decrypt returns no partial output." |
| 10. Header tamper (AAD) | In the original `.svault`, change `"original_filename"` to `"invoice.exe"`; verify again | Fails the same way. "The header is authenticated data, so even renaming the file inside the package is detected." |
| 11. Sender identity | Point at the yellow box on the Integrity page | "GCM proves the data wasn't modified, but not *who* sent it. Anyone with my public key can create a valid package. That needs digital signatures." |
| 12. History | **Activity History** → filter *Failed* → open *Details* | The wrong-key and tampering failures with their error codes, sizes and timings. "Only metadata is stored: no files, no keys." |
| 13. Performance | **Performance Analytics** → *Run benchmark* (1/5/10/20 MB × 3, a few seconds) | Chart and table: "AES time grows with file size; RSA stays at a fraction of a millisecond at every size, because it only encrypts 32 bytes." Mention that crypto time excludes upload and download. |

**Tampering tips:**
- Change a character in the **middle** of the Base64 text, not one of the last 2–3 characters.
- If the JSON gets broken (a missing quote or brace), SecureVault reports `MALFORMED_PACKAGE`.
  That is also a correct rejection, just a different code.

**If something goes wrong live:**
- **"Backend offline":** start `uvicorn` in `backend/`.
- **Page won't load:** open `http://127.0.0.1:5173`. Vite binds to 127.0.0.1, so `localhost` can fail if it resolves to IPv6 `::1`.
- **Fallback:** Swagger UI at `http://127.0.0.1:8000/docs` demonstrates every endpoint.

---

## 3. Viva questions and answers

**Q1. Why hybrid encryption instead of only RSA or only AES?**
RSA-2048 with OAEP-SHA-256 can encrypt at most 190 bytes per operation and is slow; AES is fast
but needs a shared secret key. Hybrid gets both: AES-256-GCM encrypts the file, RSA-OAEP encrypts
only the 32-byte AES key, so only the recipient's private key can recover it. In our benchmark,
AES ran at about 1.1 GiB/s at 5–20 MiB, while one RSA unwrap took about 0.5 ms.

**Q2. Why AES-GCM rather than AES-CBC?**
GCM is an **AEAD** mode: it gives confidentiality *and* integrity (a 128-bit tag) in one primitive.
CBC only gives confidentiality. It needs a separate MAC applied in the right order
(encrypt-then-MAC), uses padding that has enabled padding-oracle attacks, and cannot authenticate
metadata. GCM needs no padding, is parallelisable, is hardware-accelerated (AES-NI, CLMUL), and
supports associated data, which we use for the header.

**Q3. What is the AAD, and why is the whole header in it?**
Associated data is authenticated by the GCM tag but not encrypted. We bind the canonical JSON of
the format, version and entire header. So an attacker cannot rename the file (`report.pdf` to
`invoice.exe`), change the declared size, swap in a different wrapped key or nonce, or edit the
recipient fingerprint without the tag check failing. We demonstrate this live, and the
integration test checks it.

**Q4. Why RSA-OAEP with SHA-256 and not PKCS#1 v1.5?**
PKCS#1 v1.5 encryption padding is vulnerable to **Bleichenbacher's adaptive chosen-ciphertext
(padding-oracle) attack**, and variants such as ROBOT still appear in practice. OAEP is randomised
and provably IND-CCA2 secure in the random-oracle model. We use SHA-256 for both the OAEP hash and
MGF1, consistently on both sides, and the parser rejects any other algorithm identifier.

**Q5. Why does AES time grow with file size while RSA time stays flat?**
AES processes every 16-byte block of the file, so its cost is linear in size: 0.37 ms at 1 MiB,
17.8 ms at 20 MiB (48×). RSA only wraps the fixed 32-byte AES key, so its cost is constant: wrap
0.062–0.087 ms at every size. Unwrap (~0.5 ms) is slower than wrap because it uses the large
private exponent, while wrap uses e = 65537. That is the efficiency argument for hybrid crypto in
numbers.

**Q6. Does AES-GCM prove who sent the file? Does it give non-repudiation?**
No. The GCM tag only proves the data was produced by someone who knew the AES key. In our design
*anyone* with the recipient's public key can create a valid package, so there is no sender
authentication and no non-repudiation. That needs a **digital signature** by the sender (RSA-PSS
or Ed25519) over the header and ciphertext, verified with the sender's public key. It is listed as
future work and is stated in the UI.

**Q7. What happens if a GCM nonce is reused with the same key?**
It is catastrophic. The keystream repeats, so the XOR of two plaintexts leaks, and the GHASH
authentication key can be recovered, which allows forgeries. SecureVault generates a **new random
AES key for every file** and a fresh random 96-bit nonce, so a (key, nonce) pair is never reused.

**Q8. Why a 96-bit nonce?**
96 bits is GCM's native IV length (NIST SP 800-38D): the counter block is built directly from it.
Other lengths go through an extra GHASH step.

**Q9. Is RSA-2048 secure enough? What about quantum computers?**
RSA-2048 gives about 112-bit security, acceptable under NIST guidance until about 2030. 3072 and
4096 bits can be generated in the app; RSA-3072 gives about 128-bit security. A large quantum
computer running Shor's algorithm would break RSA, so a future version would use a post-quantum
key encapsulation mechanism (e.g. ML-KEM) for the key-wrapping step. AES-256 remains strong
against Grover's algorithm (about 128-bit effective).

**Q10. How do you know decryption never releases partial plaintext?**
PyCA's `AESGCM.decrypt` verifies the tag **before** returning anything and raises `InvalidTag` on
failure, so no bytes exist to return. Our API then answers with a JSON error. Tests flip ciphertext
and tag bytes and assert that the response contains only `{"error": …}` and none of a unique
plaintext marker.

**Q11. What is the fingerprint for, if you don't rely on it?**
It is the SHA-256 of the recipient's public key. It improves the error message (*wrong key* vs
*corrupted package*) and helps users confirm which key a package is for. It is **never a
shortcut**: RSA-OAEP unwrapping and GCM verification always run. A forged fingerprint still fails
at OAEP, and an edited fingerprint fails at GCM, because it is part of the AAD.

**Q12. Where does the private key go? Is that safe?**
For decryption it is sent over localhost to the local backend, used in memory for that one
request, and never written to the database or logs; tests scan both. This is an honest
**prototype limitation**: a production design would decrypt in the browser with WebCrypto
(which supports RSA-OAEP-SHA-256 and AES-GCM with AAD). The crypto core and package format were
designed to make that move possible.

**Q13. How did you measure performance, and what does the time include?**
`time.perf_counter_ns` on the server. `duration_ms` is cryptographic work only; `total_ms` adds
parsing, validation and JSON/Base64 packaging. Neither includes browser upload or download. The
benchmark uses random in-memory data, a warm-up, and the median of N runs. Packaging dominates the
total: at 20 MiB, AES took 17.8 ms but the full operation took 100 ms.

**Q14. Why is the package about 33% bigger than the file?**
Binary fields are Base64-encoded inside JSON (4 output characters per 3 bytes), plus a small
header. The text format was chosen for readability and for the tampering demonstration; a binary
container would remove the overhead.

**Q15. What other security measures did you implement?**
- Strict package parsing, including canonical Base64, so every edited character changes the
  authenticated bytes.
- Rejection of weak (<2048-bit) and non-RSA keys.
- Upload limits enforced while the upload streams in (25 MiB file, ~33.4 MiB package).
- Filename sanitisation against path traversal, control characters, Windows device names and
  **RTLO extension spoofing** (found during testing).
- Uploads kept in memory, never in temp files.
- `Cache-Control: no-store`, generic 500 errors, and validation errors that never echo secrets.

**Q16. What would you do next?**
1. Client-side WebCrypto decryption, so private keys never leave the browser.
2. Sender signatures (RSA-PSS or Ed25519) for authenticity.
3. Chunked or streaming AEAD for large files.
4. HTTPS deployment with user accounts.
5. A compact binary package format.
6. Post-quantum key encapsulation.
