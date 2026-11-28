#!/usr/bin/env python3
"""SecureVault live end-to-end integration test.

Runs against already-running servers, by default through the Vite dev proxy
(http://127.0.0.1:5173/api), exactly as the browser does. It keeps a ledger of every
operation it performs, so it can predict the exact dashboard and history numbers and
compare them field by field.

Usually started by scripts/run_integration.sh, which also provides an isolated
temporary database. To run it by hand against running servers:

    backend/.venv/bin/python scripts/integration_test.py \
        --base-url http://127.0.0.1:5173/api --db /path/to/test.db --logs /path/to/backend.log

WARNING: this test calls DELETE /api/history. Never point it at a database whose
history you want to keep.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

MIB = 1024 * 1024
INTEGRITY_FAILURE_CODES = {"MALFORMED_PACKAGE", "UNSUPPORTED_VERSION", "KEY_MISMATCH", "KEY_UNWRAP_FAILED", "AUTHENTICATION_FAILED"}


# ----------------------------------------------------------------------------- reporting


@dataclass
class Check:
    section: str
    name: str
    ok: bool
    detail: str = ""


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)
    section: str = ""

    def start(self, title: str) -> None:
        self.section = title
        print(f"\n=== {title} ===")

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append(Check(self.section, name, bool(ok), detail))
        mark = "PASS" if ok else "FAIL"
        print(f"  [{mark}] {name}" + (f"  ({detail})" if detail else ""))
        return bool(ok)

    @property
    def failed(self) -> list[Check]:
        return [c for c in self.checks if not c.ok]


# ----------------------------------------------------------------------------- ledger


@dataclass
class Ledger:
    """Every operation the test performs, used to predict /api/stats and /api/history exactly."""

    rows: Counter = field(default_factory=Counter)  # (operation_type, status) -> count
    error_codes: Counter = field(default_factory=Counter)  # (operation_type, error_code) -> count
    bytes_encrypted: int = 0
    bytes_decrypted: int = 0
    encrypted_sizes: list[int] = field(default_factory=list)
    operation_ids: list[str] = field(default_factory=list)

    def add(self, op: str, status: str, error_code: str | None = None, op_id: str | None = None) -> None:
        self.rows[(op, status)] += 1
        if error_code:
            self.error_codes[(op, error_code)] += 1
        if op_id:
            self.operation_ids.append(op_id)

    def count(self, op: str | None = None, status: str | None = None) -> int:
        return sum(v for (o, s), v in self.rows.items() if (op is None or o == op) and (status is None or s == status))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def flip_b64(value: str, index: int) -> str:
    raw = bytearray(base64.b64decode(value))
    raw[index] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()


def unwrap_aes_key(package_bytes: bytes, private_pem: str, passphrase: str | None = None) -> bytes:
    """Recover a package's AES key locally, so the test can search the DB for it."""
    doc = json.loads(package_bytes)
    key = serialization.load_pem_private_key(private_pem.encode(), password=passphrase.encode() if passphrase else None)
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return key.decrypt(base64.b64decode(doc["header"]["encrypted_key"]), oaep)


# ----------------------------------------------------------------------------- test


def run(base_url: str, db_path: Path | None, log_paths: list[Path], report: Report) -> dict:
    client = httpx.Client(base_url=base_url, timeout=300)
    ledger = Ledger()
    marker = f"SECUREVAULT-PLAINTEXT-MARKER-{secrets.token_hex(8)}"
    passphrase = f"pass-{secrets.token_hex(6)}"
    timings: dict[str, float] = {}

    def encrypt(name: str, data: bytes, public_pem: str) -> httpx.Response:
        return client.post("/encrypt", files={"file": (name, data, "application/octet-stream")}, data={"public_key_text": public_pem})

    def decrypt(pkg: bytes, private_pem: str, endpoint: str = "/decrypt", pw: str | None = None) -> httpx.Response:
        form = {"private_key_text": private_pem}
        if pw:
            form["passphrase"] = pw
        return client.post(endpoint, files={"package": ("package.svault", pkg, "application/octet-stream")}, data=form)

    # ------------------------------------------------------------------ 0. preconditions
    report.start("0. Preconditions")
    health = client.get("/health")
    report.check("GET /api/health through the proxy returns 200", health.status_code == 200, health.json().get("crypto_backend", ""))
    stats0 = client.get("/stats").json()
    report.check("Database starts empty (isolated temp DB)", stats0["total_operations"] == 0, f"total_operations={stats0['total_operations']}")

    # ------------------------------------------------------------------ 1. key lifecycle
    report.start("1. Key lifecycle")
    r = client.post("/keys/generate", json={"key_size": 2048})
    key_a = r.json()
    report.check("Generate RSA-2048 key pair A", r.status_code == 201 and key_a["key_size"] == 2048 and key_a["private_key_pem"].startswith("-----BEGIN PRIVATE KEY-----"), f"fingerprint {key_a['fingerprint'][:16]}…")
    ledger.add("KEY_GENERATE", "SUCCESS")

    r = client.post("/keys/generate", json={"key_size": 2048, "passphrase": passphrase})
    key_p = r.json()
    report.check("Generate passphrase-protected RSA-2048 key pair P", r.status_code == 201 and key_p["private_key_encrypted"] and key_p["private_key_pem"].startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
    ledger.add("KEY_GENERATE", "SUCCESS")

    r = client.post("/keys/generate", json={})
    key_b = r.json()
    report.check("Generate unrelated key pair B (for wrong-key tests)", r.status_code == 201 and key_b["fingerprint"] != key_a["fingerprint"])
    ledger.add("KEY_GENERATE", "SUCCESS")

    def validate(text: str, pw: str | None = None) -> dict:
        form = {"key_text": text}
        if pw:
            form["passphrase"] = pw
        return client.post("/keys/validate", data=form).json()

    v = validate(key_a["public_key_pem"])
    report.check("Validate public key A", v["valid"] and v["key_type"] == "public" and v["key_size"] == 2048 and v["fingerprint"] == key_a["fingerprint"])
    v = validate(key_a["private_key_pem"])
    report.check("Validate private key A (same fingerprint as public)", v["valid"] and v["key_type"] == "private" and v["fingerprint"] == key_a["fingerprint"])
    v = validate(key_p["public_key_pem"])
    report.check("Validate public key P", v["valid"] and v["key_type"] == "public")
    v = validate(key_p["private_key_pem"])
    report.check("Encrypted private key P without passphrase -> PASSPHRASE_REQUIRED", not v["valid"] and v["encrypted"] and v["error_code"] == "PASSPHRASE_REQUIRED")
    v = validate(key_p["private_key_pem"], "wrong-passphrase")
    report.check("Encrypted private key P with wrong passphrase -> invalid", not v["valid"] and v["error_code"] == "INVALID_PRIVATE_KEY")
    v = validate(key_p["private_key_pem"], passphrase)
    report.check("Encrypted private key P with correct passphrase -> valid", v["valid"] and v["encrypted"] and v["fingerprint"] == key_p["fingerprint"])

    # ------------------------------------------------------------------ 2. round trips
    report.start("2. File round-trips (SHA-256 byte-for-byte)")
    samples = [
        ("empty.txt", b""),
        ("notes.txt", (f"{marker}\nHello SecureVault — ünïcödé ✓\n" * 20).encode()),
        ("sample.bin", os.urandom(64 * 1024)),
        ("large-12MiB.bin", os.urandom(12 * MIB)),
    ]
    packages: dict[str, bytes] = {}
    aes_keys: list[bytes] = []
    for name, data in samples:
        t0 = time.perf_counter()
        enc = encrypt(name, data, key_a["public_key_pem"])
        t_enc = time.perf_counter() - t0
        ok_enc = enc.status_code == 200 and enc.headers.get("x-securevault-original-size") == str(len(data))
        if ok_enc:
            ledger.add("ENCRYPT", "SUCCESS", op_id=enc.headers["x-securevault-operation-id"])
            ledger.bytes_encrypted += len(data)
            ledger.encrypted_sizes.append(len(data))
            packages[name] = enc.content
            aes_keys.append(unwrap_aes_key(enc.content, key_a["private_key_pem"]))
        t0 = time.perf_counter()
        dec = decrypt(enc.content, key_a["private_key_pem"])
        t_dec = time.perf_counter() - t0
        if dec.status_code == 200:
            ledger.add("DECRYPT", "SUCCESS", op_id=dec.headers["x-securevault-operation-id"])
            ledger.bytes_decrypted += len(dec.content)
        match = dec.status_code == 200 and sha256(dec.content) == sha256(data)
        disposition_ok = name in dec.headers.get("content-disposition", "")
        report.check(
            f"{name} ({len(data):,} B): encrypt -> decrypt, SHA-256 identical",
            ok_enc and match and disposition_ok and dec.headers.get("x-securevault-authenticated") == "true",
            f"sha256 {sha256(data)[:12]}…  package {len(enc.content):,} B  crypto enc {enc.headers.get('x-securevault-crypto-ms')} ms / dec {dec.headers.get('x-securevault-crypto-ms')} ms  wall {t_enc:.2f}s/{t_dec:.2f}s",
        )
        timings[name] = float(enc.headers.get("x-securevault-crypto-ms", "nan"))

    # passphrase-protected key round trip
    pw_data = f"{marker} passphrase round trip".encode()
    enc = encrypt("pw-notes.txt", pw_data, key_p["public_key_pem"])
    ledger.add("ENCRYPT", "SUCCESS", op_id=enc.headers.get("x-securevault-operation-id"))
    ledger.bytes_encrypted += len(pw_data)
    ledger.encrypted_sizes.append(len(pw_data))
    aes_keys.append(unwrap_aes_key(enc.content, key_p["private_key_pem"], passphrase))
    dec = decrypt(enc.content, key_p["private_key_pem"], pw=passphrase)
    ledger.add("DECRYPT", "SUCCESS", op_id=dec.headers.get("x-securevault-operation-id"))
    ledger.bytes_decrypted += len(dec.content)
    report.check("Passphrase key P: encrypt -> decrypt with passphrase, SHA-256 identical", enc.status_code == 200 and dec.status_code == 200 and sha256(dec.content) == sha256(pw_data))
    dec = decrypt(enc.content, key_p["private_key_pem"])
    ledger.add("DECRYPT", "FAILED", "PASSPHRASE_REQUIRED")
    report.check("Passphrase key P without passphrase -> 400 PASSPHRASE_REQUIRED, no plaintext", dec.status_code == 400 and dec.json()["error"]["code"] == "PASSPHRASE_REQUIRED" and marker.encode() not in dec.content)

    # intact package integrity check
    base_pkg = packages["notes.txt"]
    r = decrypt(base_pkg, key_a["private_key_pem"], endpoint="/integrity/check")
    body = r.json()
    ledger.add("INTEGRITY_CHECK", "SUCCESS", op_id=body.get("operation_id"))
    report.check("Integrity check on intact package -> verified, all checks pass, no plaintext", r.status_code == 200 and body["verified"] and all(c["passed"] for c in body["checks"]) and marker.encode() not in r.content)

    # ------------------------------------------------------------------ 3. failures & tampering
    report.start("3. Failure and tampering cases (both /api/decrypt and /api/integrity/check)")
    doc = json.loads(base_pkg)

    def mutated(fn) -> bytes:
        d = json.loads(json.dumps(doc))
        fn(d)
        return json.dumps(d, indent=2).encode()

    cases = [
        ("Wrong RSA private key (B)", base_pkg, key_b["private_key_pem"], "KEY_MISMATCH", None),
        ("1-byte flip in ciphertext", mutated(lambda d: d.update(ciphertext=flip_b64(d["ciphertext"], len(base64.b64decode(d["ciphertext"])) // 2))), key_a["private_key_pem"], "AUTHENTICATION_FAILED", (True, False)),
        ("1-byte flip in authentication tag", mutated(lambda d: d.update(tag=flip_b64(d["tag"], 0))), key_a["private_key_pem"], "AUTHENTICATION_FAILED", (True, False)),
        ("Header original_filename changed (AAD)", mutated(lambda d: d["header"].update(original_filename="invoice.exe")), key_a["private_key_pem"], "AUTHENTICATION_FAILED", (True, False)),
        ("Header recipient fingerprint changed (AAD)", mutated(lambda d: d["header"].update(recipient_key_fingerprint="0" * 64)), key_a["private_key_pem"], "AUTHENTICATION_FAILED", (True, False)),
        ("Malformed JSON (truncated package)", base_pkg[: len(base_pkg) // 2], key_a["private_key_pem"], "MALFORMED_PACKAGE", None),
        ("Invalid version (2)", mutated(lambda d: d.update(version=2)), key_a["private_key_pem"], "UNSUPPORTED_VERSION", None),
    ]
    for label, pkg, priv, code, unwrap_tag in cases:
        d = decrypt(pkg, priv)
        dec_ok = d.status_code == 400 and d.headers.get("content-type", "").startswith("application/json") and d.json() == {"error": d.json()["error"]} and d.json()["error"]["code"] == code
        leaked = marker.encode() in d.content
        ledger.add("DECRYPT", "FAILED", code)

        i = decrypt(pkg, priv, endpoint="/integrity/check")
        ib = i.json()
        checks = {c["name"]: c["passed"] for c in ib.get("checks", [])}
        int_ok = i.status_code == 200 and ib["verified"] is False and ib["status"] == code
        if unwrap_tag:
            int_ok = int_ok and checks.get("RSA-OAEP key unwrap") is unwrap_tag[0] and checks.get("AES-256-GCM tag verification") is unwrap_tag[1]
        leaked = leaked or marker.encode() in i.content
        ledger.add("INTEGRITY_CHECK", "FAILED", code, op_id=ib.get("operation_id"))
        detail = f"decrypt {d.status_code} {d.json().get('error', {}).get('code')} | integrity verified={ib.get('verified')} {ib.get('status')}"
        if unwrap_tag:
            detail += f" (unwrap={checks.get('RSA-OAEP key unwrap')}, tag={checks.get('AES-256-GCM tag verification')})"
        report.check(f"{label} -> {code}, no plaintext returned", dec_ok and int_ok and not leaked, detail)

    # ------------------------------------------------------------------ 4. dashboard & history sync
    report.start("4. Dashboard and history match the ledger exactly")
    stats = client.get("/stats").json()
    expected = {
        "total_operations": ledger.count(),
        "total_encrypted": ledger.count("ENCRYPT", "SUCCESS"),
        "total_decrypted": ledger.count("DECRYPT", "SUCCESS"),
        "successful_operations": ledger.count(status="SUCCESS"),
        "failed_operations": ledger.count(status="FAILED"),
        "successful_encryptions": ledger.count("ENCRYPT", "SUCCESS"),
        "failed_encryptions": ledger.count("ENCRYPT", "FAILED"),
        "successful_decryptions": ledger.count("DECRYPT", "SUCCESS"),
        "failed_decryptions": ledger.count("DECRYPT", "FAILED"),
        "integrity_passed": ledger.count("INTEGRITY_CHECK", "SUCCESS"),
        "integrity_failed": sum(v for (o, c), v in ledger.error_codes.items() if o == "INTEGRITY_CHECK" and c in INTEGRITY_FAILURE_CODES),
        "keys_generated": ledger.count("KEY_GENERATE", "SUCCESS"),
        "total_bytes_encrypted": ledger.bytes_encrypted,
        "total_bytes_decrypted": ledger.bytes_decrypted,
    }
    mismatches = {k: (stats[k], v) for k, v in expected.items() if stats[k] != v}
    report.check(f"/api/stats: all {len(expected)} counters equal the ledger", not mismatches, "mismatches: " + str(mismatches) if mismatches else
                 f"{expected['total_operations']} ops = {expected['successful_operations']} success + {expected['failed_operations']} failed; integrity {expected['integrity_passed']}✓/{expected['integrity_failed']}✗")
    report.check("/api/stats: average encrypt/decrypt times are real (> 0)", (stats["avg_encrypt_ms"] or 0) > 0 and (stats["avg_decrypt_ms"] or 0) > 0, f"avg enc {stats['avg_encrypt_ms']} ms, avg dec {stats['avg_decrypt_ms']} ms")
    today = datetime.now(UTC).date().isoformat()
    day = next((d for d in stats["activity_by_day"] if d["date"] == today), None)
    report.check("/api/stats: today's chart bucket matches", day is not None and day["encrypt"] == expected["total_encrypted"] and day["decrypt"] == expected["total_decrypted"]
                 and day["integrity"] == expected["integrity_passed"] and day["failed"] == expected["failed_operations"], str(day))
    buckets = {b["bucket"]: b["count"] for b in stats["size_buckets"]}
    exp_buckets = Counter("< 100 KB" if s < 100 * 1024 else "100 KB – 1 MB" if s < MIB else "1 – 10 MB" if s < 10 * MIB else "> 10 MB" for s in ledger.encrypted_sizes)
    report.check("/api/stats: file-size buckets match", all(buckets[k] == exp_buckets.get(k, 0) for k in buckets), str(buckets))

    hist = client.get("/history", params={"limit": 200}).json()
    report.check("/api/history total equals ledger", hist["total"] == ledger.count(), f"{hist['total']} records")
    per_type_ok = all(
        client.get("/history", params={"operation_type": op, "status": st, "limit": 1}).json()["total"] == n
        for (op, st), n in ledger.rows.items()
    )
    report.check("/api/history filters (type x status) match every ledger cell", per_type_ok, ", ".join(f"{o}/{s}={n}" for (o, s), n in sorted(ledger.rows.items())))
    hist_codes = Counter((it["operation_type"], it["error_code"]) for it in hist["items"] if it["error_code"])
    report.check("/api/history error codes match exactly", hist_codes == ledger.error_codes, ", ".join(f"{o}:{c}={n}" for (o, c), n in sorted(hist_codes.items())))
    ids_ok = all(client.get(f"/history/{i}").status_code == 200 for i in ledger.operation_ids if i)
    report.check("Every operation ID returned by the API resolves via /api/history/{id}", ids_ok, f"{len([i for i in ledger.operation_ids if i])} IDs")
    found = client.get("/history", params={"search": "large-12MiB"}).json()
    report.check("History filename search finds the large file (encrypt + decrypt)", found["total"] == 2)

    if db_path:
        raw = b"".join(p.read_bytes() for p in [db_path, Path(f"{db_path}-journal"), Path(f"{db_path}-wal")] if p.exists())
        secrets_found = []
        for label, pem in (("private key A", key_a["private_key_pem"]), ("private key B", key_b["private_key_pem"]), ("private key P", key_p["private_key_pem"])):
            body_lines = [ln.encode() for ln in pem.splitlines() if ln and not ln.startswith("-----")]
            if any(ln in raw for ln in body_lines):
                secrets_found.append(label)
        for n, k in enumerate(aes_keys):
            if k in raw or k.hex().encode() in raw or base64.b64encode(k) in raw:
                secrets_found.append(f"AES key #{n}")
        for label, needle in (("'PRIVATE KEY' marker", b"PRIVATE KEY"), ("passphrase", passphrase.encode()), ("plaintext marker", marker.encode())):
            if needle in raw:
                secrets_found.append(label)
        report.check(
            "SQLite file contains no private keys, AES keys, passphrase or plaintext",
            not secrets_found,
            f"scanned {len(raw):,} bytes for 3 private keys (every Base64 line), {len(aes_keys)} AES keys (raw/hex/Base64), passphrase, plaintext"
            + (f"; FOUND: {secrets_found}" if secrets_found else ""),
        )
    for log in log_paths:
        text = log.read_bytes() if log.exists() else b""
        leaks = [lbl for lbl, needle in (("PRIVATE KEY", b"PRIVATE KEY"), ("passphrase", passphrase.encode()), ("plaintext", marker.encode())) if needle in text]
        leaks += [f"AES key #{n}" for n, k in enumerate(aes_keys) if k.hex().encode() in text or base64.b64encode(k) in text]
        report.check(f"Server log {log.name} contains no key material or plaintext", not leaks, f"{len(text):,} bytes" + (f"; FOUND {leaks}" if leaks else ""))

    # ------------------------------------------------------------------ 5. performance
    report.start("5. Performance analytics and benchmarks")
    stats_before = client.get("/stats").json()
    perf = client.get("/performance").json()
    report.check("GET /api/performance: one point per successful encrypt/decrypt", len(perf["encrypt_points"]) == ledger.count("ENCRYPT", "SUCCESS") and len(perf["decrypt_points"]) == ledger.count("DECRYPT", "SUCCESS"),
                 f"{len(perf['encrypt_points'])} encrypt / {len(perf['decrypt_points'])} decrypt points")
    big = max(perf["encrypt_points"], key=lambda p: p["file_size"])
    report.check("GET /api/performance: timings and throughput are real", big["duration_ms"] > 0 and big["total_ms"] >= big["duration_ms"] and (big["throughput_mib_s"] or 0) > 0,
                 f"12 MiB encrypt: crypto {big['duration_ms']:.2f} ms, server total {big['total_ms']:.2f} ms, {big['throughput_mib_s']} MiB/s")

    t0 = time.perf_counter()
    r = client.post("/performance/benchmarks", json={"sizes_mb": [1, 5, 10, 20], "iterations": 3})
    wall = time.perf_counter() - t0
    run_ = r.json()
    rows = run_.get("results", [])
    report.check("POST /api/performance/benchmarks (1, 5, 10, 20 MB x 3) -> 201", r.status_code == 201 and [x["file_size"] for x in rows] == [m * MIB for m in (1, 5, 10, 20)], f"{wall:.2f}s wall")
    for x in rows:
        print(f"         {x['file_size'] // MIB:>2} MiB: AES enc {x['aes_encrypt_ms']:7.2f} ms  dec {x['aes_decrypt_ms']:7.2f} ms | RSA wrap {x['rsa_wrap_ms']:.3f} ms  unwrap {x['rsa_unwrap_ms']:.3f} ms | "
              f"total enc {x['total_encrypt_ms']:7.1f} ms  dec {x['total_decrypt_ms']:7.1f} ms | AES {x['aes_encrypt_throughput_mib_s']} MiB/s")
    report.check("Benchmark timings are positive and package sizes include Base64 overhead",
                 all(x["aes_encrypt_ms"] > 0 and x["rsa_unwrap_ms"] > 0 and x["total_encrypt_ms"] >= x["aes_encrypt_ms"] and x["package_size"] > x["file_size"] * 4 / 3 for x in rows))
    if rows:
        aes_growth = rows[-1]["aes_encrypt_ms"] / rows[0]["aes_encrypt_ms"]
        rsa_spread = max(x["rsa_wrap_ms"] for x in rows) / min(x["rsa_wrap_ms"] for x in rows)
        report.check("AES time scales with size while RSA wrap stays roughly constant", aes_growth > 3 and rsa_spread < 5,
                     f"AES 20MB/1MB = {aes_growth:.1f}x, RSA wrap max/min = {rsa_spread:.1f}x")
    listed = client.get("/performance/benchmarks").json()["runs"]
    report.check("GET /api/performance/benchmarks returns the stored run", len(listed) >= 1 and listed[0]["run_id"] == run_.get("run_id"))
    stats_after = client.get("/stats").json()
    changed = {k: (stats_before[k], stats_after[k]) for k in stats_before if k != "last_operation_at" and stats_before[k] != stats_after[k]}
    report.check("Benchmark did NOT change /api/stats or /api/history", not changed and client.get("/history").json()["total"] == ledger.count(), str(changed) if changed else "stats identical")

    # ------------------------------------------------------------------ 6. clear history
    report.start("6. Clear history")
    r = client.delete("/history")
    report.check("DELETE /api/history deletes every activity record", r.status_code == 200 and r.json()["deleted"] == ledger.count(), f"deleted={r.json().get('deleted')}")
    s = client.get("/stats").json()
    zero_keys = [k for k in expected if s[k] != 0]
    report.check("/api/stats is back to an empty state", not zero_keys and s["avg_encrypt_ms"] is None and s["last_operation_at"] is None
                 and all(d["encrypt"] == d["decrypt"] == d["integrity"] == d["failed"] == 0 for d in s["activity_by_day"]), f"non-zero: {zero_keys}" if zero_keys else "all counters 0")
    h = client.get("/history").json()
    report.check("/api/history is empty", h["total"] == 0 and h["items"] == [])
    p = client.get("/performance").json()
    report.check("/api/performance has no user points", p["encrypt_points"] == [] and p["decrypt_points"] == [])
    b = client.get("/performance/benchmarks").json()["runs"]
    report.check("Benchmark results are kept (separate table, by design)", len(b) == 1)

    return {"ledger": {f"{o}/{s}": n for (o, s), n in sorted(ledger.rows.items())}, "expected_stats": expected, "benchmark": rows, "timings": timings}


def _force_utf8_output() -> None:
    """Make stdout/stderr UTF-8 so the report's ✓ / … characters never crash.

    On Windows, piped output defaults to the ANSI code page (e.g. cp1252), which cannot
    encode them and raised UnicodeEncodeError mid-run unless PYTHONIOENCODING=utf-8 was set.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):  # not a TextIOWrapper (e.g. replaced by a test harness)
            pass


def main() -> int:
    _force_utf8_output()
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-url", default="http://127.0.0.1:5173/api")
    parser.add_argument("--db", type=Path, help="SQLite file the backend is using (scanned for secrets)")
    parser.add_argument("--logs", type=Path, nargs="*", default=[], help="Server log files to scan for secrets")
    parser.add_argument("--json", type=Path, help="Write a machine-readable summary here")
    args = parser.parse_args()

    report = Report()
    started = time.perf_counter()
    try:
        summary = run(args.base_url, args.db, args.logs, report)
    except Exception as exc:  # report unexpected errors as a failure, not a traceback-only exit
        report.check("Test run completed without an unexpected error", False, f"{type(exc).__name__}: {exc}")
        summary = {}
    elapsed = time.perf_counter() - started

    passed = len(report.checks) - len(report.failed)
    print(f"\n{'=' * 72}\nRESULT: {passed}/{len(report.checks)} checks passed in {elapsed:.1f}s")
    for c in report.failed:
        print(f"  FAILED [{c.section}] {c.name}: {c.detail}")
    if args.json:
        args.json.write_text(json.dumps({"passed": passed, "total": len(report.checks), "elapsed_s": round(elapsed, 2),
                                         "checks": [c.__dict__ for c in report.checks], **summary}, indent=2, default=str))
    return 0 if not report.failed else 1


if __name__ == "__main__":
    sys.exit(main())
