"""Benchmark experiment: real measurements of hybrid encryption at several file sizes.

For each size: random data (os.urandom) -> full hybrid encrypt -> parse -> full hybrid
decrypt, repeated N times. The median of each timing is stored. A fresh RSA-2048 key pair
is generated per run, and each iteration uses a fresh AES key and nonce, as in real use.
Everything happens in memory; there is no disk or network I/O.
"""

from __future__ import annotations

import os
import statistics
import uuid
from collections import defaultdict
from time import perf_counter_ns

from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.crypto import hybrid, package
from app.models.activity import utcnow
from app.models.benchmark import BenchmarkResult
from app.schemas.activity import throughput_mib_s
from app.schemas.performance import BenchmarkRow, BenchmarkRun

MIB = 1024 * 1024
BENCHMARK_RSA_BITS = 2048


def _ms(start: int, end: int) -> float:
    return (end - start) / 1_000_000


def _run_one(data: bytes, private_key: rsa.RSAPrivateKey) -> dict[str, float | int]:
    enc = hybrid.hybrid_encrypt(
        data,
        private_key.public_key(),
        original_filename="benchmark.bin",
        content_type="application/octet-stream",
        file_extension=".bin",
    )
    t0 = perf_counter_ns()
    pkg = package.parse(enc.package_bytes)
    t1 = perf_counter_ns()
    dec = hybrid.hybrid_decrypt(pkg, private_key)
    if dec.plaintext != data:  # sanity check: a benchmark must also be correct
        raise RuntimeError("Benchmark round-trip mismatch")
    return {
        "aes_encrypt_ms": enc.aes_ms,
        "aes_decrypt_ms": dec.aes_ms,
        "rsa_wrap_ms": enc.rsa_ms,
        "rsa_unwrap_ms": dec.rsa_ms,
        "total_encrypt_ms": enc.crypto_ms + enc.packaging_ms,
        "total_decrypt_ms": _ms(t0, t1) + dec.crypto_ms,
        "package_size": len(enc.package_bytes),
    }


def _to_row(r: BenchmarkResult) -> BenchmarkRow:
    return BenchmarkRow(
        file_size=r.file_size,
        rsa_key_size=r.rsa_key_size,
        aes_encrypt_ms=r.aes_encrypt_ms,
        aes_decrypt_ms=r.aes_decrypt_ms,
        rsa_wrap_ms=r.rsa_wrap_ms,
        rsa_unwrap_ms=r.rsa_unwrap_ms,
        total_encrypt_ms=r.total_encrypt_ms,
        total_decrypt_ms=r.total_decrypt_ms,
        package_size=r.package_size,
        aes_encrypt_throughput_mib_s=throughput_mib_s(r.file_size, r.aes_encrypt_ms),
        aes_decrypt_throughput_mib_s=throughput_mib_s(r.file_size, r.aes_decrypt_ms),
    )


def run_benchmark(db: Session, sizes_mb: list[int], iterations: int) -> BenchmarkRun:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=BENCHMARK_RSA_BITS)
    _run_one(os.urandom(64 * 1024), private_key)  # warm-up (lazy init inside OpenSSL)

    run_id = str(uuid.uuid4())
    created_at = utcnow()
    rows: list[BenchmarkResult] = []
    for size_mb in sizes_mb:
        data = os.urandom(size_mb * MIB)
        samples = [_run_one(data, private_key) for _ in range(iterations)]
        median = {k: statistics.median(s[k] for s in samples) for k in samples[0] if k != "package_size"}
        rows.append(
            BenchmarkResult(
                run_id=run_id,
                file_size=len(data),
                iterations=iterations,
                rsa_key_size=BENCHMARK_RSA_BITS,
                package_size=int(samples[0]["package_size"]),
                created_at=created_at,
                **{k: round(v, 4) for k, v in median.items()},
            )
        )
        del data
    db.add_all(rows)
    db.commit()
    return BenchmarkRun(run_id=run_id, created_at=created_at, iterations=iterations, results=[_to_row(r) for r in rows])


def list_benchmark_runs(db: Session, limit: int = 5) -> list[BenchmarkRun]:
    run_ids = db.execute(
        select(BenchmarkResult.run_id, BenchmarkResult.created_at)
        .group_by(BenchmarkResult.run_id, BenchmarkResult.created_at)
        .order_by(BenchmarkResult.created_at.desc())
        .limit(limit)
    ).all()
    if not run_ids:
        return []
    results = db.scalars(
        select(BenchmarkResult)
        .where(BenchmarkResult.run_id.in_([r[0] for r in run_ids]))
        .order_by(BenchmarkResult.file_size)
    ).all()
    by_run: dict[str, list[BenchmarkResult]] = defaultdict(list)
    for r in results:
        by_run[r.run_id].append(r)
    return [
        BenchmarkRun(
            run_id=run_id,
            created_at=created_at,
            iterations=by_run[run_id][0].iterations,
            results=[_to_row(r) for r in by_run[run_id]],
        )
        for run_id, created_at in run_ids
    ]
