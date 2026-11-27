from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from .common import UTCDateTime

MEASUREMENT_SCOPE = (
    "Cryptographic processing time only, measured on the server with time.perf_counter_ns. "
    "Excludes file upload/download and network transfer."
)


class PerformancePoint(BaseModel):
    operation_id: str
    file_size: int
    duration_ms: float
    total_ms: float | None
    throughput_mib_s: float | None
    created_at: UTCDateTime


class PerformanceResponse(BaseModel):
    measurement_scope: str = MEASUREMENT_SCOPE
    encrypt_points: list[PerformancePoint]
    decrypt_points: list[PerformancePoint]
    avg_encrypt_ms: float | None
    avg_decrypt_ms: float | None
    avg_encrypt_throughput_mib_s: float | None
    avg_decrypt_throughput_mib_s: float | None


class BenchmarkRequest(BaseModel):
    sizes_mb: list[int] = Field(default_factory=lambda: [1, 5, 10, 20], min_length=1, max_length=6)
    iterations: int = Field(default=3, ge=1, le=10)

    @field_validator("sizes_mb")
    @classmethod
    def _sizes(cls, value: list[int]) -> list[int]:
        if any(s < 1 or s > 25 for s in value):
            raise ValueError("each size must be between 1 and 25 MB")
        return sorted(set(value))


class BenchmarkRow(BaseModel):
    file_size: int
    rsa_key_size: int
    aes_encrypt_ms: float
    aes_decrypt_ms: float
    rsa_wrap_ms: float
    rsa_unwrap_ms: float
    total_encrypt_ms: float
    total_decrypt_ms: float
    package_size: int
    aes_encrypt_throughput_mib_s: float | None
    aes_decrypt_throughput_mib_s: float | None


class BenchmarkRun(BaseModel):
    run_id: str
    created_at: UTCDateTime
    iterations: int
    measurement_scope: str = (
        "In-memory benchmark: random data from os.urandom, median of N iterations. "
        "aes_* = AES-256-GCM only; rsa_* = RSA-OAEP on the 32-byte key only; "
        "total_* = full hybrid operation including .svault JSON/Base64 packaging. No disk or network I/O."
    )
    results: list[BenchmarkRow]


class BenchmarkListResponse(BaseModel):
    runs: list[BenchmarkRun]
