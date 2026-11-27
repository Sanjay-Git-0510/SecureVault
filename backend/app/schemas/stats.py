from __future__ import annotations

from pydantic import BaseModel

from .common import UTCDateTime


class DailyActivity(BaseModel):
    date: str
    encrypt: int = 0
    decrypt: int = 0
    integrity: int = 0
    failed: int = 0


class SizeBucket(BaseModel):
    bucket: str
    count: int


class StatsResponse(BaseModel):
    total_operations: int
    total_encrypted: int
    total_decrypted: int
    successful_operations: int
    failed_operations: int
    successful_encryptions: int
    failed_encryptions: int
    successful_decryptions: int
    failed_decryptions: int
    integrity_passed: int
    integrity_failed: int
    keys_generated: int
    total_bytes_encrypted: int
    total_bytes_decrypted: int
    avg_encrypt_ms: float | None
    avg_decrypt_ms: float | None
    activity_by_day: list[DailyActivity]
    size_buckets: list[SizeBucket]
    last_operation_at: UTCDateTime | None
    measurement_scope: str
