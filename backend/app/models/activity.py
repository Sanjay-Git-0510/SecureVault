"""Activity log: metadata about every operation. Contains no secrets or file data."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import BigInteger, DateTime, Float, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class OperationType:
    ENCRYPT = "ENCRYPT"
    DECRYPT = "DECRYPT"
    INTEGRITY_CHECK = "INTEGRITY_CHECK"
    KEY_GENERATE = "KEY_GENERATE"
    ALL = (ENCRYPT, DECRYPT, INTEGRITY_CHECK, KEY_GENERATE)


class OperationStatus:
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    ALL = (SUCCESS, FAILED)


def utcnow() -> datetime:
    """Naive UTC timestamp (SQLite has no time-zone type; the API adds the 'Z')."""
    return datetime.now(UTC).replace(tzinfo=None)


class Activity(Base):
    __tablename__ = "activities"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    operation_type: Mapped[str] = mapped_column(String(20), index=True)
    filename: Mapped[str | None] = mapped_column(String(255))
    # Original (plaintext) size in bytes, when known.
    file_size: Mapped[int | None] = mapped_column(BigInteger)
    # Size of the .svault package produced (encrypt) or submitted (decrypt/integrity).
    package_size: Mapped[int | None] = mapped_column(BigInteger)
    content_type: Mapped[str | None] = mapped_column(String(127))
    algorithm: Mapped[str] = mapped_column(String(80))
    # Cryptographic processing time only (perf_counter_ns based).
    duration_ms: Mapped[float | None] = mapped_column(Float)
    # Server-side handling time (read + validate + crypto + packaging); excludes network.
    total_ms: Mapped[float | None] = mapped_column(Float)
    status: Mapped[str] = mapped_column(String(10), index=True)
    error_code: Mapped[str | None] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
