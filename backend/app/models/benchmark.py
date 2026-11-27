"""Benchmark experiment results. Kept separate so synthetic runs don't skew user statistics."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Float, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base
from app.models.activity import utcnow


class BenchmarkResult(Base):
    __tablename__ = "benchmark_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(36), index=True)
    file_size: Mapped[int] = mapped_column(BigInteger)
    iterations: Mapped[int] = mapped_column(Integer)
    rsa_key_size: Mapped[int] = mapped_column(Integer, default=2048)
    aes_encrypt_ms: Mapped[float] = mapped_column(Float)
    aes_decrypt_ms: Mapped[float] = mapped_column(Float)
    rsa_wrap_ms: Mapped[float] = mapped_column(Float)
    rsa_unwrap_ms: Mapped[float] = mapped_column(Float)
    total_encrypt_ms: Mapped[float] = mapped_column(Float)
    total_decrypt_ms: Mapped[float] = mapped_column(Float)
    package_size: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
