"""Dashboard statistics and performance analytics, computed from the activities table."""

from __future__ import annotations

from datetime import datetime, time, timedelta

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.models.activity import Activity, OperationStatus, OperationType, utcnow
from app.schemas.activity import throughput_mib_s
from app.schemas.performance import MEASUREMENT_SCOPE, PerformancePoint, PerformanceResponse
from app.schemas.stats import DailyActivity, SizeBucket, StatsResponse
from app.services.crypto_service import INTEGRITY_FAILURE_CODES

ACTIVITY_DAYS = 14
KB, MB = 1024, 1024 * 1024
SIZE_BUCKETS = [
    ("< 100 KB", 0, 100 * KB),
    ("100 KB – 1 MB", 100 * KB, MB),
    ("1 – 10 MB", MB, 10 * MB),
    ("> 10 MB", 10 * MB, None),
]
PERFORMANCE_POINT_LIMIT = 500


def _round(value: float | None, digits: int = 3) -> float | None:
    return round(value, digits) if value is not None else None


def compute_stats(db: Session) -> StatsResponse:
    # Counts, byte totals and average crypto time per (operation, status).
    grouped = db.execute(
        select(
            Activity.operation_type,
            Activity.status,
            func.count(),
            func.coalesce(func.sum(Activity.file_size), 0),
            func.avg(Activity.duration_ms),
        ).group_by(Activity.operation_type, Activity.status)
    ).all()
    counts: dict[tuple[str, str], int] = {}
    bytes_by: dict[tuple[str, str], int] = {}
    avg_by: dict[tuple[str, str], float | None] = {}
    for op, status, count, total_bytes, avg_ms in grouped:
        counts[(op, status)] = count
        bytes_by[(op, status)] = int(total_bytes)
        avg_by[(op, status)] = avg_ms

    def c(op: str, status: str) -> int:
        return counts.get((op, status), 0)

    S, F = OperationStatus.SUCCESS, OperationStatus.FAILED
    E, D, I, K = (OperationType.ENCRYPT, OperationType.DECRYPT, OperationType.INTEGRITY_CHECK, OperationType.KEY_GENERATE)

    integrity_failed = db.scalar(
        select(func.count()).where(
            Activity.operation_type == I, Activity.status == F, Activity.error_code.in_(INTEGRITY_FAILURE_CODES)
        )
    ) or 0

    # Activity per day for the last N days (zero-filled).
    today = utcnow().date()
    start = today - timedelta(days=ACTIVITY_DAYS - 1)
    day_col = func.date(Activity.created_at)
    daily_rows = db.execute(
        select(day_col, Activity.operation_type, Activity.status, func.count())
        .where(Activity.created_at >= datetime.combine(start, time.min))
        .group_by(day_col, Activity.operation_type, Activity.status)
    ).all()
    days = {(start + timedelta(days=i)).isoformat(): DailyActivity(date=(start + timedelta(days=i)).isoformat())
            for i in range(ACTIVITY_DAYS)}
    field_for = {E: "encrypt", D: "decrypt", I: "integrity"}
    for day, op, status, count in daily_rows:
        entry = days.get(str(day))
        if entry is None:
            continue
        if status == F:
            entry.failed += count
        elif op in field_for:
            setattr(entry, field_for[op], getattr(entry, field_for[op]) + count)

    # File-size distribution of successfully encrypted files.
    bucket_expr = case(
        *[
            ((Activity.file_size >= lo) & (Activity.file_size < hi), label) if hi else (Activity.file_size >= lo, label)
            for label, lo, hi in SIZE_BUCKETS
        ],
        else_="unknown",
    )
    bucket_rows = dict(
        db.execute(
            select(bucket_expr, func.count())
            .where(Activity.operation_type == E, Activity.status == S, Activity.file_size.is_not(None))
            .group_by(bucket_expr)
        ).all()
    )

    total_ops = sum(counts.values())
    return StatsResponse(
        total_operations=total_ops,
        total_encrypted=c(E, S),
        total_decrypted=c(D, S),
        successful_operations=sum(v for (_, st), v in counts.items() if st == S),
        failed_operations=sum(v for (_, st), v in counts.items() if st == F),
        successful_encryptions=c(E, S),
        failed_encryptions=c(E, F),
        successful_decryptions=c(D, S),
        failed_decryptions=c(D, F),
        integrity_passed=c(I, S),
        integrity_failed=integrity_failed,
        keys_generated=c(K, S),
        total_bytes_encrypted=bytes_by.get((E, S), 0),
        total_bytes_decrypted=bytes_by.get((D, S), 0),
        avg_encrypt_ms=_round(avg_by.get((E, S))),
        avg_decrypt_ms=_round(avg_by.get((D, S))),
        activity_by_day=list(days.values()),
        size_buckets=[SizeBucket(bucket=label, count=bucket_rows.get(label, 0)) for label, _, _ in SIZE_BUCKETS],
        last_operation_at=db.scalar(select(func.max(Activity.created_at))),
        measurement_scope=MEASUREMENT_SCOPE,
    )


def _points(db: Session, op: str) -> list[PerformancePoint]:
    rows = db.scalars(
        select(Activity)
        .where(
            Activity.operation_type == op,
            Activity.status == OperationStatus.SUCCESS,
            Activity.duration_ms.is_not(None),
            Activity.file_size.is_not(None),
        )
        .order_by(Activity.created_at.desc())
        .limit(PERFORMANCE_POINT_LIMIT)
    ).all()
    return [
        PerformancePoint(
            operation_id=r.id,
            file_size=r.file_size,
            duration_ms=r.duration_ms,
            total_ms=r.total_ms,
            throughput_mib_s=throughput_mib_s(r.file_size, r.duration_ms),
            created_at=r.created_at,
        )
        for r in reversed(rows)
    ]


def _avg(values: list[float | None]) -> float | None:
    clean = [v for v in values if v is not None]
    return round(sum(clean) / len(clean), 3) if clean else None


def performance_overview(db: Session) -> PerformanceResponse:
    enc = _points(db, OperationType.ENCRYPT)
    dec = _points(db, OperationType.DECRYPT)
    return PerformanceResponse(
        encrypt_points=enc,
        decrypt_points=dec,
        avg_encrypt_ms=_avg([p.duration_ms for p in enc]),
        avg_decrypt_ms=_avg([p.duration_ms for p in dec]),
        avg_encrypt_throughput_mib_s=_avg([p.throughput_mib_s for p in enc]),
        avg_decrypt_throughput_mib_s=_avg([p.throughput_mib_s for p in dec]),
    )

