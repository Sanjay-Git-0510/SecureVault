"""Activity-log persistence: record, query and clear operation metadata."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.models.activity import Activity


def record_activity(
    db: Session,
    *,
    operation_type: str,
    status: str,
    algorithm: str,
    filename: str | None = None,
    file_size: int | None = None,
    package_size: int | None = None,
    content_type: str | None = None,
    duration_ms: float | None = None,
    total_ms: float | None = None,
    error_code: str | None = None,
) -> Activity:
    activity = Activity(
        operation_type=operation_type,
        status=status,
        algorithm=algorithm,
        filename=filename[:255] if filename else None,
        file_size=file_size,
        package_size=package_size,
        content_type=content_type[:127] if content_type else None,
        duration_ms=round(duration_ms, 4) if duration_ms is not None else None,
        total_ms=round(total_ms, 4) if total_ms is not None else None,
        error_code=error_code,
    )
    db.add(activity)
    db.commit()
    return activity


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_activities(
    db: Session,
    *,
    operation_type: str | None = None,
    status: str | None = None,
    search: str | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[int, list[Activity]]:
    query = select(Activity)
    if operation_type:
        query = query.where(Activity.operation_type == operation_type)
    if status:
        query = query.where(Activity.status == status)
    if search:
        query = query.where(Activity.filename.ilike(f"%{_escape_like(search.strip())}%", escape="\\"))
    if date_from:
        query = query.where(Activity.created_at >= datetime.combine(date_from, time.min))
    if date_to:  # inclusive: everything before the start of the following day
        query = query.where(Activity.created_at < datetime.combine(date_to + timedelta(days=1), time.min))

    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(
        query.order_by(Activity.created_at.desc(), Activity.id).limit(limit).offset(offset)
    ).all()
    return total, list(items)


def get_activity(db: Session, operation_id: str) -> Activity | None:
    return db.get(Activity, operation_id)


def clear_activities(db: Session) -> int:
    result = db.execute(delete(Activity))
    db.commit()
    return result.rowcount or 0
