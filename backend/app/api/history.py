from __future__ import annotations

from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.errors import SecureVaultError
from app.database.session import get_db
from app.schemas.activity import ActivityListResponse, ActivityOut, ClearHistoryResponse
from app.services import activity_service

router = APIRouter(prefix="/history", tags=["Activity History"])

OperationFilter = Literal["ENCRYPT", "DECRYPT", "INTEGRITY_CHECK", "KEY_GENERATE"]
StatusFilter = Literal["SUCCESS", "FAILED"]


@router.get("", response_model=ActivityListResponse, summary="List activity (filterable, paginated)")
def list_history(
    operation_type: OperationFilter | None = Query(default=None),
    status: StatusFilter | None = Query(default=None),
    search: str | None = Query(default=None, max_length=255, description="Filename substring"),
    date_from: date | None = Query(default=None, description="YYYY-MM-DD (inclusive, UTC)"),
    date_to: date | None = Query(default=None, description="YYYY-MM-DD (inclusive, UTC)"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> ActivityListResponse:
    if date_from and date_to and date_from > date_to:
        raise SecureVaultError("VALIDATION_ERROR", "date_from must be on or before date_to.", 422)
    total, items = activity_service.list_activities(
        db, operation_type=operation_type, status=status, search=search,
        date_from=date_from, date_to=date_to, limit=limit, offset=offset,
    )
    return ActivityListResponse(
        total=total, limit=limit, offset=offset, items=[ActivityOut.model_validate(a) for a in items]
    )


@router.get("/{operation_id}", response_model=ActivityOut, summary="Get one operation")
def get_history_item(operation_id: str, db: Session = Depends(get_db)) -> ActivityOut:
    activity = activity_service.get_activity(db, operation_id)
    if activity is None:
        raise SecureVaultError("NOT_FOUND", "No operation with that ID.", 404)
    return ActivityOut.model_validate(activity)


@router.delete("", response_model=ClearHistoryResponse, summary="Delete all activity history")
def clear_history(db: Session = Depends(get_db)) -> ClearHistoryResponse:
    return ClearHistoryResponse(deleted=activity_service.clear_activities(db))
