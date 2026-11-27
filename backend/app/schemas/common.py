from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from pydantic import BaseModel, PlainSerializer


def _to_utc_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


UTCDateTime = Annotated[datetime, PlainSerializer(_to_utc_iso, return_type=str)]


class ErrorBody(BaseModel):
    code: str
    message: str


class ErrorResponse(BaseModel):
    error: ErrorBody


class CheckOut(BaseModel):
    name: str
    passed: bool | None
    detail: str = ""


ERROR_RESPONSES = {
    400: {"model": ErrorResponse, "description": "Invalid input or cryptographic failure"},
    413: {"model": ErrorResponse, "description": "Upload too large"},
    422: {"model": ErrorResponse, "description": "Missing or invalid request fields"},
}
