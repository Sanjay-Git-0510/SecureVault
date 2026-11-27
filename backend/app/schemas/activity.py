from __future__ import annotations

from pydantic import BaseModel, ConfigDict, computed_field

from .common import UTCDateTime

MIB = 1024 * 1024


def throughput_mib_s(size: int | None, duration_ms: float | None) -> float | None:
    """MiB processed per second of cryptographic time; None if not measurable."""
    if not size or not duration_ms or duration_ms <= 0:
        return None
    return round((size / MIB) / (duration_ms / 1000), 2)


class ActivityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    operation_type: str
    filename: str | None
    file_size: int | None
    package_size: int | None
    content_type: str | None
    algorithm: str
    duration_ms: float | None
    total_ms: float | None
    status: str
    error_code: str | None
    created_at: UTCDateTime

    @computed_field  # type: ignore[prop-decorator]
    @property
    def throughput_mib_s(self) -> float | None:
        return throughput_mib_s(self.file_size, self.duration_ms)


class ActivityListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[ActivityOut]


class ClearHistoryResponse(BaseModel):
    deleted: int
