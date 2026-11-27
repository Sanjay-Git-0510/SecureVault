from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from .common import CheckOut


class IntegrityResponse(BaseModel):
    operation_id: str
    verified: bool
    status: str
    message: str
    checks: list[CheckOut]
    package: dict[str, Any] | None
    duration_ms: float | None
    total_ms: float
    note: str = (
        "AES-GCM authentication proves the package was not modified by anyone who lacks the key. "
        "It does not prove who created it: anyone with the recipient's public key can create a valid "
        "package. Sender authentication requires digital signatures (planned enhancement)."
    )
