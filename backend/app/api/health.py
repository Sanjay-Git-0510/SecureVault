from __future__ import annotations

from cryptography.hazmat.backends.openssl.backend import backend as openssl_backend
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.crypto import aes_gcm, rsa_keys
from app.database.session import get_db
from app.schemas.health import Algorithms, HealthResponse, Limits

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, summary="Service health and configured limits")
def health(db: Session = Depends(get_db)) -> HealthResponse:
    settings = get_settings()
    try:
        db.execute(text("SELECT 1"))
        database = "ok"
    except Exception:  # pragma: no cover - only when the DB file is unusable
        database = "unavailable"
    return HealthResponse(
        status="ok" if database == "ok" else "degraded",
        app=settings.app_name,
        version=settings.app_version,
        crypto_backend=openssl_backend.openssl_version_text(),
        database=database,
        limits=Limits(
            max_file_size=settings.max_file_size,
            max_package_size=settings.max_package_size,
            max_key_size=settings.max_key_size,
        ),
        algorithms=Algorithms(
            symmetric=aes_gcm.ALGORITHM,
            key_wrap=rsa_keys.KEY_WRAP_ALGORITHM,
            min_rsa_bits=rsa_keys.MIN_RSA_BITS,
            generation_sizes=list(rsa_keys.ALLOWED_GENERATION_SIZES),
        ),
    )
