from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import resolve_key_input
from app.core.config import get_settings
from app.crypto import rsa_keys
from app.database.session import get_db
from app.schemas.common import ERROR_RESPONSES
from app.schemas.keys import KeyGenerateRequest, KeyGenerateResponse, KeyValidateResponse
from app.services import crypto_service

router = APIRouter(prefix="/keys", tags=["Key Management"])

PRIVATE_KEY_WARNING = (
    "The private key is shown once and is NOT stored on the server. Download it and keep it secret: "
    "anyone with this file can decrypt packages addressed to you, and losing it means those packages "
    "can never be decrypted."
)


@router.post(
    "/generate",
    response_model=KeyGenerateResponse,
    status_code=status.HTTP_201_CREATED,
    responses=ERROR_RESPONSES,
    summary="Generate an RSA key pair (not stored on the server)",
)
def generate_keys(body: KeyGenerateRequest | None = None, db: Session = Depends(get_db)) -> KeyGenerateResponse:
    body = body or KeyGenerateRequest()
    passphrase = body.passphrase.get_secret_value() if body.passphrase else None
    pair = crypto_service.generate_keys(db, key_size=body.key_size, passphrase=passphrase)
    return KeyGenerateResponse(
        key_size=pair.key_size,
        public_exponent=pair.public_exponent,
        public_key_pem=pair.public_key_pem,
        private_key_pem=pair.private_key_pem,
        private_key_encrypted=pair.private_key_encrypted,
        fingerprint=pair.fingerprint,
        created_at=pair.created_at,
        warning=PRIVATE_KEY_WARNING,
    )


@router.post(
    "/validate",
    response_model=KeyValidateResponse,
    responses=ERROR_RESPONSES,
    summary="Validate a PEM public or private key",
    description="Returns 200 with `valid: false` for keys that were checked and rejected. "
    "The key is parsed in memory and discarded.",
)
def validate_key(
    key_file: UploadFile | None = File(default=None, description="PEM key file"),
    key_text: str | None = Form(default=None, description="Pasted PEM key"),
    passphrase: str | None = Form(default=None, description="Passphrase for an encrypted private key"),
) -> KeyValidateResponse:
    settings = get_settings()
    pem = resolve_key_input(key_file, key_text, limit=settings.max_key_size, field_label="key")
    info = rsa_keys.inspect_key(pem, passphrase.encode("utf-8") if passphrase else None)
    return KeyValidateResponse(
        valid=info.valid,
        key_type=info.key_type,  # type: ignore[arg-type]
        algorithm=info.algorithm,
        key_size=info.key_size,
        public_exponent=info.public_exponent,
        fingerprint=info.fingerprint,
        encrypted=info.encrypted,
        error_code=info.error_code,
        message=info.message,
        warnings=info.warnings,
    )
