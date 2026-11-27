"""Encryption, decryption and integrity-verification endpoints."""

from __future__ import annotations

from time import perf_counter_ns

from fastapi import APIRouter, Depends, File, Form, UploadFile
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.api.deps import read_upload_limited, resolve_key_input
from app.core.config import get_settings
from app.core.errors import SecureVaultError
from app.core.security import content_disposition, header_safe
from app.crypto import package
from app.database.session import get_db
from app.models.activity import OperationType
from app.schemas.common import ERROR_RESPONSES, CheckOut
from app.schemas.crypto import IntegrityResponse
from app.services import crypto_service

settings = get_settings()
router = APIRouter(tags=["Encryption & Decryption"])

# Custom response headers. They are listed in CORSMiddleware(expose_headers=...) so the
# browser lets Axios read them.
H_OPERATION_ID = "X-SecureVault-Operation-Id"
H_CRYPTO_MS = "X-SecureVault-Crypto-Ms"
H_TOTAL_MS = "X-SecureVault-Total-Ms"
H_AES_MS = "X-SecureVault-Aes-Ms"
H_RSA_MS = "X-SecureVault-Rsa-Ms"
H_ORIGINAL_SIZE = "X-SecureVault-Original-Size"
H_PACKAGE_SIZE = "X-SecureVault-Package-Size"
H_ALGORITHM = "X-SecureVault-Algorithm"
H_FINGERPRINT = "X-SecureVault-Fingerprint"
H_FILENAME = "X-SecureVault-Filename"
H_CONTENT_TYPE = "X-SecureVault-Content-Type"
H_FILE_DESCRIPTION = "X-SecureVault-File-Description"
H_AUTHENTICATED = "X-SecureVault-Authenticated"

EXPOSED_HEADERS = [
    "Content-Disposition",
    H_OPERATION_ID, H_CRYPTO_MS, H_TOTAL_MS, H_AES_MS, H_RSA_MS, H_ORIGINAL_SIZE, H_PACKAGE_SIZE,
    H_ALGORITHM, H_FINGERPRINT, H_FILENAME, H_CONTENT_TYPE, H_FILE_DESCRIPTION, H_AUTHENTICATED,
]


def _read_package(upload: UploadFile, operation_type: str, db: Session, started: int) -> bytes:
    try:
        return read_upload_limited(
            upload, settings.max_package_size, code="PACKAGE_TOO_LARGE", label="The .svault package"
        )
    except SecureVaultError as exc:
        crypto_service.record_rejected_upload(
            db, operation_type=operation_type, error_code=exc.code, filename=upload.filename, started_ns=started
        )
        raise


@router.post(
    "/encrypt",
    max_body_size=settings.max_encrypt_request_size,
    response_class=Response,
    responses={
        200: {"content": {package.MEDIA_TYPE: {}}, "description": "The .svault package (download)"},
        **ERROR_RESPONSES,
    },
    summary="Encrypt a file with AES-256-GCM and wrap the key with RSA-OAEP",
)
def encrypt(
    file: UploadFile = File(..., description="File to encrypt (max 25 MiB; empty files allowed)"),
    public_key: UploadFile | None = File(default=None, description="Recipient public key (PEM file)"),
    public_key_text: str | None = Form(default=None, description="Recipient public key (pasted PEM)"),
    db: Session = Depends(get_db),
) -> Response:
    started = perf_counter_ns()
    try:
        plaintext = read_upload_limited(file, settings.max_file_size, code="FILE_TOO_LARGE", label="The file")
    except SecureVaultError as exc:
        crypto_service.record_rejected_upload(
            db, operation_type=OperationType.ENCRYPT, error_code=exc.code, filename=file.filename, started_ns=started
        )
        raise
    public_pem = resolve_key_input(public_key, public_key_text, limit=settings.max_key_size, field_label="public key")

    outcome = crypto_service.encrypt_file(
        db, plaintext=plaintext, filename=file.filename, public_key_pem=public_pem, started_ns=started
    )
    return Response(
        content=outcome.package_bytes,
        media_type=package.MEDIA_TYPE,
        headers={
            "Content-Disposition": content_disposition(outcome.download_name),
            H_OPERATION_ID: outcome.operation_id,
            H_CRYPTO_MS: f"{outcome.crypto_ms:.3f}",
            H_TOTAL_MS: f"{outcome.total_ms:.3f}",
            H_AES_MS: f"{outcome.aes_ms:.3f}",
            H_RSA_MS: f"{outcome.rsa_ms:.3f}",
            H_ORIGINAL_SIZE: str(outcome.header.original_size),
            H_PACKAGE_SIZE: str(outcome.package_size),
            H_ALGORITHM: outcome.algorithm,
            H_FINGERPRINT: outcome.header.recipient_key_fingerprint,
            H_FILENAME: header_safe(outcome.download_name),
            H_CONTENT_TYPE: header_safe(outcome.header.content_type),
            H_FILE_DESCRIPTION: header_safe(outcome.file_description),
        },
    )


@router.post(
    "/decrypt",
    max_body_size=settings.max_decrypt_request_size,
    response_class=Response,
    responses={
        200: {"content": {"application/octet-stream": {}}, "description": "The recovered original file"},
        **ERROR_RESPONSES,
    },
    summary="Verify and decrypt a .svault package with the matching RSA private key",
    description="Returns the original file only if AES-GCM authentication succeeds. "
    "On any failure no plaintext bytes are returned. The private key is used in memory and never stored.",
)
def decrypt(
    package_file: UploadFile = File(..., alias="package", description=".svault package"),
    private_key: UploadFile | None = File(default=None, description="Recipient private key (PEM file)"),
    private_key_text: str | None = Form(default=None, description="Recipient private key (pasted PEM)"),
    passphrase: str | None = Form(default=None, description="Passphrase if the private key is encrypted"),
    db: Session = Depends(get_db),
) -> Response:
    started = perf_counter_ns()
    package_bytes = _read_package(package_file, OperationType.DECRYPT, db, started)
    private_pem = resolve_key_input(
        private_key, private_key_text, limit=settings.max_key_size, field_label="private key"
    )
    outcome = crypto_service.decrypt_file(
        db, package_bytes=package_bytes, package_filename=package_file.filename,
        private_key_pem=private_pem, passphrase=passphrase, started_ns=started,
    )
    return Response(
        content=outcome.plaintext,
        # Always a generic binary type: the content type in the header is only metadata
        # and is never used to make the browser render the file.
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": content_disposition(outcome.download_name),
            H_OPERATION_ID: outcome.operation_id,
            H_CRYPTO_MS: f"{outcome.crypto_ms:.3f}",
            H_TOTAL_MS: f"{outcome.total_ms:.3f}",
            H_AES_MS: f"{outcome.aes_ms:.3f}",
            H_RSA_MS: f"{outcome.rsa_ms:.3f}",
            H_ORIGINAL_SIZE: str(len(outcome.plaintext)),
            H_PACKAGE_SIZE: str(outcome.package_size),
            H_ALGORITHM: outcome.algorithm,
            H_FINGERPRINT: outcome.header.recipient_key_fingerprint,
            H_FILENAME: header_safe(outcome.download_name),
            H_CONTENT_TYPE: header_safe(outcome.header.content_type),
            H_AUTHENTICATED: "true",
        },
    )


@router.post(
    "/integrity/check",
    max_body_size=settings.max_decrypt_request_size,
    response_model=IntegrityResponse,
    responses=ERROR_RESPONSES,
    tags=["Integrity"],
    summary="Verify a .svault package with full RSA-OAEP unwrap and AES-256-GCM authentication",
    description="Performs real decryption-time verification and discards the plaintext. Returns 200 with "
    "`verified: true|false`. Returns 400 only if the private key itself is unusable.",
)
def integrity_check(
    package_file: UploadFile = File(..., alias="package", description=".svault package"),
    private_key: UploadFile | None = File(default=None, description="Recipient private key (PEM file)"),
    private_key_text: str | None = Form(default=None, description="Recipient private key (pasted PEM)"),
    passphrase: str | None = Form(default=None),
    db: Session = Depends(get_db),
) -> IntegrityResponse:
    started = perf_counter_ns()
    package_bytes = _read_package(package_file, OperationType.INTEGRITY_CHECK, db, started)
    private_pem = resolve_key_input(
        private_key, private_key_text, limit=settings.max_key_size, field_label="private key"
    )
    outcome = crypto_service.verify_file(
        db, package_bytes=package_bytes, package_filename=package_file.filename,
        private_key_pem=private_pem, passphrase=passphrase, started_ns=started,
    )
    return IntegrityResponse(
        operation_id=outcome.operation_id,
        verified=outcome.verified,
        status=outcome.status,
        message=outcome.message,
        checks=[CheckOut(name=c.name, passed=c.passed, detail=c.detail) for c in outcome.checks],
        package=outcome.package_summary,
        duration_ms=outcome.duration_ms,
        total_ms=outcome.total_ms,
    )
