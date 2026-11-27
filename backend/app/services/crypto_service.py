"""Glue between HTTP uploads, the crypto core and the activity log.

Each operation:
1. validates key material and the package,
2. runs the hybrid crypto (timed with perf_counter_ns),
3. records one activity row (metadata only) for success *and* failure,
4. returns the result, or re-raises the error for the HTTP layer.

Nothing in this module writes plaintext, keys or packages to disk, the database or logs.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from time import perf_counter_ns
from typing import Any

from sqlalchemy.orm import Session

from app.core.security import detect_file_type, file_extension, sanitize_filename
from app.crypto import hybrid, package, rsa_keys
from app.crypto.errors import (
    AuthenticationError,
    CheckResult,
    CryptoError,
    KeyMismatchError,
    KeyUnwrapError,
    MalformedPackageError,
    UnsupportedVersionError,
)
from app.models.activity import OperationStatus, OperationType
from app.services.activity_service import record_activity

logger = logging.getLogger("securevault")

GENERIC_ALGORITHM = "AES-256-GCM + RSA-OAEP (SHA-256)"

# Failures meaning "the integrity check ran and the package did not verify".
# Other failures (an unusable private key, for example) mean the check could not run.
INTEGRITY_FAILURE_CODES = frozenset(
    {
        MalformedPackageError.code,
        UnsupportedVersionError.code,
        KeyMismatchError.code,
        KeyUnwrapError.code,
        AuthenticationError.code,
    }
)


def elapsed_ms(start_ns: int) -> float:
    return (perf_counter_ns() - start_ns) / 1_000_000


def _passphrase_bytes(passphrase: str | None) -> bytes | None:
    return passphrase.encode("utf-8") if passphrase else None


def record_rejected_upload(
    db: Session, *, operation_type: str, error_code: str, filename: str | None, started_ns: int
) -> None:
    """Log an upload refused before processing (for example, too large)."""
    record_activity(
        db,
        operation_type=operation_type,
        status=OperationStatus.FAILED,
        algorithm=GENERIC_ALGORITHM,
        filename=sanitize_filename(filename) if filename else None,
        total_ms=elapsed_ms(started_ns),
        error_code=error_code,
    )
    logger.info("op=%s status=FAILED code=%s", operation_type, error_code)


# --------------------------------------------------------------------------- encrypt


@dataclass
class EncryptOutcome:
    operation_id: str
    package_bytes: bytes = field(repr=False)
    download_name: str
    header: package.PackageHeader
    algorithm: str
    file_description: str
    rsa_ms: float
    aes_ms: float
    crypto_ms: float
    total_ms: float

    @property
    def package_size(self) -> int:
        return len(self.package_bytes)


def encrypt_file(
    db: Session, *, plaintext: bytes, filename: str | None, public_key_pem: bytes, started_ns: int
) -> EncryptOutcome:
    safe_name = sanitize_filename(filename)
    content_type, description = detect_file_type(plaintext, safe_name)
    algorithm = GENERIC_ALGORITHM
    try:
        public_key = rsa_keys.load_public_key(public_key_pem)
        algorithm = hybrid.algorithm_label(public_key.key_size)
        result = hybrid.hybrid_encrypt(
            plaintext,
            public_key,
            original_filename=safe_name,
            content_type=content_type,
            file_extension=file_extension(safe_name),
        )
    except CryptoError as exc:
        record_activity(
            db, operation_type=OperationType.ENCRYPT, status=OperationStatus.FAILED, algorithm=algorithm,
            filename=safe_name, file_size=len(plaintext), content_type=content_type,
            total_ms=elapsed_ms(started_ns), error_code=exc.code,
        )
        logger.info("op=ENCRYPT status=FAILED code=%s size=%d", exc.code, len(plaintext))
        raise

    total_ms = elapsed_ms(started_ns)
    activity = record_activity(
        db, operation_type=OperationType.ENCRYPT, status=OperationStatus.SUCCESS, algorithm=algorithm,
        filename=safe_name, file_size=len(plaintext), package_size=len(result.package_bytes),
        content_type=content_type, duration_ms=result.crypto_ms, total_ms=total_ms,
    )
    logger.info(
        "op=ENCRYPT id=%s status=SUCCESS size=%d package=%d crypto_ms=%.3f",
        activity.id, len(plaintext), len(result.package_bytes), result.crypto_ms,
    )
    return EncryptOutcome(
        operation_id=activity.id,
        package_bytes=result.package_bytes,
        download_name=safe_name + package.FILE_EXTENSION,
        header=result.header,
        algorithm=algorithm,
        file_description=description,
        rsa_ms=result.rsa_ms,
        aes_ms=result.aes_ms,
        crypto_ms=result.crypto_ms,
        total_ms=total_ms,
    )


# --------------------------------------------------------------------------- decrypt


@dataclass
class DecryptOutcome:
    operation_id: str
    plaintext: bytes = field(repr=False)
    download_name: str
    header: package.PackageHeader
    algorithm: str
    package_size: int
    rsa_ms: float
    aes_ms: float
    crypto_ms: float
    total_ms: float


def decrypt_file(
    db: Session,
    *,
    package_bytes: bytes,
    package_filename: str | None,
    private_key_pem: bytes,
    passphrase: str | None,
    started_ns: int,
) -> DecryptOutcome:
    log_name = sanitize_filename(package_filename)
    file_size: int | None = None
    content_type: str | None = None
    algorithm = GENERIC_ALGORITHM
    try:
        private_key = rsa_keys.load_private_key(private_key_pem, _passphrase_bytes(passphrase))
        pkg = package.parse(package_bytes)
        log_name = sanitize_filename(pkg.header.original_filename)
        file_size, content_type = pkg.header.original_size, pkg.header.content_type
        algorithm = hybrid.algorithm_label(pkg.header.rsa_key_size)
        result = hybrid.hybrid_decrypt(pkg, private_key)
    except CryptoError as exc:
        record_activity(
            db, operation_type=OperationType.DECRYPT, status=OperationStatus.FAILED, algorithm=algorithm,
            filename=log_name, file_size=file_size, package_size=len(package_bytes), content_type=content_type,
            total_ms=elapsed_ms(started_ns), error_code=exc.code,
        )
        logger.info("op=DECRYPT status=FAILED code=%s package=%d", exc.code, len(package_bytes))
        raise

    total_ms = elapsed_ms(started_ns)
    activity = record_activity(
        db, operation_type=OperationType.DECRYPT, status=OperationStatus.SUCCESS, algorithm=algorithm,
        filename=log_name, file_size=len(result.plaintext), package_size=len(package_bytes),
        content_type=content_type, duration_ms=result.crypto_ms, total_ms=total_ms,
    )
    logger.info(
        "op=DECRYPT id=%s status=SUCCESS size=%d crypto_ms=%.3f", activity.id, len(result.plaintext), result.crypto_ms
    )
    return DecryptOutcome(
        operation_id=activity.id,
        plaintext=result.plaintext,
        download_name=log_name,
        header=result.header,
        algorithm=algorithm,
        package_size=len(package_bytes),
        rsa_ms=result.rsa_ms,
        aes_ms=result.aes_ms,
        crypto_ms=result.crypto_ms,
        total_ms=total_ms,
    )


# --------------------------------------------------------------------------- integrity


@dataclass
class IntegrityOutcome:
    operation_id: str
    verified: bool
    status: str
    message: str
    checks: list[CheckResult]
    package_summary: dict[str, Any] | None
    duration_ms: float | None
    total_ms: float


SUCCESS_MESSAGE = (
    "Authentication successful. The encrypted data and header passed AES-256-GCM authentication; "
    "no modification was detected."
)


def verify_file(
    db: Session,
    *,
    package_bytes: bytes,
    package_filename: str | None,
    private_key_pem: bytes,
    passphrase: str | None,
    started_ns: int,
) -> IntegrityOutcome:
    """Run the full RSA-OAEP unwrap and AES-GCM verification. The plaintext is discarded.

    A package that fails verification returns ``verified=False``; that counts as a
    completed check. An unusable private key raises, because no check could be done.
    """
    log_name = sanitize_filename(package_filename)
    try:
        private_key = rsa_keys.load_private_key(private_key_pem, _passphrase_bytes(passphrase))
    except CryptoError as exc:
        record_activity(
            db, operation_type=OperationType.INTEGRITY_CHECK, status=OperationStatus.FAILED,
            algorithm=GENERIC_ALGORITHM, filename=log_name, package_size=len(package_bytes),
            total_ms=elapsed_ms(started_ns), error_code=exc.code,
        )
        raise

    summary: dict[str, Any] | None = None
    file_size: int | None = None
    content_type: str | None = None
    algorithm = GENERIC_ALGORITHM
    crypto_ms: float | None = None
    try:
        try:
            pkg = package.parse(package_bytes)
        except UnsupportedVersionError as exc:
            exc.checks = [CheckResult(hybrid.CHECK_STRUCTURE, True), CheckResult(hybrid.CHECK_VERSION, False, exc.message)]
            raise
        except MalformedPackageError as exc:
            exc.checks = [CheckResult(hybrid.CHECK_STRUCTURE, False, exc.message)]
            raise
        summary = pkg.header.public_summary()
        log_name = sanitize_filename(pkg.header.original_filename)
        file_size, content_type = pkg.header.original_size, pkg.header.content_type
        algorithm = hybrid.algorithm_label(pkg.header.rsa_key_size)
        result = hybrid.hybrid_decrypt(pkg, private_key)
        crypto_ms = result.crypto_ms
        checks = result.checks
        result.plaintext = b""  # verified plaintext is discarded, never returned
        del result
    except CryptoError as exc:
        total_ms = elapsed_ms(started_ns)
        activity = record_activity(
            db, operation_type=OperationType.INTEGRITY_CHECK, status=OperationStatus.FAILED, algorithm=algorithm,
            filename=log_name, file_size=file_size, package_size=len(package_bytes), content_type=content_type,
            total_ms=total_ms, error_code=exc.code,
        )
        logger.info("op=INTEGRITY_CHECK id=%s verified=false code=%s", activity.id, exc.code)
        return IntegrityOutcome(
            operation_id=activity.id, verified=False, status=exc.code, message=exc.message,
            checks=exc.checks, package_summary=summary, duration_ms=None, total_ms=total_ms,
        )

    total_ms = elapsed_ms(started_ns)
    activity = record_activity(
        db, operation_type=OperationType.INTEGRITY_CHECK, status=OperationStatus.SUCCESS, algorithm=algorithm,
        filename=log_name, file_size=file_size, package_size=len(package_bytes), content_type=content_type,
        duration_ms=crypto_ms, total_ms=total_ms,
    )
    logger.info("op=INTEGRITY_CHECK id=%s verified=true crypto_ms=%.3f", activity.id, crypto_ms or 0)
    return IntegrityOutcome(
        operation_id=activity.id, verified=True, status="VERIFIED", message=SUCCESS_MESSAGE,
        checks=checks, package_summary=summary, duration_ms=crypto_ms, total_ms=total_ms,
    )


# --------------------------------------------------------------------------- keys


def generate_keys(db: Session, *, key_size: int, passphrase: str | None) -> rsa_keys.GeneratedKeyPair:
    started = perf_counter_ns()
    pair = rsa_keys.generate_keypair(key_size, _passphrase_bytes(passphrase))
    duration = elapsed_ms(started)
    record_activity(
        db, operation_type=OperationType.KEY_GENERATE, status=OperationStatus.SUCCESS,
        algorithm=f"RSA-{key_size} (e=65537)", duration_ms=duration, total_ms=duration,
    )
    logger.info("op=KEY_GENERATE status=SUCCESS bits=%d ms=%.1f", key_size, duration)  # never the key itself
    return pair
