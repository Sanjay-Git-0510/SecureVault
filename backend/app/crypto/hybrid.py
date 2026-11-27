"""Hybrid encryption: AES-256-GCM for the data, RSA-OAEP for the AES key.

Timing uses ``time.perf_counter_ns`` and covers only in-process work. Network transfer
is never included:

* ``rsa_ms``       RSA-OAEP wrap (encrypt) or unwrap (decrypt) of the 32-byte AES key
* ``aes_ms``       AES-256-GCM encryption, or tag verification + decryption
* ``crypto_ms``    all cryptographic work (key/nonce generation, fingerprinting, RSA, AES)
* ``packaging_ms`` building the .svault JSON + Base64 (encrypt) or parsing it (decrypt)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from time import perf_counter_ns

from cryptography.hazmat.primitives.asymmetric import rsa

from . import aes_gcm, package, rsa_keys
from .errors import AuthenticationError, CheckResult, KeyMismatchError, KeyUnwrapError

CHECK_STRUCTURE = "Package structure"
CHECK_VERSION = "Supported package version"
CHECK_FINGERPRINT = "Private key matches recipient fingerprint"
CHECK_UNWRAP = "RSA-OAEP key unwrap"
CHECK_TAG = "AES-256-GCM tag verification"


def _ms(start_ns: int, end_ns: int) -> float:
    return (end_ns - start_ns) / 1_000_000


def algorithm_label(rsa_key_size: int) -> str:
    return f"{aes_gcm.ALGORITHM} + RSA-OAEP-{rsa_key_size} (SHA-256)"


@dataclass
class EncryptionResult:
    package_bytes: bytes = field(repr=False)
    header: package.PackageHeader
    rsa_ms: float
    aes_ms: float
    crypto_ms: float
    packaging_ms: float


@dataclass
class DecryptionResult:
    plaintext: bytes = field(repr=False)
    header: package.PackageHeader
    rsa_ms: float
    aes_ms: float
    crypto_ms: float
    packaging_ms: float = 0.0
    checks: list[CheckResult] = field(default_factory=list)


def hybrid_encrypt(
    plaintext: bytes,
    public_key: rsa.RSAPublicKey,
    *,
    original_filename: str,
    content_type: str,
    file_extension: str,
) -> EncryptionResult:
    t_start = perf_counter_ns()
    aes_key = aes_gcm.generate_key()  # fresh 256-bit key for this file only
    nonce = aes_gcm.generate_nonce()  # fresh 96-bit nonce

    t_rsa = perf_counter_ns()
    encrypted_key = rsa_keys.wrap_key(public_key, aes_key)
    t_rsa_end = perf_counter_ns()

    header = package.PackageHeader(
        original_filename=original_filename,
        original_size=len(plaintext),
        content_type=content_type,
        file_extension=file_extension,
        created_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        encryption_algorithm=aes_gcm.ALGORITHM,
        key_wrap_algorithm=rsa_keys.KEY_WRAP_ALGORITHM,
        rsa_key_size=public_key.key_size,
        recipient_key_fingerprint=rsa_keys.fingerprint(public_key),
        encrypted_key=package.b64encode(encrypted_key),
        nonce=package.b64encode(nonce),
        tag_length=aes_gcm.TAG_SIZE_BYTES,
    )

    t_aes = perf_counter_ns()
    ciphertext, tag = aes_gcm.encrypt(aes_key, nonce, plaintext, package.canonical_aad(header))
    t_aes_end = perf_counter_ns()
    del aes_key  # drop our reference; the plaintext key is never stored or returned

    package_bytes = package.serialize(header, ciphertext, tag)
    t_end = perf_counter_ns()

    return EncryptionResult(
        package_bytes=package_bytes,
        header=header,
        rsa_ms=_ms(t_rsa, t_rsa_end),
        aes_ms=_ms(t_aes, t_aes_end),
        crypto_ms=_ms(t_start, t_aes_end),
        packaging_ms=_ms(t_aes_end, t_end),
    )


def hybrid_decrypt(pkg: package.SVaultPackage, private_key: rsa.RSAPrivateKey) -> DecryptionResult:
    """Unwrap the AES key and verify/decrypt the payload.

    The fingerprint comparison only improves the error message. It is never a
    shortcut. RSA-OAEP unwrapping and GCM verification always run, whether the
    fingerprint matches or not, because the fingerprint field is attacker-editable.
    Success depends only on the cryptographic checks.
    """
    checks = [CheckResult(CHECK_STRUCTURE, True), CheckResult(CHECK_VERSION, True)]

    t_start = perf_counter_ns()
    fingerprint_matches = rsa_keys.fingerprint(private_key.public_key()) == pkg.header.recipient_key_fingerprint
    checks.append(
        CheckResult(
            CHECK_FINGERPRINT,
            fingerprint_matches,
            "" if fingerprint_matches else "Fingerprint differs; continuing with cryptographic verification.",
        )
    )

    t_rsa = perf_counter_ns()
    try:
        aes_key = rsa_keys.unwrap_key(private_key, pkg.encrypted_key)
    except KeyUnwrapError:
        checks.append(CheckResult(CHECK_UNWRAP, False))
        checks.append(CheckResult(CHECK_TAG, None, "Not run: AES key unavailable."))
        if not fingerprint_matches:
            raise KeyMismatchError(checks=checks) from None
        raise KeyUnwrapError(checks=checks) from None
    t_rsa_end = perf_counter_ns()
    checks.append(CheckResult(CHECK_UNWRAP, True))

    t_aes = perf_counter_ns()
    try:
        plaintext = aes_gcm.decrypt(aes_key, pkg.nonce, pkg.ciphertext, pkg.tag, pkg.aad)
    except AuthenticationError:
        checks.append(CheckResult(CHECK_TAG, False, "Tag mismatch: ciphertext or header was altered."))
        raise AuthenticationError(checks=checks) from None
    finally:
        del aes_key
    t_aes_end = perf_counter_ns()
    checks.append(CheckResult(CHECK_TAG, True))

    return DecryptionResult(
        plaintext=plaintext,
        header=pkg.header,
        rsa_ms=_ms(t_rsa, t_rsa_end),
        aes_ms=_ms(t_aes, t_aes_end),
        crypto_ms=_ms(t_start, t_aes_end),
        checks=checks,
    )


def decrypt_package_bytes(data: bytes, private_key: rsa.RSAPrivateKey) -> DecryptionResult:
    """Parse a .svault document, then run :func:`hybrid_decrypt`. Records parse time."""
    t0 = perf_counter_ns()
    pkg = package.parse(data)
    t1 = perf_counter_ns()
    result = hybrid_decrypt(pkg, private_key)
    result.packaging_ms = _ms(t0, t1)
    return result
