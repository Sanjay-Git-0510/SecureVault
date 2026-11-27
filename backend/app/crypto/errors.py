"""Exceptions raised by the crypto layer.

Each exception has a stable machine-readable ``code`` and a safe human-readable
``message``. Messages never contain key material, plaintext or library internals.
``checks`` optionally carries the verification steps completed before the failure
(used by the integrity-verification feature).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class CheckResult:
    """Result of one verification step. ``passed=None`` means the step did not run."""

    name: str
    passed: bool | None
    detail: str = ""


class CryptoError(Exception):
    code = "CRYPTO_ERROR"
    default_message = "A cryptographic operation failed."

    def __init__(self, message: str | None = None, *, checks: list[CheckResult] | None = None) -> None:
        self.message = message or self.default_message
        self.checks = checks or []
        super().__init__(self.message)


class InvalidKeyError(CryptoError):
    """Key material could not be parsed or is the wrong kind of key."""

    code = "INVALID_KEY"
    default_message = "The supplied key is not a valid RSA key in PEM format."

    def __init__(self, message: str | None = None, *, code: str | None = None) -> None:
        super().__init__(message)
        if code:
            self.code = code


class WeakKeyError(CryptoError):
    code = "WEAK_KEY"

    def __init__(self, key_size: int, minimum: int) -> None:
        self.key_size = key_size
        super().__init__(f"RSA key is {key_size} bits; the minimum accepted size is {minimum} bits.")


class PassphraseRequiredError(CryptoError):
    code = "PASSPHRASE_REQUIRED"
    default_message = "This private key is passphrase-protected. Enter its passphrase."


class MalformedPackageError(CryptoError):
    code = "MALFORMED_PACKAGE"
    default_message = "The file is not a valid SecureVault (.svault) package."


class UnsupportedVersionError(CryptoError):
    code = "UNSUPPORTED_VERSION"
    default_message = "This .svault package version is not supported."


class KeyMismatchError(CryptoError):
    code = "KEY_MISMATCH"
    default_message = (
        "The private key does not match the recipient of this package. "
        "Use the private key that pairs with the public key used for encryption."
    )


class KeyUnwrapError(CryptoError):
    code = "KEY_UNWRAP_FAILED"
    default_message = (
        "RSA-OAEP could not unwrap the AES key. The encrypted key in the package is "
        "corrupted, or the private key is incorrect."
    )


class AuthenticationError(CryptoError):
    code = "AUTHENTICATION_FAILED"
    default_message = (
        "Authentication failed: the AES-GCM tag did not verify. The data may have been "
        "modified or corrupted, or the key may be incorrect. Decryption rejected."
    )
