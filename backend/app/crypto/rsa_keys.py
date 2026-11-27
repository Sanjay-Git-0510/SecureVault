"""RSA key generation, PEM loading/validation, fingerprints and RSA-OAEP key wrapping.

Key wrapping uses RSA-OAEP with SHA-256 as the hash and MGF1-SHA-256 as the mask
generation function, with an empty label. With a 2048-bit key OAEP-SHA-256 can encrypt at
most 190 bytes, which is ample for the 32-byte AES key and is why only the key, never the
file, is encrypted with RSA.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import UTC, datetime

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .errors import (
    CryptoError,
    InvalidKeyError,
    KeyUnwrapError,
    PassphraseRequiredError,
    WeakKeyError,
)

KEY_ALGORITHM = "RSA"
KEY_WRAP_ALGORITHM = "RSA-OAEP-SHA256-MGF1SHA256"
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 16384
ALLOWED_GENERATION_SIZES = (2048, 3072, 4096)
PUBLIC_EXPONENT = 65537

PUBLIC_KEY_CODE = "INVALID_PUBLIC_KEY"
PRIVATE_KEY_CODE = "INVALID_PRIVATE_KEY"


def _oaep() -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


# --------------------------------------------------------------------------- generation


@dataclass(frozen=True)
class GeneratedKeyPair:
    public_key_pem: str
    private_key_pem: str = field(repr=False)  # keep the private key out of reprs/logs
    key_size: int = 2048
    public_exponent: int = PUBLIC_EXPONENT
    fingerprint: str = ""
    private_key_encrypted: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


def generate_keypair(key_size: int = 2048, passphrase: bytes | None = None) -> GeneratedKeyPair:
    """Generate an RSA key pair. Private key is PKCS#8 PEM, encrypted if a passphrase is given."""
    if key_size not in ALLOWED_GENERATION_SIZES:
        raise ValueError(f"key_size must be one of {ALLOWED_GENERATION_SIZES}")
    private_key = rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=key_size)
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    ).decode("ascii")
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return GeneratedKeyPair(
        public_key_pem=public_pem,
        private_key_pem=private_pem,
        key_size=key_size,
        public_exponent=PUBLIC_EXPONENT,
        fingerprint=fingerprint(public_key),
        private_key_encrypted=bool(passphrase),
    )


# --------------------------------------------------------------------------- helpers


def fingerprint(public_key: rsa.RSAPublicKey) -> str:
    """SHA-256 over the DER-encoded SubjectPublicKeyInfo, as 64 lowercase hex chars."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def _normalize_pem(pem: bytes | str) -> bytes:
    data = pem.encode("utf-8") if isinstance(pem, str) else bytes(pem)
    if data.startswith(b"\xef\xbb\xbf"):  # UTF-8 BOM added by some Windows editors
        data = data[3:]
    return data.strip().replace(b"\r\n", b"\n")


def _check_strength(key_size: int) -> None:
    if key_size < MIN_RSA_BITS:
        raise WeakKeyError(key_size, MIN_RSA_BITS)
    if key_size > MAX_RSA_BITS:
        raise InvalidKeyError(f"RSA keys larger than {MAX_RSA_BITS} bits are not supported.")


# --------------------------------------------------------------------------- loading


def load_public_key(pem: bytes | str) -> rsa.RSAPublicKey:
    """Parse and validate an RSA public key (SPKI ``PUBLIC KEY`` or PKCS#1 ``RSA PUBLIC KEY``)."""
    data = _normalize_pem(pem)
    if b"PRIVATE KEY" in data:
        raise InvalidKeyError(
            "This is a private key. Encryption needs the recipient's PUBLIC key; "
            "never share a private key.",
            code=PUBLIC_KEY_CODE,
        )
    if b"-----BEGIN" not in data or b"PUBLIC KEY-----" not in data:
        raise InvalidKeyError(
            "Not a PEM public key. Expected a block starting with '-----BEGIN PUBLIC KEY-----'.",
            code=PUBLIC_KEY_CODE,
        )
    try:
        key = serialization.load_pem_public_key(data)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise InvalidKeyError("The public key PEM is malformed or corrupted.", code=PUBLIC_KEY_CODE) from None
    if not isinstance(key, rsa.RSAPublicKey):
        raise InvalidKeyError(
            f"Expected an RSA public key, but this is a {type(key).__name__.lstrip('_')} key.",
            code=PUBLIC_KEY_CODE,
        )
    _check_strength(key.key_size)
    return key


def load_private_key(pem: bytes | str, passphrase: bytes | None = None) -> rsa.RSAPrivateKey:
    """Parse and validate an RSA private key (PKCS#8 or PKCS#1, optionally encrypted)."""
    data = _normalize_pem(pem)
    if b"PRIVATE KEY" not in data:
        if b"PUBLIC KEY" in data:
            raise InvalidKeyError(
                "This is a public key. Decryption needs the matching PRIVATE key.",
                code=PRIVATE_KEY_CODE,
            )
        raise InvalidKeyError(
            "Not a PEM private key. Expected a block starting with '-----BEGIN PRIVATE KEY-----'.",
            code=PRIVATE_KEY_CODE,
        )
    try:
        key = serialization.load_pem_private_key(data, password=passphrase or None)
    except TypeError:
        if not passphrase:
            raise PassphraseRequiredError() from None
        # A passphrase was supplied for a key that is not encrypted: ignore it.
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise InvalidKeyError("The private key PEM is malformed or corrupted.", code=PRIVATE_KEY_CODE) from None
    except (ValueError, UnsupportedAlgorithm):
        if passphrase and _looks_encrypted(data):
            raise InvalidKeyError(
                "Incorrect passphrase, or the private key is corrupted.", code=PRIVATE_KEY_CODE
            ) from None
        raise InvalidKeyError("The private key PEM is malformed or corrupted.", code=PRIVATE_KEY_CODE) from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise InvalidKeyError(
            f"Expected an RSA private key, but this is a {type(key).__name__.lstrip('_')} key.",
            code=PRIVATE_KEY_CODE,
        )
    _check_strength(key.key_size)
    return key


def _looks_encrypted(data: bytes) -> bool:
    return b"ENCRYPTED" in data


# --------------------------------------------------------------------------- inspection


@dataclass
class KeyInspection:
    valid: bool
    key_type: str | None  # "public" | "private" | None
    message: str
    algorithm: str | None = None
    key_size: int | None = None
    public_exponent: int | None = None
    fingerprint: str | None = None
    encrypted: bool = False
    error_code: str | None = None
    warnings: list[str] = field(default_factory=list)


def inspect_key(pem: bytes | str, passphrase: bytes | None = None) -> KeyInspection:
    """Detect the key type from its PEM label, validate it, and describe it. Never raises."""
    data = _normalize_pem(pem)
    is_private = b"PRIVATE KEY" in data
    key_type = "private" if is_private else ("public" if b"PUBLIC KEY" in data else None)
    encrypted = is_private and _looks_encrypted(data)

    try:
        if is_private:
            private_key = load_private_key(data, passphrase)
            public_key = private_key.public_key()
        else:
            public_key = load_public_key(data)
    except WeakKeyError as exc:
        return KeyInspection(False, key_type, exc.message, algorithm=KEY_ALGORITHM,
                             key_size=exc.key_size, encrypted=encrypted, error_code=exc.code)
    except CryptoError as exc:
        return KeyInspection(False, key_type, exc.message, encrypted=encrypted, error_code=exc.code)

    numbers = public_key.public_numbers()
    warnings: list[str] = []
    if is_private:
        warnings.append("Private keys must be kept secret. SecureVault does not store this key.")
        if not encrypted:
            warnings.append("This private key is not passphrase-protected.")
    if numbers.e != PUBLIC_EXPONENT:
        warnings.append(f"Unusual public exponent {numbers.e}; 65537 is standard.")
    label = "private" if is_private else "public"
    return KeyInspection(
        valid=True,
        key_type=key_type,
        message=f"Valid {KEY_ALGORITHM}-{public_key.key_size} {label} key.",
        algorithm=KEY_ALGORITHM,
        key_size=public_key.key_size,
        public_exponent=numbers.e,
        fingerprint=fingerprint(public_key),
        encrypted=encrypted,
        warnings=warnings,
    )


# --------------------------------------------------------------------------- OAEP wrap


def wrap_key(public_key: rsa.RSAPublicKey, key: bytes) -> bytes:
    """Encrypt a symmetric key with RSA-OAEP (SHA-256, MGF1-SHA-256)."""
    return public_key.encrypt(key, _oaep())


def unwrap_key(private_key: rsa.RSAPrivateKey, wrapped: bytes, expected_length: int = 32) -> bytes:
    """Decrypt an RSA-OAEP wrapped key. Raises :class:`KeyUnwrapError` on any failure."""
    try:
        key = private_key.decrypt(wrapped, _oaep())
    except ValueError:
        raise KeyUnwrapError() from None
    if len(key) != expected_length:
        raise KeyUnwrapError()
    return key
