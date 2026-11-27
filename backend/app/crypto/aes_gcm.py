"""AES-256-GCM authenticated encryption (PyCA ``cryptography`` / OpenSSL).

GCM output is split into ciphertext and a separate 128-bit tag, so the .svault
package can show them as distinct fields. On decryption, the tag is checked before any
plaintext is returned. A failed check raises and releases no partial output.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import AuthenticationError

ALGORITHM = "AES-256-GCM"
KEY_SIZE_BYTES = 32  # 256-bit key
NONCE_SIZE_BYTES = 12  # 96-bit nonce, the size recommended for GCM (NIST SP 800-38D)
TAG_SIZE_BYTES = 16  # 128-bit authentication tag


def generate_key() -> bytes:
    """Return a fresh 256-bit key from the operating system CSPRNG."""
    return AESGCM.generate_key(bit_length=256)


def generate_nonce() -> bytes:
    """Return a fresh 96-bit nonce from the operating system CSPRNG."""
    return os.urandom(NONCE_SIZE_BYTES)


def _check_parameters(key: bytes, nonce: bytes) -> None:
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    if len(nonce) != NONCE_SIZE_BYTES:
        raise ValueError("AES-256-GCM nonce must be 12 bytes")


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt and authenticate ``plaintext`` (and ``aad``). Returns ``(ciphertext, tag)``."""
    _check_parameters(key, nonce)
    sealed = AESGCM(key).encrypt(nonce, plaintext, aad)
    return sealed[:-TAG_SIZE_BYTES], sealed[-TAG_SIZE_BYTES:]


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes | None = None) -> bytes:
    """Verify the tag over ``ciphertext`` and ``aad``, then return the plaintext.

    Raises :class:`AuthenticationError` if verification fails. No plaintext is returned
    in that case.
    """
    _check_parameters(key, nonce)
    if len(tag) != TAG_SIZE_BYTES:
        raise AuthenticationError()
    try:
        return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)
    except InvalidTag:
        raise AuthenticationError() from None
