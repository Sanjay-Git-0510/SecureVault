"""The .svault container format, version 1.

A .svault file is UTF-8 JSON::

    {
      "format": "SVAULT",
      "version": 1,
      "header": { ...metadata, encrypted_key, nonce, recipient_key_fingerprint... },
      "ciphertext": "<Base64>",
      "tag": "<Base64>"
    }

The *whole* header, including the recipient key fingerprint, the RSA-wrapped key and
the nonce, is bound into AES-GCM as associated data via :func:`canonical_aad`. Changing
any header byte therefore makes tag verification fail.

Parsing is strict. It rejects unknown/missing fields, duplicate JSON keys, wrong types,
wrong lengths and non-canonical Base64. Without that, two different files could decode
to the same values, or an edit might not change the authenticated bytes.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import asdict, dataclass
from typing import Any

from . import aes_gcm, rsa_keys
from .errors import MalformedPackageError, UnsupportedVersionError

FORMAT_NAME = "SVAULT"
FORMAT_VERSION = 1
SUPPORTED_VERSIONS = frozenset({1})
FILE_EXTENSION = ".svault"
MEDIA_TYPE = "application/vnd.securevault+json"

_TOP_LEVEL_FIELDS = frozenset({"format", "version", "header", "ciphertext", "tag"})
_HEADER_FIELDS: dict[str, type] = {
    "original_filename": str,
    "original_size": int,
    "content_type": str,
    "file_extension": str,
    "created_at": str,
    "encryption_algorithm": str,
    "key_wrap_algorithm": str,
    "rsa_key_size": int,
    "recipient_key_fingerprint": str,
    "encrypted_key": str,
    "nonce": str,
    "tag_length": int,
}
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class PackageHeader:
    original_filename: str
    original_size: int
    content_type: str
    file_extension: str
    created_at: str
    encryption_algorithm: str
    key_wrap_algorithm: str
    rsa_key_size: int
    recipient_key_fingerprint: str
    encrypted_key: str  # Base64
    nonce: str  # Base64
    tag_length: int = aes_gcm.TAG_SIZE_BYTES

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def public_summary(self) -> dict[str, Any]:
        """Header fields that are safe and useful to show in the UI (no wrapped key/nonce)."""
        data = self.to_dict()
        data.pop("encrypted_key")
        data.pop("nonce")
        return data


@dataclass(frozen=True)
class SVaultPackage:
    header: PackageHeader
    encrypted_key: bytes
    nonce: bytes
    ciphertext: bytes
    tag: bytes

    @property
    def aad(self) -> bytes:
        return canonical_aad(self.header)


# --------------------------------------------------------------------------- encoding


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode_strict(value: str, field_name: str) -> bytes:
    """Decode standard padded Base64 and require the canonical encoding.

    Python's decoder ignores the unused low bits of the last character, so several
    different strings could decode to the same bytes. Re-encoding and comparing removes
    that ambiguity: every accepted character change changes the decoded bytes.
    """
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise MalformedPackageError(f"Field '{field_name}' is not valid Base64.") from None
    if base64.b64encode(raw).decode("ascii") != value:
        raise MalformedPackageError(f"Field '{field_name}' is not canonical Base64.")
    return raw


def canonical_aad(header: PackageHeader) -> bytes:
    """Deterministic byte encoding of format, version and header, used as GCM AAD."""
    document = {"format": FORMAT_NAME, "version": FORMAT_VERSION, "header": header.to_dict()}
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def serialize(header: PackageHeader, ciphertext: bytes, tag: bytes) -> bytes:
    document = {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "header": header.to_dict(),
        "ciphertext": b64encode(ciphertext),
        "tag": b64encode(tag),
    }
    return json.dumps(document, indent=2, ensure_ascii=True).encode("ascii")


# --------------------------------------------------------------------------- parsing


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise MalformedPackageError(f"Duplicate field '{key}' in package.")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise MalformedPackageError(f"Invalid JSON constant '{name}' in package.")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_fields(obj: dict[str, Any], expected: frozenset[str] | set[str], where: str) -> None:
    keys = set(obj)
    missing = sorted(set(expected) - keys)
    unknown = sorted(keys - set(expected))
    if missing:
        raise MalformedPackageError(f"Package {where} is missing field(s): {', '.join(missing)}.")
    if unknown:
        raise MalformedPackageError(f"Package {where} has unknown field(s): {', '.join(unknown)}.")


def parse(data: bytes) -> SVaultPackage:
    """Parse and structurally validate a .svault package. Performs no decryption."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise MalformedPackageError("The package is not UTF-8 JSON (is this a .svault file?).") from None
    try:
        document = json.loads(text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except MalformedPackageError:
        raise
    except (ValueError, RecursionError):
        raise MalformedPackageError("The package is not valid JSON (is this a .svault file?).") from None

    if not isinstance(document, dict) or document.get("format") != FORMAT_NAME:
        raise MalformedPackageError("This file is not a SecureVault package (missing 'format': 'SVAULT').")

    version = document.get("version")
    if not _is_int(version):
        raise MalformedPackageError("Package 'version' must be an integer.")
    if version not in SUPPORTED_VERSIONS:
        raise UnsupportedVersionError(
            f"Package version {version} is not supported (supported: {', '.join(map(str, sorted(SUPPORTED_VERSIONS)))})."
        )

    _check_fields(document, _TOP_LEVEL_FIELDS, "document")
    header_obj = document["header"]
    if not isinstance(header_obj, dict):
        raise MalformedPackageError("Package 'header' must be an object.")
    _check_fields(header_obj, set(_HEADER_FIELDS), "header")
    for name, expected_type in _HEADER_FIELDS.items():
        value = header_obj[name]
        ok = _is_int(value) if expected_type is int else isinstance(value, expected_type)
        if not ok:
            raise MalformedPackageError(f"Header field '{name}' must be of type {expected_type.__name__}.")
    for name in ("ciphertext", "tag"):
        if not isinstance(document[name], str):
            raise MalformedPackageError(f"Field '{name}' must be a Base64 string.")

    header = PackageHeader(**header_obj)

    if header.encryption_algorithm != aes_gcm.ALGORITHM:
        raise MalformedPackageError(f"Unsupported encryption algorithm '{header.encryption_algorithm}'.")
    if header.key_wrap_algorithm != rsa_keys.KEY_WRAP_ALGORITHM:
        raise MalformedPackageError(f"Unsupported key-wrapping algorithm '{header.key_wrap_algorithm}'.")
    if header.tag_length != aes_gcm.TAG_SIZE_BYTES:
        raise MalformedPackageError("Unsupported authentication tag length (expected 16 bytes).")
    if not (rsa_keys.MIN_RSA_BITS <= header.rsa_key_size <= rsa_keys.MAX_RSA_BITS) or header.rsa_key_size % 8:
        raise MalformedPackageError("Header 'rsa_key_size' is out of the supported range.")
    if header.original_size < 0:
        raise MalformedPackageError("Header 'original_size' cannot be negative.")
    if not _FINGERPRINT_RE.match(header.recipient_key_fingerprint):
        raise MalformedPackageError("Header 'recipient_key_fingerprint' must be 64 lowercase hex characters.")

    encrypted_key = _b64decode_strict(header.encrypted_key, "encrypted_key")
    nonce = _b64decode_strict(header.nonce, "nonce")
    ciphertext = _b64decode_strict(document["ciphertext"], "ciphertext")
    tag = _b64decode_strict(document["tag"], "tag")

    if len(encrypted_key) != header.rsa_key_size // 8:
        raise MalformedPackageError("Encrypted key length does not match the RSA key size.")
    if len(nonce) != aes_gcm.NONCE_SIZE_BYTES:
        raise MalformedPackageError("Nonce must be 12 bytes (96 bits).")
    if len(tag) != aes_gcm.TAG_SIZE_BYTES:
        raise MalformedPackageError("Authentication tag must be 16 bytes (128 bits).")
    if len(ciphertext) != header.original_size:
        raise MalformedPackageError("Ciphertext length does not match the recorded original size.")

    return SVaultPackage(header=header, encrypted_key=encrypted_key, nonce=nonce, ciphertext=ciphertext, tag=tag)
