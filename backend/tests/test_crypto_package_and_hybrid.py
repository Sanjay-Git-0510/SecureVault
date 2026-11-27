"""End-to-end tests of the .svault format and hybrid encryption/decryption."""

import base64
import json
import os

import pytest

from app.crypto import hybrid, package, rsa_keys
from app.crypto.errors import (
    AuthenticationError,
    KeyMismatchError,
    KeyUnwrapError,
    MalformedPackageError,
    UnsupportedVersionError,
)


def _encrypt(data: bytes, public_key, name="report.pdf", ctype="application/pdf", ext=".pdf"):
    return hybrid.hybrid_encrypt(data, public_key, original_filename=name, content_type=ctype, file_extension=ext)


def _doc(result) -> dict:
    return json.loads(result.package_bytes)


def _dump(doc: dict) -> bytes:
    return json.dumps(doc, indent=2).encode()


def _flip_b64(value: str, byte_index: int = 0) -> str:
    raw = bytearray(base64.b64decode(value))
    raw[byte_index] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()


# --------------------------------------------------------------------------- happy path


@pytest.mark.parametrize(
    "name, ctype, data",
    [
        ("notes.txt", "text/plain", "Hello SecureVault — ünïcödé ✓\n".encode()),
        ("image.png", "image/png", b"\x89PNG\r\n\x1a\n" + os.urandom(5000)),
        ("archive.zip", "application/zip", b"PK\x03\x04" + os.urandom(70_000)),
        ("blob.bin", "application/octet-stream", os.urandom(1024 * 1024)),
        ("empty.txt", "text/plain", b""),
    ],
)
def test_roundtrip_different_file_types(rsa_key, name, ctype, data):
    result = _encrypt(data, rsa_key.public_key(), name=name, ctype=ctype, ext=os.path.splitext(name)[1])
    decrypted = hybrid.decrypt_package_bytes(result.package_bytes, rsa_key)
    assert decrypted.plaintext == data
    assert decrypted.header.original_filename == name
    assert decrypted.header.original_size == len(data)
    assert all(c.passed for c in decrypted.checks)


def test_package_contents_and_no_plaintext_key(rsa_key):
    data = b"A" * 1000
    result = _encrypt(data, rsa_key.public_key())
    doc = _doc(result)
    assert doc["format"] == "SVAULT" and doc["version"] == 1
    header = doc["header"]
    assert header["encryption_algorithm"] == "AES-256-GCM"
    assert header["key_wrap_algorithm"] == "RSA-OAEP-SHA256-MGF1SHA256"
    assert header["rsa_key_size"] == 2048
    assert header["recipient_key_fingerprint"] == rsa_keys.fingerprint(rsa_key.public_key())
    assert len(base64.b64decode(header["encrypted_key"])) == 256
    assert len(base64.b64decode(header["nonce"])) == 12
    assert len(base64.b64decode(doc["tag"])) == 16
    assert b"AAAAAAAAAA" not in base64.b64decode(doc["ciphertext"])  # plaintext not visible
    assert result.crypto_ms > 0 and result.rsa_ms > 0 and result.aes_ms > 0


def test_fresh_key_and_nonce_per_encryption(rsa_key):
    a = _doc(_encrypt(b"same data", rsa_key.public_key()))
    b = _doc(_encrypt(b"same data", rsa_key.public_key()))
    assert a["header"]["nonce"] != b["header"]["nonce"]
    assert a["header"]["encrypted_key"] != b["header"]["encrypted_key"]
    assert a["ciphertext"] != b["ciphertext"]


# --------------------------------------------------------------------------- wrong key


def test_wrong_private_key_is_rejected(rsa_key, other_rsa_key):
    result = _encrypt(b"secret", rsa_key.public_key())
    with pytest.raises(KeyMismatchError) as exc:
        hybrid.decrypt_package_bytes(result.package_bytes, other_rsa_key)
    checks = {c.name: c.passed for c in exc.value.checks}
    assert checks[hybrid.CHECK_FINGERPRINT] is False
    assert checks[hybrid.CHECK_UNWRAP] is False  # OAEP really ran and failed


def test_forged_fingerprint_does_not_bypass_verification(rsa_key, other_rsa_key):
    """An attacker sets the fingerprint to match the wrong key: OAEP still rejects it."""
    result = _encrypt(b"secret", rsa_key.public_key())
    doc = _doc(result)
    doc["header"]["recipient_key_fingerprint"] = rsa_keys.fingerprint(other_rsa_key.public_key())
    with pytest.raises(KeyUnwrapError) as exc:
        hybrid.decrypt_package_bytes(_dump(doc), other_rsa_key)
    checks = {c.name: c.passed for c in exc.value.checks}
    assert checks[hybrid.CHECK_FINGERPRINT] is True and checks[hybrid.CHECK_UNWRAP] is False


def test_modified_fingerprint_with_correct_key_fails_gcm(rsa_key):
    """Fingerprint is in the AAD: changing it is caught by the GCM tag, even with the right key."""
    result = _encrypt(b"secret", rsa_key.public_key())
    doc = _doc(result)
    doc["header"]["recipient_key_fingerprint"] = "0" * 64
    with pytest.raises(AuthenticationError) as exc:
        hybrid.decrypt_package_bytes(_dump(doc), rsa_key)
    checks = {c.name: c.passed for c in exc.value.checks}
    assert checks[hybrid.CHECK_FINGERPRINT] is False
    assert checks[hybrid.CHECK_UNWRAP] is True
    assert checks[hybrid.CHECK_TAG] is False


# --------------------------------------------------------------------------- tampering


def test_modified_ciphertext_fails(rsa_key):
    doc = _doc(_encrypt(os.urandom(4096), rsa_key.public_key()))
    doc["ciphertext"] = _flip_b64(doc["ciphertext"], 2000)
    with pytest.raises(AuthenticationError):
        hybrid.decrypt_package_bytes(_dump(doc), rsa_key)


def test_modified_tag_fails(rsa_key):
    doc = _doc(_encrypt(b"payload", rsa_key.public_key()))
    doc["tag"] = _flip_b64(doc["tag"], 15)
    with pytest.raises(AuthenticationError):
        hybrid.decrypt_package_bytes(_dump(doc), rsa_key)


@pytest.mark.parametrize(
    "field, value",
    [
        ("original_filename", "invoice.exe"),
        ("content_type", "application/x-msdownload"),
        ("created_at", "2000-01-01T00:00:00Z"),
        ("file_extension", ".exe"),
    ],
)
def test_modified_header_metadata_fails(rsa_key, field, value):
    doc = _doc(_encrypt(b"payload", rsa_key.public_key()))
    doc["header"][field] = value
    with pytest.raises(AuthenticationError):
        hybrid.decrypt_package_bytes(_dump(doc), rsa_key)


def test_modified_nonce_fails(rsa_key):
    doc = _doc(_encrypt(b"payload", rsa_key.public_key()))
    doc["header"]["nonce"] = _flip_b64(doc["header"]["nonce"])
    with pytest.raises(AuthenticationError):
        hybrid.decrypt_package_bytes(_dump(doc), rsa_key)


def test_swapped_encrypted_key_fails(rsa_key):
    """Re-wrapping a different AES key for the same recipient is caught (key is in AAD / wrong key)."""
    doc = _doc(_encrypt(b"payload", rsa_key.public_key()))
    doc["header"]["encrypted_key"] = base64.b64encode(rsa_keys.wrap_key(rsa_key.public_key(), os.urandom(32))).decode()
    with pytest.raises(AuthenticationError):
        hybrid.decrypt_package_bytes(_dump(doc), rsa_key)


def test_corrupted_encrypted_key_fails_unwrap(rsa_key):
    doc = _doc(_encrypt(b"payload", rsa_key.public_key()))
    doc["header"]["encrypted_key"] = _flip_b64(doc["header"]["encrypted_key"], 128)
    with pytest.raises(KeyUnwrapError):
        hybrid.decrypt_package_bytes(_dump(doc), rsa_key)


# --------------------------------------------------------------------------- malformed


def _valid_doc(rsa_key) -> dict:
    return _doc(_encrypt(b"payload!", rsa_key.public_key()))


@pytest.mark.parametrize(
    "mutate, message",
    [
        (lambda d: d.pop("tag"), "missing field"),
        (lambda d: d.update(extra=1), "unknown field"),
        (lambda d: d["header"].pop("nonce"), "missing field"),
        (lambda d: d["header"].update(original_size="8"), "must be of type int"),
        (lambda d: d["header"].update(original_size=True), "must be of type int"),
        (lambda d: d["header"].update(original_size=9), "Ciphertext length"),
        (lambda d: d["header"].update(encryption_algorithm="AES-128-CBC"), "Unsupported encryption"),
        (lambda d: d["header"].update(key_wrap_algorithm="RSA-PKCS1v15"), "Unsupported key-wrapping"),
        (lambda d: d["header"].update(rsa_key_size=1024), "rsa_key_size"),
        (lambda d: d["header"].update(tag_length=12), "tag length"),
        (lambda d: d["header"].update(recipient_key_fingerprint="XYZ"), "fingerprint"),
        (lambda d: d["header"].update(nonce="!!!notbase64"), "not valid Base64"),
        (lambda d: d["header"].update(nonce=base64.b64encode(os.urandom(16)).decode()), "Nonce must be 12"),
        (lambda d: d.update(tag=base64.b64encode(os.urandom(12)).decode()), "tag must be 16"),
        (lambda d: d.update(format="ZIP"), "not a SecureVault package"),
        (lambda d: d.update(version="1"), "must be an integer"),
    ],
)
def test_malformed_packages_are_rejected(rsa_key, mutate, message):
    doc = _valid_doc(rsa_key)
    mutate(doc)
    with pytest.raises(MalformedPackageError, match=message):
        package.parse(_dump(doc))


def test_unsupported_version_is_rejected(rsa_key):
    doc = _valid_doc(rsa_key)
    doc["version"] = 2
    with pytest.raises(UnsupportedVersionError):
        package.parse(_dump(doc))


@pytest.mark.parametrize(
    "raw",
    [b"", b"not json", b"\xff\xfe\x00binary", b"[1,2,3]", b'{"format":"SVAULT","format":"SVAULT"}', b"NaN"],
)
def test_garbage_input_is_rejected(raw):
    with pytest.raises(MalformedPackageError):
        package.parse(raw)


def test_non_canonical_base64_is_rejected(rsa_key):
    """Base64 trailing bits are ignored by decoders; we refuse such variants."""
    doc = _valid_doc(rsa_key)
    tag = doc["tag"]  # 16 bytes -> 22 chars + '=='; last data char has 4 unused bits
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    idx = alphabet.index(tag[21])
    doc["tag"] = tag[:21] + alphabet[idx ^ 0x01] + tag[22:]  # flip an unused bit
    assert base64.b64decode(doc["tag"]) == base64.b64decode(tag)  # same bytes under lax decoding
    with pytest.raises(MalformedPackageError, match="canonical"):
        package.parse(_dump(doc))


def test_aad_is_deterministic(rsa_key):
    pkg = package.parse(_encrypt(b"x", rsa_key.public_key()).package_bytes)
    assert pkg.aad == package.canonical_aad(pkg.header)
    assert json.loads(pkg.aad)["header"]["recipient_key_fingerprint"] == pkg.header.recipient_key_fingerprint
