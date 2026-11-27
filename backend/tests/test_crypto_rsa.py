"""RSA key generation, validation and RSA-OAEP key wrapping tests."""

import pytest
from cryptography.hazmat.primitives import serialization

from app.crypto import aes_gcm, rsa_keys
from app.crypto.errors import InvalidKeyError, KeyUnwrapError, PassphraseRequiredError, WeakKeyError


def test_generate_keypair_produces_valid_pems():
    pair = rsa_keys.generate_keypair(2048)
    assert pair.public_key_pem.startswith("-----BEGIN PUBLIC KEY-----")
    assert pair.private_key_pem.startswith("-----BEGIN PRIVATE KEY-----")
    assert pair.key_size == 2048 and pair.public_exponent == 65537
    assert len(pair.fingerprint) == 64
    private_key = rsa_keys.load_private_key(pair.private_key_pem)
    assert rsa_keys.fingerprint(private_key.public_key()) == pair.fingerprint
    assert "PRIVATE" not in repr(pair)  # private key excluded from repr (log safety)


def test_generate_rejects_unsupported_sizes():
    with pytest.raises(ValueError):
        rsa_keys.generate_keypair(1024)


def test_passphrase_protected_private_key():
    pair = rsa_keys.generate_keypair(2048, passphrase=b"correct horse")
    assert pair.private_key_pem.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    with pytest.raises(PassphraseRequiredError):
        rsa_keys.load_private_key(pair.private_key_pem)
    with pytest.raises(InvalidKeyError, match="Incorrect passphrase"):
        rsa_keys.load_private_key(pair.private_key_pem, b"wrong")
    assert rsa_keys.load_private_key(pair.private_key_pem, b"correct horse").key_size == 2048


def test_oaep_wrap_unwrap_recovers_aes_key(rsa_key):
    aes_key = aes_gcm.generate_key()
    wrapped = rsa_keys.wrap_key(rsa_key.public_key(), aes_key)
    assert len(wrapped) == 256 and wrapped != aes_key
    assert rsa_keys.unwrap_key(rsa_key, wrapped) == aes_key


def test_oaep_is_randomized(rsa_key):
    aes_key = aes_gcm.generate_key()
    assert rsa_keys.wrap_key(rsa_key.public_key(), aes_key) != rsa_keys.wrap_key(rsa_key.public_key(), aes_key)


def test_unwrap_with_wrong_private_key_fails(rsa_key, other_rsa_key):
    wrapped = rsa_keys.wrap_key(rsa_key.public_key(), aes_gcm.generate_key())
    with pytest.raises(KeyUnwrapError):
        rsa_keys.unwrap_key(other_rsa_key, wrapped)


def test_unwrap_corrupted_wrapped_key_fails(rsa_key):
    wrapped = bytearray(rsa_keys.wrap_key(rsa_key.public_key(), aes_gcm.generate_key()))
    wrapped[100] ^= 0xFF
    with pytest.raises(KeyUnwrapError):
        rsa_keys.unwrap_key(rsa_key, bytes(wrapped))


def test_load_public_key_accepts_spki_and_pkcs1(rsa_key, rsa_pems):
    assert rsa_keys.load_public_key(rsa_pems[1]).key_size == 2048
    pkcs1 = rsa_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.PKCS1)
    assert rsa_keys.load_public_key(pkcs1).key_size == 2048
    # Windows line endings and a UTF-8 BOM are tolerated
    assert rsa_keys.load_public_key(b"\xef\xbb\xbf" + rsa_pems[1].replace(b"\n", b"\r\n")).key_size == 2048


@pytest.mark.parametrize(
    "pem, message",
    [
        (b"hello world", "Not a PEM public key"),
        (b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "malformed"),
    ],
)
def test_load_public_key_rejects_garbage(pem, message):
    with pytest.raises(InvalidKeyError, match=message) as exc:
        rsa_keys.load_public_key(pem)
    assert exc.value.code == "INVALID_PUBLIC_KEY"


def test_load_public_key_rejects_private_key_ec_and_weak(rsa_pems, ec_pems, weak_rsa_pems):
    with pytest.raises(InvalidKeyError, match="private key"):
        rsa_keys.load_public_key(rsa_pems[0])
    with pytest.raises(InvalidKeyError, match="Expected an RSA public key"):
        rsa_keys.load_public_key(ec_pems[1])
    with pytest.raises(WeakKeyError) as exc:
        rsa_keys.load_public_key(weak_rsa_pems[1])
    assert exc.value.key_size == 1024


def test_load_private_key_rejects_public_and_ec(rsa_pems, ec_pems, weak_rsa_pems):
    with pytest.raises(InvalidKeyError, match="public key") as exc:
        rsa_keys.load_private_key(rsa_pems[1])
    assert exc.value.code == "INVALID_PRIVATE_KEY"
    with pytest.raises(InvalidKeyError, match="Expected an RSA private key"):
        rsa_keys.load_private_key(ec_pems[0])
    with pytest.raises(WeakKeyError):
        rsa_keys.load_private_key(weak_rsa_pems[0])


def test_passphrase_supplied_for_unencrypted_key_is_ignored(rsa_pems):
    assert rsa_keys.load_private_key(rsa_pems[0], b"unused").key_size == 2048


def test_inspect_key_reports_details(rsa_pems, weak_rsa_pems):
    pub = rsa_keys.inspect_key(rsa_pems[1])
    assert pub.valid and pub.key_type == "public" and pub.key_size == 2048 and pub.warnings == []
    priv = rsa_keys.inspect_key(rsa_pems[0])
    assert priv.valid and priv.key_type == "private" and priv.fingerprint == pub.fingerprint
    assert any("not passphrase-protected" in w for w in priv.warnings)
    weak = rsa_keys.inspect_key(weak_rsa_pems[1])
    assert not weak.valid and weak.key_size == 1024 and weak.error_code == "WEAK_KEY"
    junk = rsa_keys.inspect_key(b"junk")
    assert not junk.valid and junk.key_type is None
