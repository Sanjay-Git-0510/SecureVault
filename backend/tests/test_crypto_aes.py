"""AES-256-GCM primitive tests."""

import os

import pytest

from app.crypto import aes_gcm
from app.crypto.errors import AuthenticationError


def test_key_and_nonce_sizes_and_uniqueness():
    keys = {aes_gcm.generate_key() for _ in range(50)}
    nonces = {aes_gcm.generate_nonce() for _ in range(50)}
    assert all(len(k) == 32 for k in keys) and len(keys) == 50
    assert all(len(n) == 12 for n in nonces) and len(nonces) == 50


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 4096, 1024 * 1024 + 3])
def test_roundtrip_recovers_plaintext(size):
    key, nonce, data = aes_gcm.generate_key(), aes_gcm.generate_nonce(), os.urandom(size)
    ciphertext, tag = aes_gcm.encrypt(key, nonce, data, b"aad")
    assert len(ciphertext) == size and len(tag) == 16
    if size >= 16:
        assert ciphertext != data
    assert aes_gcm.decrypt(key, nonce, ciphertext, tag, b"aad") == data


def test_modified_ciphertext_fails_authentication():
    key, nonce = aes_gcm.generate_key(), aes_gcm.generate_nonce()
    ciphertext, tag = aes_gcm.encrypt(key, nonce, b"top secret payload", None)
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(AuthenticationError):
        aes_gcm.decrypt(key, nonce, bytes(tampered), tag, None)


def test_modified_tag_fails_authentication():
    key, nonce = aes_gcm.generate_key(), aes_gcm.generate_nonce()
    ciphertext, tag = aes_gcm.encrypt(key, nonce, b"payload", None)
    bad_tag = bytes([tag[0] ^ 0x80]) + tag[1:]
    with pytest.raises(AuthenticationError):
        aes_gcm.decrypt(key, nonce, ciphertext, bad_tag, None)
    with pytest.raises(AuthenticationError):
        aes_gcm.decrypt(key, nonce, ciphertext, tag[:-1], None)  # truncated tag


def test_modified_aad_fails_authentication():
    key, nonce = aes_gcm.generate_key(), aes_gcm.generate_nonce()
    ciphertext, tag = aes_gcm.encrypt(key, nonce, b"payload", b'{"filename":"a.txt"}')
    with pytest.raises(AuthenticationError):
        aes_gcm.decrypt(key, nonce, ciphertext, tag, b'{"filename":"a.exe"}')


def test_wrong_key_or_nonce_fails():
    key, nonce = aes_gcm.generate_key(), aes_gcm.generate_nonce()
    ciphertext, tag = aes_gcm.encrypt(key, nonce, b"payload", None)
    with pytest.raises(AuthenticationError):
        aes_gcm.decrypt(aes_gcm.generate_key(), nonce, ciphertext, tag, None)
    with pytest.raises(AuthenticationError):
        aes_gcm.decrypt(key, aes_gcm.generate_nonce(), ciphertext, tag, None)


def test_rejects_wrong_parameter_sizes():
    with pytest.raises(ValueError):
        aes_gcm.encrypt(os.urandom(16), aes_gcm.generate_nonce(), b"x")  # AES-128 key refused
    with pytest.raises(ValueError):
        aes_gcm.encrypt(aes_gcm.generate_key(), os.urandom(8), b"x")
