"""API tests for /api/encrypt, /api/decrypt and /api/integrity/check."""

import base64
import json
import os

import pytest

from app.core.config import get_settings

PDF_BYTES = b"%PDF-1.7\n" + os.urandom(20_000)


def encrypt(client, data: bytes, public_pem: bytes, name="report.pdf"):
    return client.post(
        "/api/encrypt",
        files={"file": (name, data, "application/octet-stream"), "public_key": ("pub.pem", public_pem)},
    )


def decrypt(client, package_bytes: bytes, private_pem: bytes, endpoint="/api/decrypt", **form):
    return client.post(
        endpoint,
        files={"package": ("x.svault", package_bytes), "private_key": ("priv.pem", private_pem)},
        data=form,
    )


def activities(client, **params):
    return client.get("/api/history", params=params).json()["items"]


# --------------------------------------------------------------------------- encrypt


def test_encrypt_returns_package_and_headers(client, rsa_pems):
    r = encrypt(client, PDF_BYTES, rsa_pems[1])
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/vnd.securevault+json")
    assert "report.pdf.svault" in r.headers["content-disposition"]
    assert float(r.headers["x-securevault-crypto-ms"]) > 0
    assert float(r.headers["x-securevault-total-ms"]) >= float(r.headers["x-securevault-crypto-ms"])
    assert int(r.headers["x-securevault-original-size"]) == len(PDF_BYTES)
    assert int(r.headers["x-securevault-package-size"]) == len(r.content)
    assert r.headers["x-securevault-content-type"] == "application/pdf"
    assert r.headers["x-securevault-algorithm"] == "AES-256-GCM + RSA-OAEP-2048 (SHA-256)"
    doc = json.loads(r.content)
    assert doc["header"]["original_filename"] == "report.pdf"

    [row] = activities(client)
    assert row["operation_type"] == "ENCRYPT" and row["status"] == "SUCCESS"
    assert row["id"] == r.headers["x-securevault-operation-id"]
    assert row["file_size"] == len(PDF_BYTES) and row["package_size"] == len(r.content)
    assert row["duration_ms"] > 0 and row["throughput_mib_s"] is not None


def test_encrypt_accepts_pasted_public_key(client, rsa_pems):
    r = client.post(
        "/api/encrypt",
        files={"file": ("a.txt", b"hello")},
        data={"public_key_text": rsa_pems[1].decode()},
    )
    assert r.status_code == 200


def test_encrypt_sanitizes_path_traversal_filename(client, rsa_pems):
    r = encrypt(client, b"data", rsa_pems[1], name="../../etc/passwd")
    assert r.status_code == 200
    assert json.loads(r.content)["header"]["original_filename"] == "passwd"
    r = encrypt(client, b"data", rsa_pems[1], name="..\\..\\Windows\\win.ini")
    assert json.loads(r.content)["header"]["original_filename"] == "win.ini"


@pytest.mark.parametrize(
    "key_fixture, index, code",
    [("rsa_pems", 0, "INVALID_PUBLIC_KEY"), ("weak_rsa_pems", 1, "WEAK_KEY"), ("ec_pems", 1, "INVALID_PUBLIC_KEY")],
)
def test_encrypt_rejects_bad_public_keys(client, request, key_fixture, index, code):
    pem = request.getfixturevalue(key_fixture)[index]
    r = encrypt(client, b"data", pem)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == code
    [row] = activities(client)
    assert row["status"] == "FAILED" and row["error_code"] == code


def test_encrypt_requires_a_key(client):
    r = client.post("/api/encrypt", files={"file": ("a.txt", b"x")})
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"


def test_encrypt_requires_a_file(client, rsa_pems):
    r = client.post("/api/encrypt", files={"public_key": ("pub.pem", rsa_pems[1])})
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"


# --------------------------------------------------------------------------- decrypt


@pytest.mark.parametrize(
    "name, data",
    [("report.pdf", PDF_BYTES), ("empty.txt", b""), ("ünïcödé файл.txt", "текст".encode())],
)
def test_encrypt_then_decrypt_roundtrip(client, rsa_pems, name, data):
    package_bytes = encrypt(client, data, rsa_pems[1], name=name).content
    r = decrypt(client, package_bytes, rsa_pems[0])
    assert r.status_code == 200, r.text
    assert r.content == data
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["x-securevault-authenticated"] == "true"
    assert "filename*=UTF-8''" in r.headers["content-disposition"]
    rows = activities(client, operation_type="DECRYPT")
    assert rows[0]["status"] == "SUCCESS" and rows[0]["file_size"] == len(data)


def test_decrypt_with_passphrase_protected_key(client):
    pair = client.post("/api/keys/generate", json={"passphrase": "s3cret-pass"}).json()
    package_bytes = encrypt(client, b"secret", pair["public_key_pem"].encode()).content
    r = decrypt(client, package_bytes, pair["private_key_pem"].encode())
    assert r.status_code == 400 and r.json()["error"]["code"] == "PASSPHRASE_REQUIRED"
    r = decrypt(client, package_bytes, pair["private_key_pem"].encode(), passphrase="wrong-pass")
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_PRIVATE_KEY"
    r = decrypt(client, package_bytes, pair["private_key_pem"].encode(), passphrase="s3cret-pass")
    assert r.status_code == 200 and r.content == b"secret"


def test_decrypt_with_wrong_private_key(client, rsa_pems, other_rsa_pems):
    package_bytes = encrypt(client, b"secret", rsa_pems[1]).content
    r = decrypt(client, package_bytes, other_rsa_pems[0])
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "KEY_MISMATCH"
    assert b"secret" not in r.content
    assert activities(client, operation_type="DECRYPT")[0]["error_code"] == "KEY_MISMATCH"


def test_decrypt_tampered_ciphertext_returns_no_plaintext(client, rsa_pems):
    data = b"The quick brown fox " * 100
    doc = json.loads(encrypt(client, data, rsa_pems[1]).content)
    raw = bytearray(base64.b64decode(doc["ciphertext"]))
    raw[10] ^= 0x01
    doc["ciphertext"] = base64.b64encode(bytes(raw)).decode()
    r = decrypt(client, json.dumps(doc).encode(), rsa_pems[0])
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "AUTHENTICATION_FAILED"
    assert b"quick brown" not in r.content  # no partial plaintext leaked
    assert set(r.json()) == {"error"}


def test_decrypt_rejects_malformed_and_public_key(client, rsa_pems):
    r = decrypt(client, b"definitely not a package", rsa_pems[0])
    assert r.status_code == 400 and r.json()["error"]["code"] == "MALFORMED_PACKAGE"
    package_bytes = encrypt(client, b"x", rsa_pems[1]).content
    r = decrypt(client, package_bytes, rsa_pems[1])  # public key where private expected
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_PRIVATE_KEY"


def test_malicious_filename_in_package_is_sanitized_on_download(client, rsa_pems):
    """The header filename is authenticated, but a malicious *sender* controls it, so sanitise on output."""
    from app.crypto import hybrid, rsa_keys

    pub = rsa_keys.load_public_key(rsa_pems[1])
    evil = hybrid.hybrid_encrypt(
        b"x", pub, original_filename='../../.bashrc"\r\nX-Evil: 1', content_type="text/plain", file_extension=""
    )
    r = decrypt(client, evil.package_bytes, rsa_pems[0])
    assert r.status_code == 200
    disposition = r.headers["content-disposition"]
    assert "/" not in disposition.split("filename*=")[0] and "\r" not in disposition and "\n" not in disposition
    assert "x-evil" not in r.headers


# --------------------------------------------------------------------------- integrity


def test_integrity_success_is_recorded_and_returns_no_plaintext(client, rsa_pems):
    data = b"integrity-check-payload-" * 50
    package_bytes = encrypt(client, data, rsa_pems[1]).content
    r = decrypt(client, package_bytes, rsa_pems[0], endpoint="/api/integrity/check")
    assert r.status_code == 200
    body = r.json()
    assert body["verified"] is True and body["status"] == "VERIFIED"
    assert all(c["passed"] for c in body["checks"])
    assert {c["name"] for c in body["checks"]} >= {"RSA-OAEP key unwrap", "AES-256-GCM tag verification"}
    assert body["package"]["original_filename"] == "report.pdf"
    assert "encrypted_key" not in body["package"]
    assert b"integrity-check-payload" not in r.content
    assert "sender" in body["note"].lower()
    [row] = activities(client, operation_type="INTEGRITY_CHECK")
    assert row["status"] == "SUCCESS" and row["id"] == body["operation_id"]
    assert client.get("/api/stats").json()["integrity_passed"] == 1


@pytest.mark.parametrize("target", ["ciphertext", "tag", "filename", "fingerprint"])
def test_integrity_detects_tampering(client, rsa_pems, target):
    doc = json.loads(encrypt(client, os.urandom(2048), rsa_pems[1]).content)
    if target in ("ciphertext", "tag"):
        raw = bytearray(base64.b64decode(doc[target]))
        raw[0] ^= 0x80
        doc[target] = base64.b64encode(bytes(raw)).decode()
    elif target == "filename":
        doc["header"]["original_filename"] = "renamed.exe"
    else:
        doc["header"]["recipient_key_fingerprint"] = "a" * 64
    r = decrypt(client, json.dumps(doc).encode(), rsa_pems[0], endpoint="/api/integrity/check")
    assert r.status_code == 200
    body = r.json()
    assert body["verified"] is False and body["status"] == "AUTHENTICATION_FAILED"
    checks = {c["name"]: c["passed"] for c in body["checks"]}
    assert checks["RSA-OAEP key unwrap"] is True  # real unwrap happened
    assert checks["AES-256-GCM tag verification"] is False  # real GCM verification rejected it
    stats = client.get("/api/stats").json()
    assert stats["integrity_failed"] == 1 and stats["integrity_passed"] == 0


def test_integrity_wrong_key_and_malformed(client, rsa_pems, other_rsa_pems):
    package_bytes = encrypt(client, b"abc", rsa_pems[1]).content
    body = decrypt(client, package_bytes, other_rsa_pems[0], endpoint="/api/integrity/check").json()
    assert body["verified"] is False and body["status"] == "KEY_MISMATCH"
    body = decrypt(client, b"{not json", rsa_pems[0], endpoint="/api/integrity/check").json()
    assert body["verified"] is False and body["status"] == "MALFORMED_PACKAGE"
    assert body["checks"][0]["passed"] is False
    assert client.get("/api/stats").json()["integrity_failed"] == 2


def test_integrity_unusable_key_is_400(client, rsa_pems):
    package_bytes = encrypt(client, b"abc", rsa_pems[1]).content
    r = client.post(
        "/api/integrity/check",
        files={"package": ("x.svault", package_bytes)},
        data={"private_key_text": "garbage"},
    )
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_PRIVATE_KEY"
    stats = client.get("/api/stats").json()
    assert stats["integrity_failed"] == 0  # check could not run: not counted as an integrity failure
    assert stats["failed_operations"] == 1


# --------------------------------------------------------------------------- size limits


def test_maximum_size_file_encrypts_and_decrypts(client, rsa_pems):
    """A full 25 MiB file must round-trip: the package limit allows for Base64 overhead."""
    limit = get_settings().max_file_size
    data = os.urandom(limit)
    r = encrypt(client, data, rsa_pems[1], name="max.bin")
    assert r.status_code == 200, r.text
    assert len(r.content) > limit * 1.33  # Base64 overhead really is ~33%
    assert len(r.content) <= get_settings().max_package_size
    r2 = decrypt(client, r.content, rsa_pems[0])
    assert r2.status_code == 200 and r2.content == data


def test_file_over_limit_is_rejected(client, rsa_pems):
    limit = get_settings().max_file_size
    r = encrypt(client, b"\0" * (limit + 1), rsa_pems[1], name="big.bin")
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "FILE_TOO_LARGE"
    [row] = activities(client)
    assert row["status"] == "FAILED" and row["error_code"] == "FILE_TOO_LARGE"
