"""Phase 5 edge cases: filename safety, empty/corrupt inputs, size boundaries, error and log hygiene."""

from __future__ import annotations

import base64
import json
import logging

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from app.core.config import get_settings
from app.core.security import content_disposition, sanitize_filename


def encrypt(client, name, data, public_pem):
    return client.post("/api/encrypt", files={"file": (name, data)}, data={"public_key_text": public_pem.decode()})


def decrypt(client, pkg, private_pem, endpoint="/api/decrypt"):
    return client.post(endpoint, files={"package": ("p.svault", pkg)}, data={"private_key_text": private_pem.decode()})


# --------------------------------------------------------------------------- filename sanitising (unit)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("../../etc/passwd", "passwd"),
        ("/etc/shadow", "shadow"),
        ("..\\..\\Windows\\System32\\cmd.exe", "cmd.exe"),
        ("C:\\Users\\x\\secret.docx", "secret.docx"),
        ("a/b/../c.txt", "c.txt"),
        ("evil\x00.txt.exe", "evil_.txt.exe"),
        ("tab\tand\x1fctl\x7f\x85.txt", "tab_and_ctl__.txt"),
        ('q"uo\r\nX-Evil: 1.txt', "q_uo__X-Evil_ 1.txt"),
        ("<script>alert(1)</script>.html", "script_.html"),  # "/" splits the path; "<" and ">" replaced
        ("CON.txt", "_CON.txt"),
        ("nul", "_nul"),
        ("  ..hidden  ", "hidden"),
        ("....", "file"),
        ("", "file"),
        (None, "file"),
        ("\u202egnp.exe", "gnp.exe"),  # right-to-left override: would display as "exe.png"
        ("inv\u200boice\u2066.pdf\u2069", "invoice.pdf"),  # zero-width + bidi isolates
        ("report\u2028.pdf", "report.pdf"),  # line separator
        ("cafe\u0301.txt", "café.txt"),  # NFC normalisation
    ],
)
def test_sanitize_filename(raw, expected):
    assert sanitize_filename(raw) == expected


@pytest.mark.parametrize("raw", ["A" * 300 + ".pdf", "é" * 150 + ".txt", "日本" * 80 + ".docx"])
def test_long_filenames_are_truncated_keeping_extension_and_valid_utf8(raw):
    result = sanitize_filename(raw)
    encoded = result.encode("utf-8")
    assert len(encoded) <= 200
    assert result.endswith(raw[raw.rindex("."):])
    encoded.decode("utf-8")  # no split multi-byte sequence


def test_content_disposition_is_header_safe():
    header = content_disposition('../evil"\r\nSet-Cookie: x=1;.txt')
    assert "\r" not in header and "\n" not in header and "/" not in header.split("filename*=")[0]
    assert header.count('"') == 2  # only the delimiting quotes
    header.encode("latin-1")  # valid HTTP header bytes
    unicode_header = content_disposition("файл отчёт.pdf")
    assert "filename*=UTF-8''%D1%84%D0%B0%D0%B9%D0%BB" in unicode_header


# --------------------------------------------------------------------------- filename safety (API)


def test_unsafe_filenames_are_sanitized_on_encrypt_and_decrypt(client, rsa_pems):
    for raw, safe in [("../../etc/passwd", "passwd"), ("..\\..\\boot.ini", "boot.ini"), ("\u202egnp.exe", "gnp.exe")]:
        enc = encrypt(client, raw, b"payload", rsa_pems[1])
        assert enc.status_code == 200
        assert json.loads(enc.content)["header"]["original_filename"] == safe
        assert f'filename="{safe}.svault"' in enc.headers["content-disposition"]
        dec = decrypt(client, enc.content, rsa_pems[0])
        assert dec.status_code == 200 and dec.content == b"payload"
        assert f'filename="{safe}"' in dec.headers["content-disposition"]
        assert safe in client.get("/api/history", params={"search": safe}).json()["items"][0]["filename"]


def test_raw_null_byte_in_multipart_filename_never_reaches_storage(client, rsa_pems):
    """Hand-built multipart body with a literal NUL in the filename (clients normally escape it)."""
    boundary = "sv-boundary"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"evil\x00name.txt\"\r\n"
        f"Content-Type: text/plain\r\n\r\npayload\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"public_key_text\"\r\n\r\n{rsa_pems[1].decode()}\r\n"
        f"--{boundary}--\r\n"
    ).encode()
    r = client.post("/api/encrypt", content=body, headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    if r.status_code == 200:
        name = json.loads(r.content)["header"]["original_filename"]
        assert "\x00" not in name and "\x00" not in r.headers["content-disposition"]
        assert "\x00" not in (client.get("/api/history").json()["items"][0]["filename"] or "")
    else:
        assert r.status_code == 400 and set(r.json()) == {"error"}


def test_very_long_filename_round_trip(client, rsa_pems):
    raw = "quarterly-report-" * 30 + ".pdf"
    enc = encrypt(client, raw, b"x", rsa_pems[1])
    stored = json.loads(enc.content)["header"]["original_filename"]
    assert len(stored.encode()) <= 200 and stored.endswith(".pdf")
    dec = decrypt(client, enc.content, rsa_pems[0])
    assert dec.status_code == 200 and f'filename="{stored}"' in dec.headers["content-disposition"]


# --------------------------------------------------------------------------- empty and corrupt inputs


@pytest.mark.parametrize("path", ["/api/encrypt", "/api/decrypt", "/api/integrity/check", "/api/keys/validate"])
def test_empty_form_submissions_return_json_422(client, path):
    for kwargs in ({}, {"data": {}}, {"files": {"unrelated": ("x", b"y")}}):
        r = client.post(path, **kwargs)
        assert r.status_code == 422, (path, kwargs, r.text)
        assert set(r.json()) == {"error"} and r.json()["error"]["code"] == "VALIDATION_ERROR"


@pytest.mark.parametrize(
    "key_bytes",
    [b"", b"\x00\xff\xfe\x80 binary junk", b"-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----", "ключ".encode()],
)
def test_corrupt_public_key_files_are_rejected(client, key_bytes):
    r = client.post("/api/encrypt", files={"file": ("a.txt", b"x"), "public_key": ("k.pem", key_bytes)})
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_PUBLIC_KEY"


@pytest.mark.parametrize("endpoint", ["/api/decrypt", "/api/integrity/check"])
@pytest.mark.parametrize(
    "key_bytes",
    [b"\x00\xff\xfe junk", b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", b"-----BEGIN PRIVATE KEY-----"],
)
def test_corrupt_private_key_files_are_rejected(client, rsa_pems, endpoint, key_bytes):
    pkg = encrypt(client, "a.txt", b"secret-data", rsa_pems[1]).content
    r = client.post(endpoint, files={"package": ("p.svault", pkg), "private_key": ("k.pem", key_bytes)})
    assert r.status_code == 400 and r.json()["error"]["code"] == "INVALID_PRIVATE_KEY"
    assert b"secret-data" not in r.content


def test_whitespace_only_key_text_is_treated_as_missing(client):
    r = client.post("/api/encrypt", files={"file": ("a.txt", b"x")}, data={"public_key_text": "  \n\t "})
    assert r.status_code == 422


def test_garbage_multipart_and_json_bodies_return_json_errors(client):
    r = client.post("/api/encrypt", content=b"garbage", headers={"Content-Type": "multipart/form-data; boundary=zzz"})
    assert r.status_code == 400 and set(r.json()) == {"error"}
    r = client.post("/api/keys/generate", content=b"{not json", headers={"Content-Type": "application/json"})
    assert r.status_code == 422 and set(r.json()) == {"error"}


# --------------------------------------------------------------------------- size boundaries


def test_empty_file_round_trip(client, rsa_pems):
    enc = encrypt(client, "empty.bin", b"", rsa_pems[1])
    assert enc.status_code == 200 and json.loads(enc.content)["header"]["original_size"] == 0
    dec = decrypt(client, enc.content, rsa_pems[0])
    assert dec.status_code == 200 and dec.content == b""


def test_package_one_byte_over_limit_is_rejected_as_json_413(client, rsa_pems):
    limit = get_settings().max_package_size
    r = client.post(
        "/api/decrypt",
        files={"package": ("big.svault", b" " * (limit + 1))},
        data={"private_key_text": rsa_pems[0].decode()},
    )
    assert r.status_code == 413
    assert r.headers["content-type"].startswith("application/json")
    assert r.json()["error"]["code"] == "PACKAGE_TOO_LARGE"


# --------------------------------------------------------------------------- error and log hygiene


def test_unexpected_server_error_leaks_no_stack_trace(app, monkeypatch, rsa_pems):
    from fastapi.testclient import TestClient

    from app.services import crypto_service

    def boom(*_args, **_kwargs):
        raise RuntimeError("internal detail /srv/secret/path line 42")

    monkeypatch.setattr(crypto_service, "encrypt_file", boom)
    with TestClient(app, raise_server_exceptions=False) as raw_client:
        r = raw_client.post("/api/encrypt", files={"file": ("a.txt", b"x")}, data={"public_key_text": rsa_pems[1].decode()})
    assert r.status_code == 500
    assert r.json() == {"error": {"code": "INTERNAL_ERROR", "message": "An unexpected server error occurred."}}
    assert "Traceback" not in r.text and "secret" not in r.text and "RuntimeError" not in r.text


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.messages: list[str] = []

    def emit(self, record):
        self.messages.append(self.format(record))


def test_application_logs_contain_no_key_material(client, rsa_pems, other_rsa_pems):
    logger = logging.getLogger("securevault")
    handler = _ListHandler()
    old_level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    try:
        passphrase = "log-test-passphrase"
        pair = client.post("/api/keys/generate", json={"passphrase": passphrase}).json()
        enc = encrypt(client, "a.txt", b"PLAINTEXT-LOG-MARKER", rsa_pems[1])
        decrypt(client, enc.content, rsa_pems[0])
        decrypt(client, enc.content, other_rsa_pems[0])  # failure path
        decrypt(client, enc.content, rsa_pems[0], endpoint="/api/integrity/check")
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)

    text = "\n".join(handler.messages)
    assert "op=ENCRYPT" in text and "op=DECRYPT" in text  # logging really happened
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    aes_key = load_pem_private_key(rsa_pems[0], None).decrypt(
        base64.b64decode(json.loads(enc.content)["header"]["encrypted_key"]), oaep
    )
    forbidden = ["PRIVATE KEY", passphrase, "PLAINTEXT-LOG-MARKER", aes_key.hex(), base64.b64encode(aes_key).decode()]
    forbidden += [ln for pem in (rsa_pems[0].decode(), pair["private_key_pem"]) for ln in pem.splitlines() if ln and "-----" not in ln]
    assert not [f for f in forbidden if f in text]
