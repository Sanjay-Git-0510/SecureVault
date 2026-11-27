"""API tests: health, keys, history, stats, performance, CORS and request limits."""

from datetime import date, timedelta

from app.core.config import get_settings

ORIGIN = "http://localhost:5173"


def _encrypt(client, pub_pem: bytes, name="a.txt", data=b"hello"):
    return client.post("/api/encrypt", files={"file": (name, data), "public_key": ("p.pem", pub_pem)})


# --------------------------------------------------------------------------- health


def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["database"] == "ok"
    assert body["limits"]["max_file_size"] == 25 * 1024 * 1024
    assert body["limits"]["max_package_size"] > body["limits"]["max_file_size"] * 4 // 3
    assert body["algorithms"]["symmetric"] == "AES-256-GCM"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"


# --------------------------------------------------------------------------- keys


def test_generate_keys_default(client):
    r = client.post("/api/keys/generate")
    assert r.status_code == 201
    body = r.json()
    assert body["key_size"] == 2048 and body["public_exponent"] == 65537
    assert body["public_key_pem"].startswith("-----BEGIN PUBLIC KEY-----")
    assert body["private_key_pem"].startswith("-----BEGIN PRIVATE KEY-----")
    assert body["private_key_encrypted"] is False and len(body["fingerprint"]) == 64
    assert body["created_at"].endswith("Z") and "NOT stored" in body["warning"]
    [row] = client.get("/api/history").json()["items"]
    assert row["operation_type"] == "KEY_GENERATE"
    assert row["filename"] is None  # nothing about the key is stored


def test_generate_keys_with_options(client):
    r = client.post("/api/keys/generate", json={"key_size": 3072, "passphrase": "long enough"})
    body = r.json()
    assert r.status_code == 201 and body["key_size"] == 3072
    assert body["private_key_pem"].startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert body["private_key_encrypted"] is True


def test_generate_keys_rejects_bad_input_without_echoing_secrets(client):
    r = client.post("/api/keys/generate", json={"key_size": 1024})
    assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR"
    r = client.post("/api/keys/generate", json={"passphrase": "short1"})
    assert r.status_code == 422
    assert "short1" not in r.text  # submitted secret never echoed back


def test_private_keys_never_reach_the_database(client, app, rsa_pems):
    pair = client.post("/api/keys/generate").json()
    _encrypt(client, pair["public_key_pem"].encode())
    db_path = get_settings().db_url.removeprefix("sqlite:///")
    app.state.engine.dispose()  # flush to disk
    raw = open(db_path, "rb").read()
    body = pair["private_key_pem"].split("\n")[5].encode()
    assert b"PRIVATE KEY" not in raw and body not in raw


def test_validate_public_and_private_keys(client, rsa_pems, weak_rsa_pems):
    r = client.post("/api/keys/validate", files={"key_file": ("pub.pem", rsa_pems[1])})
    body = r.json()
    assert r.status_code == 200 and body["valid"] and body["key_type"] == "public" and body["key_size"] == 2048
    body = client.post("/api/keys/validate", data={"key_text": rsa_pems[0].decode()}).json()
    assert body["valid"] and body["key_type"] == "private" and body["warnings"]
    body = client.post("/api/keys/validate", data={"key_text": weak_rsa_pems[1].decode()}).json()
    assert not body["valid"] and body["error_code"] == "WEAK_KEY" and body["key_size"] == 1024
    body = client.post("/api/keys/validate", data={"key_text": "nonsense"}).json()
    assert not body["valid"] and body["key_type"] is None


def test_validate_encrypted_private_key(client):
    pem = client.post("/api/keys/generate", json={"passphrase": "abcdefgh"}).json()["private_key_pem"]
    body = client.post("/api/keys/validate", data={"key_text": pem}).json()
    assert not body["valid"] and body["encrypted"] and body["error_code"] == "PASSPHRASE_REQUIRED"
    body = client.post("/api/keys/validate", data={"key_text": pem, "passphrase": "abcdefgh"}).json()
    assert body["valid"] and body["encrypted"]


def test_validate_requires_exactly_one_input(client, rsa_pems):
    assert client.post("/api/keys/validate", data={}).status_code == 422
    r = client.post(
        "/api/keys/validate", files={"key_file": ("k.pem", rsa_pems[1])}, data={"key_text": rsa_pems[1].decode()}
    )
    assert r.status_code == 422


def test_validate_rejects_oversized_key(client):
    r = client.post("/api/keys/validate", files={"key_file": ("k.pem", b"A" * (get_settings().max_key_size + 1))})
    assert r.status_code == 413 and r.json()["error"]["code"] == "KEY_TOO_LARGE"


# --------------------------------------------------------------------------- history


def test_history_filters_search_and_detail(client, rsa_pems):
    _encrypt(client, rsa_pems[1], name="alpha_report.txt")
    _encrypt(client, rsa_pems[1], name="beta.txt")
    _encrypt(client, rsa_pems[0], name="gamma.txt")  # fails: private key used as public
    client.post("/api/keys/generate")

    all_items = client.get("/api/history").json()
    assert all_items["total"] == 4
    assert client.get("/api/history", params={"operation_type": "ENCRYPT"}).json()["total"] == 3
    assert client.get("/api/history", params={"status": "FAILED"}).json()["total"] == 1
    found = client.get("/api/history", params={"search": "alpha"}).json()
    assert found["total"] == 1 and found["items"][0]["filename"] == "alpha_report.txt"
    # LIKE wildcards are escaped: '%' and '_' are matched literally
    assert client.get("/api/history", params={"search": "%"}).json()["total"] == 0
    assert client.get("/api/history", params={"search": "a_r"}).json()["total"] == 1

    today = date.today()
    in_range = {"date_from": (today - timedelta(days=1)).isoformat(), "date_to": (today + timedelta(days=1)).isoformat()}
    assert client.get("/api/history", params=in_range).json()["total"] == 4
    future = {"date_from": (today + timedelta(days=2)).isoformat()}
    assert client.get("/api/history", params=future).json()["total"] == 0
    bad = {"date_from": today.isoformat(), "date_to": (today - timedelta(days=1)).isoformat()}
    assert client.get("/api/history", params=bad).status_code == 422

    page = client.get("/api/history", params={"limit": 2, "offset": 0}).json()
    assert len(page["items"]) == 2 and page["total"] == 4

    op_id = all_items["items"][0]["id"]
    assert client.get(f"/api/history/{op_id}").json()["id"] == op_id
    r = client.get("/api/history/does-not-exist")
    assert r.status_code == 404 and r.json()["error"]["code"] == "NOT_FOUND"
    assert client.get("/api/history", params={"operation_type": "BOGUS"}).status_code == 422


def test_clear_history(client, rsa_pems):
    _encrypt(client, rsa_pems[1])
    _encrypt(client, rsa_pems[1])
    r = client.delete("/api/history")
    assert r.status_code == 200 and r.json() == {"deleted": 2}
    assert client.get("/api/history").json()["total"] == 0


# --------------------------------------------------------------------------- stats & performance


def test_stats_empty_and_populated(client, rsa_pems, other_rsa_pems):
    empty = client.get("/api/stats").json()
    assert empty["total_operations"] == 0 and empty["avg_encrypt_ms"] is None
    assert len(empty["activity_by_day"]) == 14 and empty["last_operation_at"] is None

    pkg = _encrypt(client, rsa_pems[1], data=b"x" * 5000).content
    _encrypt(client, rsa_pems[1], data=b"y" * 300_000)
    client.post("/api/decrypt", files={"package": ("a.svault", pkg), "private_key": ("k.pem", rsa_pems[0])})
    client.post("/api/decrypt", files={"package": ("a.svault", pkg), "private_key": ("k.pem", other_rsa_pems[0])})

    s = client.get("/api/stats").json()
    assert s["total_encrypted"] == 2 and s["total_decrypted"] == 1
    assert s["successful_operations"] == 3 and s["failed_operations"] == 1
    assert s["failed_decryptions"] == 1
    assert s["total_bytes_encrypted"] == 305_000
    assert s["avg_encrypt_ms"] > 0 and s["avg_decrypt_ms"] > 0
    today = s["activity_by_day"][-1]
    assert today["encrypt"] == 2 and today["decrypt"] == 1 and today["failed"] == 1
    buckets = {b["bucket"]: b["count"] for b in s["size_buckets"]}
    assert buckets["< 100 KB"] == 1 and buckets["100 KB – 1 MB"] == 1
    assert s["last_operation_at"].endswith("Z")


def test_performance_points(client, rsa_pems):
    assert client.get("/api/performance").json()["encrypt_points"] == []
    pkg = _encrypt(client, rsa_pems[1], data=b"z" * 100_000).content
    client.post("/api/decrypt", files={"package": ("a.svault", pkg), "private_key": ("k.pem", rsa_pems[0])})
    perf = client.get("/api/performance").json()
    assert "excludes file upload/download" in perf["measurement_scope"].lower()
    assert len(perf["encrypt_points"]) == 1 and len(perf["decrypt_points"]) == 1
    assert perf["encrypt_points"][0]["file_size"] == 100_000
    assert perf["avg_encrypt_throughput_mib_s"] > 0


def test_benchmark_run_and_list(client):
    assert client.get("/api/performance/benchmarks").json() == {"runs": []}
    r = client.post("/api/performance/benchmarks", json={"sizes_mb": [2, 1], "iterations": 2})
    assert r.status_code == 201, r.text
    run = r.json()
    assert [row["file_size"] for row in run["results"]] == [1024 * 1024, 2 * 1024 * 1024]
    for row in run["results"]:
        assert row["aes_encrypt_ms"] > 0 and row["rsa_unwrap_ms"] > 0
        assert row["total_encrypt_ms"] >= row["aes_encrypt_ms"]
        assert row["package_size"] > row["file_size"]
    listed = client.get("/api/performance/benchmarks").json()["runs"]
    assert len(listed) == 1 and listed[0]["run_id"] == run["run_id"]
    # benchmarks do not pollute user statistics
    assert client.get("/api/stats").json()["total_operations"] == 0


def test_benchmark_validation(client):
    assert client.post("/api/performance/benchmarks", json={"sizes_mb": [26]}).status_code == 422
    assert client.post("/api/performance/benchmarks", json={"iterations": 0}).status_code == 422


# --------------------------------------------------------------------------- CORS & limits


def test_cors_preflight_and_exposed_headers(client, rsa_pems):
    pre = client.options(
        "/api/encrypt", headers={"Origin": ORIGIN, "Access-Control-Request-Method": "POST"}
    )
    assert pre.status_code == 200
    assert pre.headers["access-control-allow-origin"] == ORIGIN

    r = client.post(
        "/api/encrypt",
        files={"file": ("a.txt", b"hi"), "public_key": ("p.pem", rsa_pems[1])},
        headers={"Origin": ORIGIN},
    )
    exposed = {h.strip().lower() for h in r.headers["access-control-expose-headers"].split(",")}
    for name in (
        "content-disposition", "x-securevault-operation-id", "x-securevault-crypto-ms", "x-securevault-total-ms",
        "x-securevault-original-size", "x-securevault-package-size", "x-securevault-algorithm",
        "x-securevault-fingerprint", "x-securevault-filename", "x-securevault-authenticated",
    ):
        assert name in exposed, name


def test_cors_rejects_unknown_origin(client):
    r = client.get("/api/health", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in r.headers


def test_oversized_request_rejected_by_content_length_with_cors(client):
    """Body above the route limit: rejected by the streaming limiter, still JSON + CORS."""
    limit = get_settings().max_encrypt_request_size
    r = client.post(
        "/api/encrypt",
        files={"file": ("big.bin", b"\0" * (limit + 1))},
        headers={"Origin": ORIGIN},
    )
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert r.headers["access-control-allow-origin"] == ORIGIN


def test_chunked_upload_without_content_length_is_cut_off(app):
    """No Content-Length (chunked upload): bytes are counted as they stream, and reading stops at the limit.

    Drives the ASGI app directly. Starlette's TestClient buffers the whole request body
    before calling the app, so it cannot show how far the server actually read.
    """
    import asyncio

    limit = get_settings().default_request_size  # /api/keys/validate: 1 MiB
    chunk_size, offered_chunks = 256 * 1024, 64  # offer 16 MiB
    part_header = (
        b"--xyz\r\nContent-Disposition: form-data; name=\"key_file\"; filename=\"k.pem\"\r\n"
        b"Content-Type: application/octet-stream\r\n\r\n"
    )
    consumed = 0
    messages: list[dict] = []

    async def receive():
        nonlocal consumed
        consumed += 1
        body = (part_header if consumed == 1 else b"") + b"A" * chunk_size
        return {"type": "http.request", "body": body, "more_body": consumed < offered_chunks}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
        "scheme": "http", "path": "/api/keys/validate", "raw_path": b"/api/keys/validate",
        "query_string": b"", "root_path": "", "client": ("127.0.0.1", 50000), "server": ("testserver", 80),
        "headers": [(b"content-type", b"multipart/form-data; boundary=xyz"), (b"origin", ORIGIN.encode())],
    }
    asyncio.run(app(scope, receive, send))

    start = next(m for m in messages if m["type"] == "http.response.start")
    headers = {k.decode().lower(): v.decode() for k, v in start["headers"]}
    body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    assert start["status"] == 413
    assert headers["access-control-allow-origin"] == ORIGIN
    assert b"PAYLOAD_TOO_LARGE" in body
    assert consumed < offered_chunks  # the server stopped reading the stream
    assert consumed * chunk_size <= limit + chunk_size  # at most one chunk beyond the limit


def test_validation_errors_do_not_leak_stack_traces(client):
    r = client.post("/api/decrypt", files={"package": ("x.svault", b"{}")})
    assert r.status_code == 422
    assert "Traceback" not in r.text and set(r.json()) == {"error"}
