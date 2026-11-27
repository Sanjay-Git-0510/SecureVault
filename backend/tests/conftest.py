"""Shared pytest fixtures.

Environment variables are set *before* the application is imported, so the app
uses a throwaway SQLite database in a temp directory instead of backend/securevault.db.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="securevault-tests-")
os.environ["SECUREVAULT_DB_URL"] = f"sqlite:///{Path(_TMP_DIR, 'test.db').as_posix()}"
os.environ.setdefault("SECUREVAULT_LOG_LEVEL", "WARNING")

import pytest  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402


def _pems(private_key) -> tuple[bytes, bytes]:
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, public_pem


@pytest.fixture(scope="session")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def other_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def rsa_pems(rsa_key) -> tuple[bytes, bytes]:
    """(private_pem, public_pem) for the main test key pair."""
    return _pems(rsa_key)


@pytest.fixture(scope="session")
def other_rsa_pems(other_rsa_key) -> tuple[bytes, bytes]:
    return _pems(other_rsa_key)


@pytest.fixture(scope="session")
def weak_rsa_pems() -> tuple[bytes, bytes]:
    return _pems(rsa.generate_private_key(public_exponent=65537, key_size=1024))


@pytest.fixture(scope="session")
def ec_pems() -> tuple[bytes, bytes]:
    return _pems(ec.generate_private_key(ec.SECP256R1()))


# --------------------------------------------------------------------------- API fixtures


@pytest.fixture(scope="session")
def app():
    from app.main import create_app

    return create_app()


@pytest.fixture()
def client(app):
    from fastapi.testclient import TestClient

    from app.models.activity import Activity
    from app.models.benchmark import BenchmarkResult

    with TestClient(app) as test_client:
        session = app.state.session_factory()
        try:
            session.query(Activity).delete()
            session.query(BenchmarkResult).delete()
            session.commit()
        finally:
            session.close()
        yield test_client
