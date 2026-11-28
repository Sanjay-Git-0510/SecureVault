"""Fail fast, with an actionable message, when the installed FastAPI is too old.

SecureVault relies on FastAPI features that are only in recent releases (pinned as
fastapi==0.165.0 in requirements.txt):

* per-route ``max_body_size`` (upload limits enforced while the body streams in)
* ``include_router(..., max_body_size=...)`` (default limit for the other endpoints)
* ``FastAPI(form_limits=...)`` (caps on multipart file/field counts)

An older FastAPI, typically a global Python install instead of the project's
virtual environment, would otherwise crash at import time with an obscure
``TypeError: APIRouter.post() got an unexpected keyword argument 'max_body_size'``.
Features are detected directly rather than by comparing version numbers.
"""

from __future__ import annotations

import inspect
import sys

import fastapi
from fastapi import APIRouter, FastAPI

REQUIRED_FASTAPI = "0.165.0"


def _accepts(func, name: str) -> bool:
    return name in inspect.signature(func).parameters


def missing_fastapi_features() -> list[str]:
    missing = []
    if not _accepts(APIRouter.post, "max_body_size"):
        missing.append("APIRouter.post(max_body_size=...)")
    if not _accepts(APIRouter.include_router, "max_body_size"):
        missing.append("include_router(max_body_size=...)")
    if not _accepts(FastAPI.__init__, "form_limits"):
        missing.append("FastAPI(form_limits=...)")
    return missing


def require_supported_fastapi() -> None:
    missing = missing_fastapi_features()
    if missing:
        raise RuntimeError(
            f"SecureVault needs FastAPI {REQUIRED_FASTAPI} (pinned in backend/requirements.txt), but this "
            f"Python ({sys.executable}) has FastAPI {fastapi.__version__}, which lacks: {', '.join(missing)}.\n"
            "Activate the project's virtual environment and install the pinned dependencies:\n"
            "  Windows PowerShell:  cd backend; .\\.venv\\Scripts\\Activate.ps1; python -m pip install -r requirements.txt\n"
            "  Linux / macOS:       cd backend && source .venv/bin/activate && python -m pip install -r requirements.txt"
        )
