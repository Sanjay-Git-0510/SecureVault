"""SecureVault FastAPI application.

Run (from backend/):  uvicorn app.main:app --reload --port 8000
Swagger UI:           http://127.0.0.1:8000/docs
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.datastructures import MutableHeaders
from starlette.formparsers import MultiPartParser
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api import crypto_ops, health, history, keys, stats
from app.core.config import get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.database.session import init_db, make_engine, make_session_factory

API_PREFIX = "/api"


class SecurityHeadersMiddleware:
    """Adds defensive headers. API responses are marked ``no-store`` because they can
    contain private keys or decrypted files, which must not be cached by the browser."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        is_api = scope["path"].startswith(API_PREFIX + "/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("Referrer-Policy", "no-referrer")
                headers.setdefault("X-Frame-Options", "DENY")
                if is_api:
                    headers["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_with_headers)


class PayloadTooLargeJSONMiddleware:
    """Rewrite Starlette's plain-text 413 into the standard JSON error envelope.

    The streaming body limiter (route-level ``max_body_size``) stops oversized uploads
    while they are still arriving and sends its own ``text/plain`` 413. Only that exact
    case is rewritten, so the frontend always gets ``{"error": {...}}``.
    """

    BODY = json.dumps(
        {
            "error": {
                "code": "PAYLOAD_TOO_LARGE",
                "message": "The upload is larger than the maximum allowed size for this endpoint.",
            }
        }
    ).encode()

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        rewriting = False

        async def send_wrapper(message: Message) -> None:
            nonlocal rewriting
            if message["type"] == "http.response.start" and message["status"] == 413:
                headers = MutableHeaders(scope=message)
                if headers.get("content-type", "").startswith("text/plain"):
                    rewriting = True
                    headers["content-type"] = "application/json"
                    headers["content-length"] = str(len(self.BODY))
            elif message["type"] == "http.response.body" and rewriting:
                if message.get("more_body", False):
                    return  # swallow the original plain-text body
                message = {"type": "http.response.body", "body": self.BODY, "more_body": False}
            await send(message)

        await self.app(scope, receive, send_wrapper)


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)

    # Starlette normally spills multipart file parts larger than 1 MiB into an OS temp file.
    # Every request body here is capped by route-level max_body_size (about 34 MiB at most),
    # so uploads are kept in memory and plaintext never touches the disk.
    MultiPartParser.spool_max_size = settings.max_decrypt_request_size

    engine = make_engine(settings.db_url)
    init_db(engine)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        yield
        engine.dispose()

    app = FastAPI(
        title="SecureVault API",
        version=settings.app_version,
        description=(
            "Hybrid cryptographic secure file sharing: AES-256-GCM for file contents, "
            "RSA-OAEP (SHA-256, MGF1-SHA-256) for key protection. Academic prototype; "
            "private keys sent to this API are used in memory only and never stored."
        ),
        lifespan=lifespan,
        form_limits={"max_files": 2, "max_fields": 4, "max_part_size": 64 * 1024},
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = make_session_factory(engine)

    register_exception_handlers(app)

    # Added last, so it runs outermost: every response carries CORS headers, including
    # 413 and other errors. Otherwise the browser would hide those errors from Axios.
    app.add_middleware(PayloadTooLargeJSONMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
        expose_headers=crypto_ops.EXPOSED_HEADERS,
    )

    # Endpoints without file payloads get a small default body limit. The file
    # endpoints override it on their own routes with larger, exact limits.
    for module in (health, stats, keys, history, crypto_ops):
        app.include_router(module.router, prefix=API_PREFIX, max_body_size=settings.default_request_size)

    return app


app = create_app()
