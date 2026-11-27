"""Application errors and the JSON error envelope.

Every error response has the form ``{"error": {"code": "...", "message": "..."}}``.
Stack traces, request bodies and submitted values (keys, passphrases) are never
echoed back to the client.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.crypto.errors import CryptoError

logger = logging.getLogger("securevault")

_HTTP_CODES = {
    400: "BAD_REQUEST",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
    413: "PAYLOAD_TOO_LARGE",
    415: "UNSUPPORTED_MEDIA_TYPE",
    422: "VALIDATION_ERROR",
}


class SecureVaultError(Exception):
    """An expected, client-facing error with a stable code."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        self.code = code
        self.message = message
        self.status_code = status_code
        super().__init__(message)


def error_response(status_code: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"error": {"code": code, "message": message}})


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(SecureVaultError)
    async def _app_error(_: Request, exc: SecureVaultError) -> JSONResponse:
        return error_response(exc.status_code, exc.code, exc.message)

    @app.exception_handler(CryptoError)
    async def _crypto_error(_: Request, exc: CryptoError) -> JSONResponse:
        return error_response(400, exc.code, exc.message)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Build the message from locations and messages only. The 'input' value is
        # dropped on purpose because it could contain a pasted private key or passphrase.
        parts = []
        for err in exc.errors():
            loc = ".".join(str(p) for p in err.get("loc", ()) if p not in ("body", "query", "path"))
            parts.append(f"{loc}: {err.get('msg', 'invalid')}" if loc else str(err.get("msg", "invalid")))
        return error_response(422, "VALIDATION_ERROR", "; ".join(parts) or "Invalid request.")

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = _HTTP_CODES.get(exc.status_code, "HTTP_ERROR")
        message = str(exc.detail) if exc.detail else code
        if exc.status_code == 413:
            message = "The upload is larger than the maximum allowed size for this endpoint."
        return error_response(exc.status_code, code, message)

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception) -> JSONResponse:
        # Log the exception type only, with no traceback locals and no request data.
        logger.error("Unhandled server error: %s", type(exc).__name__, exc_info=False)
        return error_response(500, "INTERNAL_ERROR", "An unexpected server error occurred.")
