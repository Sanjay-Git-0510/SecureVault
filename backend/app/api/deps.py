"""Shared request helpers: bounded upload reading and key-input resolution."""

from __future__ import annotations

from fastapi import UploadFile

from app.core.errors import SecureVaultError

CHUNK_SIZE = 1024 * 1024  # 1 MiB


def format_limit(limit: int) -> str:
    if limit >= 1024 * 1024:
        return f"{limit / (1024 * 1024):.1f} MiB".replace(".0 MiB", " MiB")
    return f"{limit / 1024:.0f} KiB"


def read_upload_limited(upload: UploadFile, limit: int, *, code: str, label: str) -> bytes:
    """Read an upload in 1 MiB chunks and abort as soon as it exceeds ``limit``.

    This complements the per-route ``max_body_size`` limit, which stops oversized
    request streams while they are still arriving. This function enforces the exact
    per-field limit (for example, 25 MiB for the plaintext itself) and never holds more
    than ``limit`` + one chunk in memory.
    """
    upload.file.seek(0)
    buffer = bytearray()
    while chunk := upload.file.read(CHUNK_SIZE):
        if len(buffer) + len(chunk) > limit:
            raise SecureVaultError(code, f"{label} exceeds the maximum size of {format_limit(limit)}.", 413)
        buffer += chunk
    return bytes(buffer)


def resolve_key_input(
    upload: UploadFile | None, text: str | None, *, limit: int, field_label: str
) -> bytes:
    """Accept a PEM key either as an uploaded file or as pasted text (exactly one)."""
    has_file = upload is not None and bool(upload.filename or upload.size)
    has_text = bool(text and text.strip())
    if has_file and has_text:
        raise SecureVaultError("VALIDATION_ERROR", f"Provide the {field_label} as a file or as text, not both.", 422)
    if has_file:
        assert upload is not None
        return read_upload_limited(upload, limit, code="KEY_TOO_LARGE", label=f"The {field_label}")
    if has_text:
        assert text is not None
        data = text.encode("utf-8")
        if len(data) > limit:
            raise SecureVaultError(
                "KEY_TOO_LARGE", f"The {field_label} exceeds the maximum size of {format_limit(limit)}.", 413
            )
        return data
    raise SecureVaultError("VALIDATION_ERROR", f"The {field_label} is required (upload a PEM file or paste it).", 422)
