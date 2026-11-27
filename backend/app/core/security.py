"""Filename sanitising, file-type identification and safe download headers."""

from __future__ import annotations

import mimetypes
import re
import unicodedata
from urllib.parse import quote

MAX_FILENAME_BYTES = 200  # leaves room for the ".svault" suffix within common 255-byte FS limits
DEFAULT_FILENAME = "file"

_UNSAFE_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f-\x9f]')
_INVISIBLE_CATEGORIES = {"Cf", "Zl", "Zp", "Co", "Cs"}
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def sanitize_filename(name: str | None, default: str = DEFAULT_FILENAME) -> str:
    """Return a safe file name with no directory components.

    Blocks path traversal (``../../etc/passwd``, ``C:\\Windows\\x``), control characters,
    characters reserved on Windows, reserved device names, and hidden or empty names.
    Keeps the extension when the name has to be shortened.
    """
    if not name:
        return default
    name = unicodedata.normalize("NFC", name)
    # Remove invisible Unicode format characters: bidi overrides/isolates (U+202A–U+202E,
    # U+2066–U+2069), zero-width characters, line/paragraph separators, private-use and
    # surrogates. "‮gnp.exe" would otherwise display as "exe.png" (extension spoofing).
    name = "".join(ch for ch in name if unicodedata.category(ch) not in _INVISIBLE_CATEGORIES)
    # Keep only the final path component, for both separator styles.
    name = re.split(r"[\\/]", name)[-1]
    name = _UNSAFE_CHARS.sub("_", name)
    name = name.strip().strip(".").strip()
    if not name or set(name) <= {"_"}:
        return default
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    if stem.upper() in _WINDOWS_RESERVED or name.upper() in _WINDOWS_RESERVED:
        name = "_" + name
    encoded = name.encode("utf-8")
    if len(encoded) > MAX_FILENAME_BYTES:
        suffix = ("." + ext) if dot and len(ext) <= 16 else ""
        budget = MAX_FILENAME_BYTES - len(suffix.encode("utf-8"))
        trimmed_stem = name[: len(name) - len(suffix)] if suffix else name
        trimmed_stem = trimmed_stem.encode("utf-8")[:budget].decode("utf-8", errors="ignore")
        name = trimmed_stem + suffix
    return name


def file_extension(name: str) -> str:
    stem, dot, ext = name.rpartition(".")
    # A leading-dot name such as ".bashrc" has no extension.
    return f".{ext.lower()}" if dot and stem and ext and len(ext) <= 16 else ""


# (magic bytes, offset, MIME type, description)
_SIGNATURES: list[tuple[bytes, int, str, str]] = [
    (b"%PDF-", 0, "application/pdf", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", 0, "image/png", "PNG image"),
    (b"\xff\xd8\xff", 0, "image/jpeg", "JPEG image"),
    (b"GIF87a", 0, "image/gif", "GIF image"),
    (b"GIF89a", 0, "image/gif", "GIF image"),
    (b"BM", 0, "image/bmp", "Bitmap image"),
    (b"RIFF", 0, "", ""),  # refined below (WEBP / WAV / AVI)
    (b"PK\x03\x04", 0, "application/zip", "ZIP archive / Office document"),
    (b"PK\x05\x06", 0, "application/zip", "ZIP archive (empty)"),
    (b"\x1f\x8b", 0, "application/gzip", "GZIP archive"),
    (b"7z\xbc\xaf\x27\x1c", 0, "application/x-7z-compressed", "7-Zip archive"),
    (b"Rar!\x1a\x07", 0, "application/vnd.rar", "RAR archive"),
    (b"ID3", 0, "audio/mpeg", "MP3 audio"),
    (b"OggS", 0, "audio/ogg", "Ogg media"),
    (b"fLaC", 0, "audio/flac", "FLAC audio"),
    (b"ftyp", 4, "video/mp4", "MP4 / ISO media"),
    (b"\x7fELF", 0, "application/x-executable", "ELF executable"),
    (b"MZ", 0, "application/x-msdownload", "Windows executable"),
    (b"SQLite format 3\x00", 0, "application/vnd.sqlite3", "SQLite database"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "application/x-ole-storage", "Legacy Office document"),
]

_OFFICE_TYPES = {
    ".docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "Word document"),
    ".xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "Excel workbook"),
    ".pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", "PowerPoint presentation"),
}


def detect_file_type(data: bytes, filename: str) -> tuple[str, str]:
    """Identify a file from its magic bytes, falling back to the extension.

    Returns ``(mime_type, human_description)``.
    """
    ext = file_extension(filename)
    for magic, offset, mime, desc in _SIGNATURES:
        if data[offset : offset + len(magic)] == magic:
            if magic == b"RIFF":
                kind = data[8:12]
                if kind == b"WEBP":
                    return "image/webp", "WebP image"
                if kind == b"WAVE":
                    return "audio/wav", "WAV audio"
                if kind == b"AVI ":
                    return "video/x-msvideo", "AVI video"
                continue
            if mime == "application/zip" and ext in _OFFICE_TYPES:
                return _OFFICE_TYPES[ext]
            return mime, desc
    guessed, _ = mimetypes.guess_type(filename or "")
    if guessed:
        return guessed, f"{ext.lstrip('.').upper() or 'Unknown'} file"
    if not data:
        return "application/octet-stream", "Empty file"
    sample = data[:4096]
    try:
        sample.decode("utf-8")
        return "text/plain", "Text file"
    except UnicodeDecodeError:
        # A multibyte character may have been cut off at the 4096-byte boundary.
        try:
            sample[:-3].decode("utf-8")
            return "text/plain", "Text file"
        except UnicodeDecodeError:
            return "application/octet-stream", "Binary data"


def content_disposition(filename: str) -> str:
    """RFC 6266 attachment header with an ASCII fallback and an RFC 5987 UTF-8 name."""
    safe = sanitize_filename(filename)
    ascii_fallback = safe.encode("ascii", "replace").decode("ascii").replace("?", "_").replace('"', "_")
    return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{quote(safe, safe='')}"


def header_safe(value: str) -> str:
    """Percent-encode a value so it can travel in an HTTP header (latin-1 only)."""
    return quote(value, safe=" .-_()[]+,/;=")
