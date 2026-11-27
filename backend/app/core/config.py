"""Application settings.

All values can be overridden with environment variables prefixed ``SECUREVAULT_``
(for example ``SECUREVAULT_MAX_FILE_SIZE=10485760``) or a ``backend/.env`` file.
"""

from __future__ import annotations

import math
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

KIB = 1024
MIB = 1024 * 1024

BACKEND_DIR = Path(__file__).resolve().parents[2]

# Room for the JSON header of a .svault package (filename, Base64 RSA-wrapped key,
# fingerprint, field names, indentation). Even with a 255-character non-ASCII filename
# escaped as \\uXXXX and a 4096-bit key, the header stays far below this.
PACKAGE_HEADER_ALLOWANCE = 64 * KIB

# Room for multipart boundaries, part headers and small text fields
# (pasted key, passphrase) on top of the file payloads.
MULTIPART_OVERHEAD_ALLOWANCE = 64 * KIB


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SECUREVAULT_",
        env_file=BACKEND_DIR / ".env",
        extra="ignore",
    )

    app_name: str = "SecureVault"
    app_version: str = "1.0.0"

    max_file_size: int = Field(default=25 * MIB, gt=0, description="Plaintext upload limit (bytes)")
    max_key_size: int = Field(default=16 * KIB, gt=0, description="PEM key upload limit (bytes)")
    default_request_size: int = Field(
        default=1 * MIB, gt=0, description="Body limit for endpoints that carry no file payload"
    )

    db_url: str = f"sqlite:///{(BACKEND_DIR / 'securevault.db').as_posix()}"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    log_level: str = "INFO"

    @property
    def max_package_size(self) -> int:
        """Largest acceptable .svault upload.

        The ciphertext is Base64-encoded (4 output bytes per 3 input bytes, ~33.4%
        larger), plus a bounded JSON header. A package made from a maximum-size file
        therefore always fits.
        """
        return 4 * math.ceil(self.max_file_size / 3) + PACKAGE_HEADER_ALLOWANCE

    @property
    def max_encrypt_request_size(self) -> int:
        return self.max_file_size + self.max_key_size + MULTIPART_OVERHEAD_ALLOWANCE

    @property
    def max_decrypt_request_size(self) -> int:
        return self.max_package_size + self.max_key_size + MULTIPART_OVERHEAD_ALLOWANCE

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
