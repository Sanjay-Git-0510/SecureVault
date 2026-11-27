from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, SecretStr, field_validator

from .common import UTCDateTime


class KeyGenerateRequest(BaseModel):
    key_size: Literal[2048, 3072, 4096] = 2048
    passphrase: SecretStr | None = Field(
        default=None, description="Optional. Encrypts the private key PEM (PKCS#8, best available encryption)."
    )

    @field_validator("passphrase")
    @classmethod
    def _passphrase_strength(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None or value.get_secret_value() == "":
            return None
        secret = value.get_secret_value()
        if len(secret) < 8:
            raise ValueError("passphrase must be at least 8 characters")
        if len(secret) > 1024:
            raise ValueError("passphrase must be at most 1024 characters")
        return value


class KeyGenerateResponse(BaseModel):
    algorithm: str = "RSA"
    key_size: int
    public_exponent: int
    public_key_pem: str
    private_key_pem: str
    private_key_encrypted: bool
    fingerprint: str
    created_at: UTCDateTime
    warning: str


class KeyValidateResponse(BaseModel):
    valid: bool
    key_type: Literal["public", "private"] | None
    algorithm: str | None = None
    key_size: int | None = None
    public_exponent: int | None = None
    fingerprint: str | None = None
    encrypted: bool = False
    error_code: str | None = None
    message: str
    warnings: list[str] = []
