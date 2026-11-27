from __future__ import annotations

from pydantic import BaseModel


class Limits(BaseModel):
    max_file_size: int
    max_package_size: int
    max_key_size: int


class Algorithms(BaseModel):
    symmetric: str
    key_wrap: str
    min_rsa_bits: int
    generation_sizes: list[int]


class HealthResponse(BaseModel):
    status: str
    app: str
    version: str
    crypto_backend: str
    database: str
    limits: Limits
    algorithms: Algorithms
