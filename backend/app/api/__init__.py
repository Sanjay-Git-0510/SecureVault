"""HTTP routers.

The compatibility check runs before any router module is imported, because the routers use
FastAPI features (per-route ``max_body_size``) that crash at import time on older FastAPI versions.
"""

from app.core.compat import require_supported_fastapi

require_supported_fastapi()
