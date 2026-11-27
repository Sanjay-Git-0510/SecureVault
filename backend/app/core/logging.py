"""Logging configuration.

Policy: log operation metadata only (operation ID, type, size, duration, status,
error code). Never log file contents, key material, passphrases or request bodies.
"""

from __future__ import annotations

import logging


def configure_logging(level: str = "INFO") -> None:
    logger = logging.getLogger("securevault")
    logger.setLevel(level.upper())
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))
        logger.addHandler(handler)
    logger.propagate = False
