"""The FastAPI feature check passes with the pinned version and explains itself when features are missing."""

import pytest

from app.core import compat


def test_pinned_fastapi_has_all_required_features():
    assert compat.missing_fastapi_features() == []
    compat.require_supported_fastapi()  # does not raise


def test_old_fastapi_gives_actionable_error(monkeypatch):
    monkeypatch.setattr(compat, "_accepts", lambda func, name: False)
    with pytest.raises(RuntimeError) as exc:
        compat.require_supported_fastapi()
    message = str(exc.value)
    assert "FastAPI 0.165.0" in message and "max_body_size" in message
    assert r".\.venv\Scripts\Activate.ps1" in message and "pip install -r requirements.txt" in message
