"""Unit tests for backend core Settings and structured logging."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from backend.app.core.config import Settings
from backend.app.core.logging import get_logger, setup_logging


def test_settings_defaults_without_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Settings initializes with safe defaults when .env is absent."""
    monkeypatch.delenv("CAPTURE_MODE", raising=False)
    monkeypatch.delenv("APP_PORT", raising=False)

    settings = Settings(_env_file=None)
    assert settings.APP_HOST == "127.0.0.1"
    assert settings.APP_PORT == 8000
    assert settings.LOG_LEVEL == "INFO"
    assert settings.CAPTURE_MODE == "replay"
    assert settings.DEFAULT_FLOW_WINDOW_SECONDS == 15
    assert settings.SQLITE_DB_PATH.is_absolute()
    assert settings.FEATURE_SCHEMA_PATH.is_absolute()
    assert settings.MODEL_ARTIFACT_DIR.is_absolute()


def test_settings_invalid_capture_mode_raises() -> None:
    """Verify invalid CAPTURE_MODE triggers Pydantic ValidationError."""
    with pytest.raises(ValidationError):
        Settings(_env_file=None, CAPTURE_MODE="promiscuous")  # type: ignore[arg-type]


def test_setup_logging_no_duplicate_handlers() -> None:
    """Verify repeated setup_logging calls do not duplicate stream handlers."""
    import logging

    logging.getLogger("netpulse").handlers.clear()
    logger1 = setup_logging("INFO")
    initial_count = len(logger1.handlers)
    assert initial_count == 1

    logger2 = setup_logging("DEBUG")
    assert logger2 is logger1
    assert len(logger2.handlers) == 1

    child = get_logger("tests.sample")
    assert child.name == "netpulse.tests.sample"
