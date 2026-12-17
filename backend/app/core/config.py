"""Backend core configuration loaded from environment variables and .env."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Application settings mirroring .env.example."""

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_HOST: str = "127.0.0.1"
    APP_PORT: int = 8000
    LOG_LEVEL: str = "INFO"

    SQLITE_DB_PATH: Path = Path("backend/netpulse_eta.db")

    MODEL_ARTIFACT_DIR: Path = Path("artifacts/models")
    FEATURE_SCHEMA_PATH: Path = Path("ai_core/schemas/feature_schema.json")

    CAPTURE_MODE: Literal["replay", "live"] = "replay"
    DEFAULT_FLOW_WINDOW_SECONDS: int = 15
    LIVE_CAPTURE_INTERFACE: str = ""
    REPLAY_PCAP_PATH: Path = Path("data/sample_pcaps/sample.pcap")

    @field_validator(
        "SQLITE_DB_PATH",
        "MODEL_ARTIFACT_DIR",
        "FEATURE_SCHEMA_PATH",
        "REPLAY_PCAP_PATH",
        mode="after",
    )
    @classmethod
    def _resolve_relative_path(cls, value: Path) -> Path:
        """Resolve relative paths against the repository root."""
        if not value.is_absolute():
            return (PROJECT_ROOT / value).resolve()
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
