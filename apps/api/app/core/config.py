"""Application settings, loaded from environment variables prefixed with NETSCOPE_.

See the repository's .env.example for every variable and its default.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

API_ROOT = Path(__file__).resolve().parents[2]  # apps/api
REPO_ROOT = API_ROOT.parents[1]  # repository root

API_VERSION = "1.0.0"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="NETSCOPE_",
        env_file=(REPO_ROOT / ".env", API_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Bind to loopback by default. Exposing the API on other interfaces must be
    # an explicit decision (see docs/security.md).
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)

    cors_origins: list[str] = ["http://localhost:3000", "http://127.0.0.1:3000"]

    # Accepted values of the HTTP Host header (port ignored). Rejecting other
    # hosts defeats DNS-rebinding attacks, in which a web page points its own
    # domain at 127.0.0.1 and then reads this API "same-origin" (audit P2-3).
    allowed_hosts: list[str] = ["127.0.0.1", "localhost"]

    database_url: str = f"sqlite:///{(API_ROOT / 'data' / 'netscope.db').as_posix()}"

    # Explicit path to the netscope-engine binary. When unset, the default CMake
    # build directories under engine/build are searched.
    engine_path: Path | None = None
    engine_probe_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    engine_probe_cache_seconds: float = Field(default=30.0, ge=0, le=3600)

    engine_stop_timeout_seconds: float = Field(default=5.0, gt=0, le=60)

    ws_heartbeat_seconds: float = Field(default=5.0, ge=0.5, le=300)
    ws_max_message_bytes: int = Field(default=64 * 1024, ge=1024, le=1024 * 1024)
    # Concurrent /ws/live connections (audit P3-3).
    ws_max_connections: int = Field(default=16, ge=1, le=1000)
    # Packet summaries forwarded to each browser per second. The full,
    # rate-limited sample is stored and browsable in the packet explorer.
    ws_packets_per_second: int = Field(default=25, ge=0, le=1000)

    # Uploaded capture files (offline analysis). Deleted after analysis.
    uploads_dir: Path = API_ROOT / "data" / "uploads"
    max_upload_bytes: int = Field(default=512 * 1024 * 1024, ge=1024, le=16 * 1024 * 1024 * 1024)

    # Database writer batching (architecture.md §3.5).
    db_flush_seconds: float = Field(default=1.0, gt=0, le=60)
    # Rows (packet summaries + samples) buffered before a write. Live captures
    # also flush every db_flush_seconds; larger batches mainly speed up imports.
    db_flush_rows: int = Field(default=5000, ge=1, le=100_000)

    # How often the retention job runs.
    retention_interval_seconds: float = Field(default=600.0, ge=5, le=86_400)

    @field_validator("cors_origins")
    @classmethod
    def _no_wildcard_origin(cls, value: list[str]) -> list[str]:
        if "*" in value:
            raise ValueError("wildcard CORS origin is not allowed; list explicit origins")
        return value

    @field_validator("allowed_hosts")
    @classmethod
    def _no_wildcard_host(cls, value: list[str]) -> list[str]:
        if not value or any(h == "*" or h.startswith("*") for h in value):
            raise ValueError("allowed_hosts must list explicit host names (wildcards are not allowed)")
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()
