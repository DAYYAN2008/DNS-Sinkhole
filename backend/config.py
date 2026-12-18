"""Typed application configuration (Spec Section 15.3).

All values are loaded from environment variables or a local ``.env`` file.
Defaults are deliberately safe: loopback bind, bounded timeouts and sizes.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # --- Application -------------------------------------------------------
    APP_ENV: Literal["development", "test", "production"] = "development"
    HOST: str = "127.0.0.1"
    PORT: int = Field(default=8000, ge=1, le=65535)

    # --- Persistence (used from Phase 2/3) ----------------------------------
    DATABASE_URL: str = "sqlite+aiosqlite:///./data/sinkmesh.db"

    # --- Upstream DoH --------------------------------------------------------
    UPSTREAM_DOH_URL: str = "https://cloudflare-dns.com/dns-query"
    UPSTREAM_TIMEOUT_SECONDS: float = Field(default=2.5, gt=0, le=30)

    # --- DNS message limits --------------------------------------------------
    MAX_DOH_QUERY_BYTES: int = Field(default=4096, ge=12, le=65535)
    MAX_UPSTREAM_RESPONSE_BYTES: int = Field(default=16384, ge=12, le=65535)
    SINKHOLE_TTL_SECONDS: int = Field(default=60, ge=0, le=86400)

    # --- Cache (Phase 3) -----------------------------------------------------
    CACHE_MAX_ENTRIES: int = Field(default=2000, ge=1)
    CACHE_MIN_TTL_SECONDS: int = Field(default=5, ge=0)
    CACHE_MAX_TTL_SECONDS: int = Field(default=3600, ge=1)

    # --- Rate limiting (later phase) -----------------------------------------
    CLIENT_RATE_LIMIT_RPS: float = Field(default=30, gt=0)
    CLIENT_RATE_LIMIT_BURST: int = Field(default=60, ge=1)

    # --- Anomaly detection (later phase) -------------------------------------
    ANOMALY_WINDOW_SECONDS: int = Field(default=300, ge=1)
    ANOMALY_MIN_EVENTS: int = Field(default=10, ge=1)

    # --- Retention / admin ---------------------------------------------------
    EVENT_RETENTION_DAYS: int = Field(default=7, ge=1)
    ADMIN_TAILSCALE_USERS: str = "admin@example.invalid"
    PUBLIC_BASE_URL: str | None = None
    LOCAL_ADMIN_TOKEN: str | None = None

    @property
    def admin_users(self) -> list[str]:
        """Comma-separated ``ADMIN_TAILSCALE_USERS`` as a clean list."""
        return [u.strip() for u in self.ADMIN_TAILSCALE_USERS.split(",") if u.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings instance.

    Tests can override this either via FastAPI's ``app.dependency_overrides``
    or by calling ``get_settings.cache_clear()`` after changing the environment.
    """
    return Settings()
