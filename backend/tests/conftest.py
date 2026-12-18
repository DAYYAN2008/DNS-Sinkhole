"""Shared offline fixtures. No test touches the real network."""

from __future__ import annotations

import pytest

from backend.config import Settings


@pytest.fixture
def test_settings() -> Settings:
    # _env_file=None ensures a developer's local .env cannot leak into tests.
    return Settings(
        _env_file=None,
        APP_ENV="test",
        DATABASE_URL="sqlite+aiosqlite:///:memory:",
        UPSTREAM_DOH_URL="https://upstream.example.test/dns-query",
        UPSTREAM_TIMEOUT_SECONDS=0.5,
        MAX_UPSTREAM_RESPONSE_BYTES=16384,
    )
