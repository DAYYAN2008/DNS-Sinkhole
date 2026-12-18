"""Tests for typed settings and the minimal FastAPI health endpoint."""

from __future__ import annotations

import dns.message
import httpx
import pytest

import backend.main as main_module
from backend.config import Settings, get_settings
from backend.dns_engine.upstream import DOH_MEDIA_TYPE, UpstreamDoHClient

ENV_KEYS = [
    "APP_ENV", "HOST", "PORT", "DATABASE_URL", "UPSTREAM_DOH_URL", "UPSTREAM_TIMEOUT_SECONDS",
    "MAX_DOH_QUERY_BYTES", "MAX_UPSTREAM_RESPONSE_BYTES", "SINKHOLE_TTL_SECONDS",
    "CACHE_MAX_ENTRIES", "CACHE_MIN_TTL_SECONDS", "CACHE_MAX_TTL_SECONDS",
    "CLIENT_RATE_LIMIT_RPS", "CLIENT_RATE_LIMIT_BURST", "ANOMALY_WINDOW_SECONDS",
    "ANOMALY_MIN_EVENTS", "EVENT_RETENTION_DAYS", "ADMIN_TAILSCALE_USERS",
    "PUBLIC_BASE_URL", "LOCAL_ADMIN_TOKEN",
]


@pytest.fixture
def clean_env(monkeypatch):
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    get_settings.cache_clear()
    yield monkeypatch
    get_settings.cache_clear()


def test_safe_defaults(clean_env):
    s = Settings(_env_file=None)
    assert s.HOST == "127.0.0.1"
    assert s.PORT == 8000
    assert s.UPSTREAM_DOH_URL == "https://cloudflare-dns.com/dns-query"
    assert s.UPSTREAM_TIMEOUT_SECONDS == 2.5
    assert s.MAX_DOH_QUERY_BYTES == 4096
    assert s.MAX_UPSTREAM_RESPONSE_BYTES == 16384
    assert s.SINKHOLE_TTL_SECONDS == 60
    assert s.DATABASE_URL == "sqlite+aiosqlite:///./data/sinkmesh.db"
    assert s.CACHE_MAX_ENTRIES == 2000
    assert s.admin_users == ["admin@example.invalid"]


def test_env_example_matches_settings():
    from pathlib import Path

    example = Path(__file__).resolve().parents[2] / ".env.example"
    keys = {
        line.split("=", 1)[0].strip()
        for line in example.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert keys == set(Settings.model_fields)
    assert keys == set(ENV_KEYS)


def test_environment_override_and_extra_ignored(clean_env):
    clean_env.setenv("UPSTREAM_TIMEOUT_SECONDS", "1.25")
    clean_env.setenv("PORT", "9000")
    clean_env.setenv("SOME_UNRELATED_VAR", "x")
    s = get_settings()
    assert s.UPSTREAM_TIMEOUT_SECONDS == 1.25
    assert s.PORT == 9000
    assert get_settings() is s  # cached


def test_invalid_values_rejected(clean_env):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Settings(_env_file=None, UPSTREAM_TIMEOUT_SECONDS=0)
    with pytest.raises(ValidationError):
        Settings(_env_file=None, PORT=70000)


def _patch_app(monkeypatch, settings, handler):
    monkeypatch.setattr(main_module, "get_settings", lambda: settings)
    monkeypatch.setattr(
        main_module,
        "UpstreamDoHClient",
        lambda s: UpstreamDoHClient(s, transport=httpx.MockTransport(handler)),
    )
    return main_module.create_app()


async def _get_health(app):
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            res = await client.get("/api/v1/health")
        upstream = app.state.upstream
        assert upstream.is_closed is False
    assert upstream.is_closed  # lifespan shutdown closed the client
    return res


@pytest.mark.asyncio
async def test_health_ok(monkeypatch, test_settings):
    def handler(request):
        response = dns.message.make_response(dns.message.from_wire(request.content))
        return httpx.Response(200, content=response.to_wire(), headers={"Content-Type": DOH_MEDIA_TYPE})

    app = _patch_app(monkeypatch, test_settings, handler)
    res = await _get_health(app)
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["upstream"]["status"] == "ok"
    assert body["upstream"]["latency_ms"] >= 0
    assert body["database"]["status"] == "ok"
    assert body["cache"]["status"] == "ok" and body["cache"]["entries"] == 0


@pytest.mark.asyncio
async def test_health_degraded(monkeypatch, test_settings):
    def handler(request):
        return httpx.Response(503)

    app = _patch_app(monkeypatch, test_settings, handler)
    res = await _get_health(app)
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "degraded"
    assert body["upstream"]["status"] == "degraded"
    assert body["upstream"]["latency_ms"] is None
    assert body["upstream"]["error"].startswith("UPSTREAM_FAILURE")
