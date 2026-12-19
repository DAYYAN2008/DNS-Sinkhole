"""SINKMESH FastAPI entrypoint (Phase 2: health + DoH route).

Run on loopback only:
    uvicorn backend.main:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import logging
from pathlib import Path
import re

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select, text

from backend.config import get_settings
from backend.api import (
    admin_auth,
    admin_clients,
    admin_policies,
    analytics,
    doh,
    events,
    simulations,
)
from backend.api.errors import APIError, api_error_handler, validation_error_handler
from backend.database.init_db import init_db
from backend.database.models import SystemSetting
from backend.database.session import create_engine_and_sessionmaker
from backend.dns_engine.cache import DNSCache
from backend.dns_engine.cname_inspector import CNAMEInspector
from backend.dns_engine.resolver import DNSResolver
from backend.dns_engine.upstream import UpstreamDoHClient
from backend.intelligence.alerts import AnomalyDetector
from backend.security.policy_engine import PolicyEngine
from backend.security.authentication import ClientAuthService
from backend.security.rate_limiter import RateLimiter

SERVICE_NAME = "sinkmesh"
SERVICE_VERSION = "0.1.0"

_TOKEN_PATH = re.compile(r"/doh/[^/\s?]+/")


class _RedactDoHToken(logging.Filter):
    """Keep client tokens out of access logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(
                _TOKEN_PATH.sub("/doh/<redacted>/", a) if isinstance(a, str) else a for a in record.args
            )
        return True


logging.getLogger("uvicorn.access").addFilter(_RedactDoHToken())


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings().model_copy()
    app.state.settings = settings
    app.state.upstream = UpstreamDoHClient(settings)
    engine, sessionmaker = create_engine_and_sessionmaker(settings.DATABASE_URL)
    app.state.engine = engine
    app.state.sessionmaker = sessionmaker
    app.state.auth = ClientAuthService()
    app.state.storage_degraded = False
    try:
        await init_db(engine)
        policy_engine = PolicyEngine()
        async with sessionmaker() as session:
            await policy_engine.load_active_from_db(session)
            overrides = {
                row.key: row.value
                for row in (await session.execute(select(SystemSetting))).scalars().all()
            }
        if "event_retention_days" in overrides:
            settings.EVENT_RETENTION_DAYS = int(overrides["event_retention_days"])
        if "anomaly_min_events" in overrides:
            settings.ANOMALY_MIN_EVENTS = int(overrides["anomaly_min_events"])
        if "client_rate_limit_rps" in overrides:
            settings.CLIENT_RATE_LIMIT_RPS = float(overrides["client_rate_limit_rps"])
        if "client_rate_limit_burst" in overrides:
            settings.CLIENT_RATE_LIMIT_BURST = int(overrides["client_rate_limit_burst"])

        app.state.rate_limiter = RateLimiter(settings.CLIENT_RATE_LIMIT_RPS, settings.CLIENT_RATE_LIMIT_BURST)
        app.state.policy_engine = policy_engine
        app.state.cache = DNSCache(settings.CACHE_MAX_ENTRIES, settings.CACHE_MIN_TTL_SECONDS,
                                   settings.CACHE_MAX_TTL_SECONDS)
        app.state.anomaly_detector = AnomalyDetector(
            window_seconds=settings.ANOMALY_WINDOW_SECONDS,
            min_events=settings.ANOMALY_MIN_EVENTS,
        )
        app.state.resolver = DNSResolver(
            policy_engine, app.state.cache, app.state.upstream, CNAMEInspector(), sessionmaker,
            settings, lambda degraded: setattr(app.state, "storage_degraded", degraded),
            anomaly_detector=app.state.anomaly_detector,
        )
        yield
    finally:
        await app.state.upstream.close()
        await engine.dispose()


_REPO_ROOT = Path(__file__).resolve().parents[1]


def get_frontend_dist_dir() -> Path:
    """Return path to the compiled frontend SPA bundle directory."""
    return _REPO_ROOT / "frontend" / "dist"


def create_app(frontend_dist_dir: Path | None = None) -> FastAPI:
    application = FastAPI(title="SINKMESH", version=SERVICE_VERSION, lifespan=lifespan)
    application.add_exception_handler(APIError, api_error_handler)
    application.add_exception_handler(RequestValidationError, validation_error_handler)
    application.include_router(doh.router)
    application.include_router(admin_auth.router)
    application.include_router(admin_clients.router)
    application.include_router(admin_policies.router)
    application.include_router(events.router)
    application.include_router(analytics.router)
    application.include_router(simulations.router)

    @application.get("/api/v1/health")
    async def health(request: Request) -> dict:
        upstream: UpstreamDoHClient = request.app.state.upstream
        ok, latency_ms, error = await upstream.check_health()
        upstream_status = "ok" if ok else "degraded"
        try:
            async with request.app.state.sessionmaker() as session:
                await session.execute(text("SELECT 1"))
            db_status = "degraded" if request.app.state.storage_degraded else "ok"
        except Exception:  # noqa: BLE001
            db_status = "degraded"
        overall = "ok" if ok and db_status == "ok" else "degraded"
        return {
            "service": SERVICE_NAME,
            "version": SERVICE_VERSION,
            "status": overall,
            "environment": request.app.state.settings.APP_ENV,
            "upstream": {
                "status": upstream_status,
                "latency_ms": latency_ms,
                "error": error,
            },
            "database": {"status": db_status},
            "cache": {"status": "ok", **request.app.state.cache.stats()},
        }

    dist_root = frontend_dist_dir if frontend_dist_dir is not None else get_frontend_dist_dir()
    dist_dir = dist_root.resolve()
    index_file = dist_dir / "index.html"
    if index_file.is_file():
        assets_dir = dist_dir / "assets"
        application.mount(
            "/assets",
            StaticFiles(directory=str(assets_dir), check_dir=False),
            name="frontend-assets",
        )

        @application.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> Response:
            cleaned = full_path.lstrip("/")
            if (
                cleaned == "api"
                or cleaned.startswith("api/")
                or cleaned == "doh"
                or cleaned.startswith("doh/")
            ):
                if cleaned == "api/v1" or cleaned.startswith("api/v1/"):
                    raise APIError(404, "NOT_FOUND", "Endpoint not found")
                raise HTTPException(status_code=404, detail="Not Found")

            if "\\" in full_path:
                raise HTTPException(status_code=404, detail="Not Found")

            if cleaned:
                try:
                    candidate = (dist_dir / cleaned).resolve()
                except (OSError, ValueError) as exc:
                    raise HTTPException(status_code=404, detail="Not Found") from exc

                if not candidate.is_relative_to(dist_dir):
                    raise HTTPException(status_code=404, detail="Not Found")

                if candidate != dist_dir and candidate.is_file():
                    return FileResponse(candidate)

            return FileResponse(index_file)

    return application


app = create_app()
