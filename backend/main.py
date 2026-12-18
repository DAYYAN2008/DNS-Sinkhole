"""SINKMESH FastAPI entrypoint (Phase 1: health endpoint only).

Run on loopback only:
    uvicorn backend.main:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request

from backend.config import get_settings
from backend.dns_engine.upstream import UpstreamDoHClient

SERVICE_NAME = "sinkmesh"
SERVICE_VERSION = "0.1.0"


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    app.state.settings = settings
    app.state.upstream = UpstreamDoHClient(settings)
    try:
        yield
    finally:
        await app.state.upstream.close()


def create_app() -> FastAPI:
    application = FastAPI(title="SINKMESH", version=SERVICE_VERSION, lifespan=lifespan)

    @application.get("/api/v1/health")
    async def health(request: Request) -> dict:
        upstream: UpstreamDoHClient = request.app.state.upstream
        ok, latency_ms, error = await upstream.check_health()
        upstream_status = "ok" if ok else "degraded"
        return {
            "service": SERVICE_NAME,
            "version": SERVICE_VERSION,
            "status": upstream_status,
            "environment": request.app.state.settings.APP_ENV,
            "upstream": {
                "status": upstream_status,
                "latency_ms": latency_ms,
                "error": error,
            },
            "database": {"status": "not_initialized"},
            "cache": {"status": "not_initialized"},
        }

    return application


app = create_app()
