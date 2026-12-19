"""Tests for production static SPA serving in backend/main.py (Phase 6B)."""

from __future__ import annotations

from pathlib import Path

import dns.message
import httpx
import pytest

import backend.main as main_module
from backend.dns_engine.upstream import DOH_MEDIA_TYPE, UpstreamDoHClient


def _build_test_app(monkeypatch: pytest.MonkeyPatch, test_settings, dist_dir: Path):
    def upstream_handler(request: httpx.Request) -> httpx.Response:
        resp = dns.message.make_response(dns.message.from_wire(request.content))
        return httpx.Response(200, content=resp.to_wire(), headers={"Content-Type": DOH_MEDIA_TYPE})

    monkeypatch.setattr(main_module, "get_settings", lambda: test_settings)
    monkeypatch.setattr(
        main_module,
        "UpstreamDoHClient",
        lambda s: UpstreamDoHClient(s, transport=httpx.MockTransport(upstream_handler)),
    )
    monkeypatch.setattr(main_module, "get_frontend_dist_dir", lambda: dist_dir)
    return main_module.create_app()


@pytest.fixture
def spa_dist(tmp_path: Path) -> Path:
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP_SECRET", encoding="utf-8")

    dist = tmp_path / "dist"
    assets = dist / "assets"
    assets.mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><div id='root'>SINKMESH_SPA</div>", encoding="utf-8")
    (dist / "robots.txt").write_text("User-agent: *\nDisallow: /api/\n", encoding="utf-8")
    (assets / "app.js").write_text("console.log('sinkmesh');", encoding="utf-8")
    return dist


@pytest.mark.asyncio
async def test_root_and_spa_routes_serve_index_html(monkeypatch, test_settings, spa_dist: Path):
    app = _build_test_app(monkeypatch, test_settings, spa_dist)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            for route in ("/", "/traffic", "/devices", "/policies", "/lab"):
                res = await client.get(route)
                assert res.status_code == 200, route
                assert "text/html" in res.headers["content-type"]
                assert "SINKMESH_SPA" in res.text


@pytest.mark.asyncio
async def test_static_assets_and_root_files_served(monkeypatch, test_settings, spa_dist: Path):
    app = _build_test_app(monkeypatch, test_settings, spa_dist)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            asset_res = await client.get("/assets/app.js")
            assert asset_res.status_code == 200
            assert "console.log('sinkmesh');" in asset_res.text

            robots_res = await client.get("/robots.txt")
            assert robots_res.status_code == 200
            assert "Disallow: /api/" in robots_res.text


@pytest.mark.asyncio
async def test_health_endpoint_still_returns_json(monkeypatch, test_settings, spa_dist: Path):
    app = _build_test_app(monkeypatch, test_settings, spa_dist)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            res = await client.get("/api/v1/health")
            assert res.status_code == 200
            assert res.headers["content-type"].startswith("application/json")
            assert res.json()["service"] == "sinkmesh"


@pytest.mark.asyncio
async def test_unmatched_api_and_doh_paths_return_404_not_spa(monkeypatch, test_settings, spa_dist: Path):
    app = _build_test_app(monkeypatch, test_settings, spa_dist)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            api_res = await client.get("/api/v1/does-not-exist")
            assert api_res.status_code == 404
            assert "SINKMESH_SPA" not in api_res.text
            assert api_res.json()["error"]["code"] == "NOT_FOUND"

            doh_res = await client.get("/doh/unknown-subpath")
            assert doh_res.status_code == 404
            assert "SINKMESH_SPA" not in doh_res.text


@pytest.mark.asyncio
async def test_path_traversal_blocked(monkeypatch, test_settings, spa_dist: Path):
    app = _build_test_app(monkeypatch, test_settings, spa_dist)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client:
            for attempt in ("/..%2fsecret.txt", "/..%5csecret.txt"):
                res = await client.get(attempt)
                assert res.status_code == 404
                assert "TOP_SECRET" not in res.text
