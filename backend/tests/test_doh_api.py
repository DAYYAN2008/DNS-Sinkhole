from __future__ import annotations

import base64

import dns.message
import dns.rcode
import httpx
import pytest
import pytest_asyncio
from sqlalchemy import delete, select, text

import backend.main as main_module
from backend.database.models import Client, QueryEvent
from backend.dns_engine.upstream import DOH_MEDIA_TYPE, UpstreamDoHClient
from backend.tests.helpers import make_query

CT = {"Content-Type": DOH_MEDIA_TYPE}


def _ok_handler(request):
    resp = dns.message.make_response(dns.message.from_wire(request.content))
    return httpx.Response(200, content=resp.to_wire(), headers=CT)


@pytest_asyncio.fixture
async def env(monkeypatch, test_settings):
    box = {"handler": _ok_handler}
    monkeypatch.setattr(main_module, "get_settings", lambda: test_settings)
    monkeypatch.setattr(
        main_module, "UpstreamDoHClient",
        lambda s: UpstreamDoHClient(s, transport=httpx.MockTransport(lambda r: box["handler"](r))),
    )
    app = main_module.create_app()
    async with app.router.lifespan_context(app):
        async with app.state.sessionmaker() as s:
            client, token = await app.state.auth.enroll_client(s, "t")
        http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1")
        box.update(app=app, http=http, token=token, client_id=client.id)
        yield box
        await http.aclose()


def _wire(name="www.example.test."):
    return make_query(name).to_wire()


async def _events(env):
    async with env["app"].state.sessionmaker() as s:
        return list((await s.execute(select(QueryEvent).order_by(QueryEvent.id))).scalars())


def _post(env, token=None, body=None, headers=CT):
    return env["http"].post(f"/doh/{token or env['token']}/dns-query",
                            content=_wire() if body is None else body, headers=headers)


def _b64(wire):
    return base64.urlsafe_b64encode(wire).rstrip(b"=").decode()


@pytest.mark.asyncio
async def test_post_roundtrip_persists_event_and_last_seen(env):
    res = await _post(env)
    assert res.status_code == 200
    assert res.headers["content-type"] == DOH_MEDIA_TYPE
    assert res.headers["cache-control"] == "no-store"
    assert dns.message.from_wire(res.content).id == make_query().id
    (ev,) = await _events(env)
    assert (ev.decision, ev.reason_code, ev.rcode) == ("ALLOW", "UPSTREAM_FORWARDED", "NOERROR")
    assert ev.qname.rstrip(".") == "www.example.test" and ev.qtype == "A"
    assert ev.cache_hit is False and ev.upstream_latency_ms is not None and ev.total_latency_ms > 0
    async with env["app"].state.sessionmaker() as s:
        assert (await s.get(Client, env["client_id"])).last_seen_at is not None


@pytest.mark.asyncio
async def test_get_roundtrip(env):
    res = await env["http"].get(f"/doh/{env['token']}/dns-query", params={"dns": _b64(_wire())})
    assert res.status_code == 200 and res.headers["cache-control"] == "no-store"
    assert len(await _events(env)) == 1


@pytest.mark.asyncio
async def test_post_content_type_parameters_accepted(env):
    res = await _post(env, headers={"Content-Type": f"{DOH_MEDIA_TYPE}; charset=binary"})
    assert res.status_code == 200


@pytest.mark.asyncio
async def test_unknown_and_revoked_token_401(env):
    res = await _post(env, token="bogus")
    assert (res.status_code, res.json()) == (401, {"detail": "invalid client"})
    async with env["app"].state.sessionmaker() as s:
        await env["app"].state.auth.revoke_client(s, env["client_id"])
    assert (await _post(env)).status_code == 401
    assert await _events(env) == []


@pytest.mark.asyncio
async def test_wrong_content_type_415(env):
    assert (await _post(env, headers={"Content-Type": "application/json"})).status_code == 415
    assert (await _post(env, headers={})).status_code == 415


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["put", "delete", "patch"])
async def test_wrong_method_405(env, method):
    res = await getattr(env["http"], method)(f"/doh/{env['token']}/dns-query")
    assert res.status_code == 405


@pytest.mark.asyncio
async def test_get_bad_params_400(env):
    base = f"/doh/{env['token']}/dns-query"
    w = _b64(_wire())
    assert (await env["http"].get(base)).status_code == 400
    assert (await env["http"].get(f"{base}?dns={w}&dns={w}")).status_code == 400
    assert (await env["http"].get(f"{base}?dns=!!!")).status_code == 400
    assert (await env["http"].get(f"{base}?dns=")).status_code == 400


@pytest.mark.asyncio
async def test_malformed_and_oversized_post_400(env):
    assert (await _post(env, body=b"\x00\x01garbage")).status_code == 400
    assert (await _post(env, body=b"")).status_code == 400
    assert (await _post(env, body=b"\x00" * 5000)).status_code == 400
    assert await _events(env) == []


@pytest.mark.asyncio
async def test_rate_limited_returns_servfail_and_event(env):
    env["app"].state.rate_limiter.allow = lambda cid: False
    res = await _post(env)
    assert res.status_code == 200 and res.headers["cache-control"] == "no-store"
    assert dns.message.from_wire(res.content).rcode() == dns.rcode.SERVFAIL
    (ev,) = await _events(env)
    assert (ev.decision, ev.reason_code, ev.rcode) == ("RATE_LIMITED", "RATE_LIMITED", "SERVFAIL")


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,code", [
    ("timeout", "UPSTREAM_TIMEOUT"), ("status", "UPSTREAM_FAILURE"), ("invalid", "UPSTREAM_INVALID_RESPONSE"),
])
async def test_upstream_errors_servfail(env, kind, code):
    def handler(request):
        if kind == "timeout":
            raise httpx.ReadTimeout("slow", request=request)
        if kind == "status":
            return httpx.Response(503)
        return httpx.Response(200, content=b"not dns at all!", headers=CT)

    env["handler"] = handler
    res = await _post(env)
    assert res.status_code == 200 and res.headers["cache-control"] == "no-store"
    assert dns.message.from_wire(res.content).rcode() == dns.rcode.SERVFAIL
    (ev,) = await _events(env)
    assert (ev.decision, ev.reason_code, ev.rcode) == ("ERROR", code, "SERVFAIL")


@pytest.mark.asyncio
async def test_db_write_failure_still_answers_and_health_degraded(env):
    async with env["app"].state.engine.begin() as conn:
        await conn.execute(text("DROP TABLE query_events"))
    res = await _post(env)
    assert res.status_code == 200
    assert dns.message.from_wire(res.content).rcode() == dns.rcode.NOERROR
    assert env["app"].state.storage_degraded is True
    health = (await env["http"].get("/api/v1/health")).json()
    assert health["database"]["status"] == "degraded" and health["status"] == "degraded"


@pytest.mark.asyncio
async def test_health_reports_database_ok(env):
    body = (await env["http"].get("/api/v1/health")).json()
    assert body["database"]["status"] == "ok" and body["cache"]["status"] == "not_initialized"