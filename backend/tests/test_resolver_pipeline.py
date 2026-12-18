from __future__ import annotations

import dns.message
import dns.rcode
import dns.rrset
import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select

import backend.main as main_module
from backend.database.models import QueryEvent
from backend.dns_engine.upstream import DOH_MEDIA_TYPE, UpstreamDoHClient
from backend.security.demo_seed import seed_default_policy
from backend.security.policy_engine import CompiledRule as R, PolicySnapshot
from backend.tests.helpers import make_query

CT = {"Content-Type": DOH_MEDIA_TYPE}


@pytest_asyncio.fixture
async def env(monkeypatch, test_settings):
    box = {"calls": 0, "cname": None}

    def handler(request):
        box["calls"] += 1
        q = dns.message.from_wire(request.content)
        r = dns.message.make_response(q)
        name = q.question[0].name
        if box["cname"]:
            r.answer.append(dns.rrset.from_text(name, 120, "IN", "CNAME", box["cname"]))
            name = box["cname"]
        r.answer.append(dns.rrset.from_text(name, 120, "IN", "A", "192.0.2.10"))
        return httpx.Response(200, content=r.to_wire(), headers=CT)

    monkeypatch.setattr(main_module, "get_settings", lambda: test_settings)
    monkeypatch.setattr(main_module, "UpstreamDoHClient",
                        lambda s: UpstreamDoHClient(s, transport=httpx.MockTransport(handler)))
    app = main_module.create_app()
    async with app.router.lifespan_context(app):
        async with app.state.sessionmaker() as s:
            client, token = await app.state.auth.enroll_client(s, "t")
            await seed_default_policy(s)
        http = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1")
        box.update(app=app, http=http, token=token, client_id=client.id)
        yield box
        await http.aclose()


def block(env, *domains):
    env["app"].state.policy_engine.swap_snapshot(PolicySnapshot(1, 1, tuple(
        R.compile(f"r{i}", d, "suffix", "block", category="ads") for i, d in enumerate(domains))))


async def ask(env, name="www.example.test."):
    res = await env["http"].post(f"/doh/{env['token']}/dns-query", content=make_query(name).to_wire(), headers=CT)
    assert res.status_code == 200
    return dns.message.from_wire(res.content)


async def events(env):
    async with env["app"].state.sessionmaker() as s:
        return list((await s.execute(select(QueryEvent).order_by(QueryEvent.id))).scalars())


def a_records(msg):
    return [str(r) for rrset in msg.answer for r in rrset if rrset.rdtype == 1]


@pytest.mark.asyncio
async def test_allowed_then_cached(env):
    first = await ask(env)
    second = await ask(env)
    assert env["calls"] == 1
    assert a_records(first) == a_records(second) == ["192.0.2.10"]
    e1, e2 = await events(env)
    assert (e1.cache_hit, e2.cache_hit) == (False, True)
    assert e2.decision == "ALLOW" and e2.reason_code == "DEFAULT_ALLOW" and e2.upstream_latency_ms is None


@pytest.mark.asyncio
async def test_policy_before_cache(env):
    await ask(env)
    block(env, "example.test.")
    msg = await ask(env)
    assert a_records(msg) == ["0.0.0.0"] and env["calls"] == 1
    ev = (await events(env))[-1]
    assert (ev.decision, ev.reason_code, ev.cache_hit, ev.policy_version_id) == ("BLOCK", "MATCHED_BLOCK_RULE", False, 1)
    assert ev.matched_rule_id == "r0"


@pytest.mark.asyncio
async def test_cname_checked_on_cached_response(env):
    env["cname"] = "cdn.tracker.test."
    assert a_records(await ask(env)) == ["192.0.2.10"]
    block(env, "tracker.test.")
    msg = await ask(env)
    assert a_records(msg) == ["0.0.0.0"] and msg.answer[0].name == make_query().question[0].name
    assert env["calls"] == 1
    ev = (await events(env))[-1]
    assert (ev.decision, ev.reason_code, ev.cache_hit, ev.matched_rule_id) == ("BLOCK", "CNAME_TARGET_BLOCKED", True, "r0")


@pytest.mark.asyncio
async def test_fresh_blocked_cname_not_cached(env):
    env["cname"] = "cdn.tracker.test."
    block(env, "tracker.test.")
    assert a_records(await ask(env)) == ["0.0.0.0"]
    assert env["app"].state.cache.stats()["entries"] == 0


@pytest.mark.asyncio
async def test_cname_cycle_servfail(env):
    env["cname"] = "www.example.test."
    msg = await ask(env)
    assert msg.rcode() == dns.rcode.SERVFAIL
    ev = (await events(env))[-1]
    assert (ev.decision, ev.reason_code) == ("ERROR", "CNAME_CHAIN_INVALID")


@pytest.mark.asyncio
async def test_direct_block_skips_upstream(env):
    block(env, "example.test.")
    assert a_records(await ask(env)) == ["0.0.0.0"] and env["calls"] == 0


@pytest.mark.asyncio
async def test_health_reports_cache_stats(env):
    await ask(env)
    await ask(env)
    cache = (await env["http"].get("/api/v1/health")).json()["cache"]
    assert cache["status"] == "ok" and cache["entries"] == 1
    assert cache["hits"] == 1 and cache["misses"] == 1 and cache["hit_ratio"] == 0.5
