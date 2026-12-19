"""Phase 7 end-to-end offline acceptance tests and benchmark CLI verification."""

from __future__ import annotations

from datetime import timedelta
import json
from pathlib import Path

import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import httpx
import pytest
import pytest_asyncio

from backend.config import get_settings
from backend.database.init_db import init_db
from backend.database.models import PolicyRule, PolicyVersion, utc_now
from backend.database.session import create_engine_and_sessionmaker
from backend.dns_engine.upstream import DOH_MEDIA_TYPE, UpstreamDoHClient
from backend.main import create_app
from backend.security.demo_seed import seed_default_policy
from backend.simulation.traffic_generator import SyntheticTrafficGenerator
from scripts import benchmark
from sqlalchemy import select


def _extract_answers(wire: bytes, rdtype_text: str) -> list[str]:
    msg = dns.message.from_wire(wire)
    target = dns.rdatatype.from_text(rdtype_text)
    out: list[str] = []
    for rrset in msg.answer:
        if rrset.rdtype == target:
            out.extend(rdata.to_text() for rdata in rrset)
    return out


async def _doh_post(client: httpx.AsyncClient, url: str, qname: str, qtype: str = "A") -> httpx.Response:
    wire = dns.message.make_query(qname, dns.rdatatype.from_text(qtype)).to_wire()
    return await client.post(
        url,
        content=wire,
        headers={"Content-Type": DOH_MEDIA_TYPE, "Accept": DOH_MEDIA_TYPE},
    )


@pytest_asyncio.fixture
async def acceptance_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    monkeypatch.setenv("ADMIN_TAILSCALE_USERS", "admin@example.com")
    monkeypatch.setenv("LOCAL_ADMIN_TOKEN", "phase7-local-admin-secret")
    monkeypatch.setenv("PUBLIC_BASE_URL", "http://sinkmesh.test")
    monkeypatch.setenv("UPSTREAM_DOH_URL", "https://upstream.example.test/dns-query")
    monkeypatch.setenv("CLIENT_RATE_LIMIT_RPS", "500")
    monkeypatch.setenv("CLIENT_RATE_LIMIT_BURST", "500")
    get_settings.cache_clear()

    upstream_queries: list[tuple[str, str]] = []

    def _mock_upstream_handler(request: httpx.Request) -> httpx.Response:
        req = dns.message.from_wire(request.content)
        resp = dns.message.make_response(req)
        q = req.question[0]
        qname = q.name.to_text().lower()
        qtype_text = dns.rdatatype.to_text(q.rdtype)
        upstream_queries.append((qname, qtype_text))

        if qname.endswith(".sim.anomaly.lab.test."):
            resp.set_rcode(dns.rcode.NXDOMAIN)
        elif q.rdtype == dns.rdatatype.A:
            resp.answer.append(
                dns.rrset.from_text(q.name, 300, dns.rdataclass.IN, dns.rdatatype.A, "93.184.216.34")
            )
        elif q.rdtype == dns.rdatatype.AAAA:
            resp.answer.append(
                dns.rrset.from_text(
                    q.name, 300, dns.rdataclass.IN, dns.rdatatype.AAAA, "2606:2800:220:1:248:1893:25c8:1946"
                )
            )
        elif q.rdtype == dns.rdatatype.TXT:
            resp.answer.append(
                dns.rrset.from_text(q.name, 300, dns.rdataclass.IN, dns.rdatatype.TXT, '"v=sinkmesh-test"')
            )
        return httpx.Response(
            200,
            content=resp.to_wire(),
            headers={"Content-Type": DOH_MEDIA_TYPE},
        )

    app = create_app()
    async with app.router.lifespan_context(app):
        async with app.state.sessionmaker() as session:
            await seed_default_policy(session)
            await app.state.policy_engine.load_active_from_db(session)

        await app.state.upstream.close()
        mock_upstream = UpstreamDoHClient(
            app.state.settings,
            transport=httpx.MockTransport(_mock_upstream_handler),
        )
        app.state.upstream = mock_upstream
        app.state.resolver.upstream = mock_upstream

        asgi_transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=asgi_transport, base_url="http://sinkmesh.test") as client:
            yield app, client, upstream_queries

    get_settings.cache_clear()


@pytest.mark.asyncio
async def test_full_demo_acceptance_workflow(acceptance_env) -> None:
    _, client, upstream_queries = acceptance_env
    admin_headers = {"Authorization": "Bearer phase7-local-admin-secret"}

    # 1. Health check returns ok across database, cache, and upstream
    health_resp = await client.get("/api/v1/health")
    assert health_resp.status_code == 200
    health = health_resp.json()
    assert health["status"] == "ok"
    assert health["database"]["status"] == "ok"
    assert health["cache"]["status"] == "ok"
    assert health["upstream"]["status"] == "ok"

    # 2. Enroll Client-A and Client-B via POST /api/v1/clients
    ca_resp = await client.post("/api/v1/clients", json={"name": "Client-A"}, headers=admin_headers)
    cb_resp = await client.post("/api/v1/clients", json={"name": "Client-B"}, headers=admin_headers)
    assert ca_resp.status_code == 201
    assert cb_resp.status_code == 201
    client_a = ca_resp.json()
    client_b = cb_resp.json()
    doh_a = client_a["doh_url"]
    doh_b = client_b["doh_url"]

    # 3. Client-A resolves example.com. A -> ALLOW; second lookup hits cache (upstream called once)
    upstream_before = len(upstream_queries)
    r1 = await _doh_post(client, doh_a, "example.com.", "A")
    r2 = await _doh_post(client, doh_a, "example.com.", "A")
    assert r1.status_code == 200 and _extract_answers(r1.content, "A") == ["93.184.216.34"]
    assert r2.status_code == 200 and _extract_answers(r2.content, "A") == ["93.184.216.34"]
    assert len(upstream_queries) - upstream_before == 1

    ev_a = (await client.get(f"/api/v1/events?client_id={client_a['id']}", headers=admin_headers)).json()["items"]
    assert len(ev_a) == 2
    chronological_a = list(reversed(ev_a))
    assert chronological_a[0]["client_name"] == "Client-A"
    assert chronological_a[0]["decision"] == "ALLOW"
    assert chronological_a[0]["cache_hit"] is False
    assert chronological_a[1]["decision"] == "ALLOW"
    assert chronological_a[1]["cache_hit"] is True

    # 4. Client-B queries ads.lab.test. (A -> 0.0.0.0, AAAA -> ::) -> BLOCK events attributed to Client-B
    rb_a = await _doh_post(client, doh_b, "ads.lab.test.", "A")
    rb_aaaa = await _doh_post(client, doh_b, "ads.lab.test.", "AAAA")
    assert rb_a.status_code == 200 and _extract_answers(rb_a.content, "A") == ["0.0.0.0"]
    assert rb_aaaa.status_code == 200 and _extract_answers(rb_aaaa.content, "AAAA") == ["::"]

    ev_b = (await client.get(f"/api/v1/events?client_id={client_b['id']}", headers=admin_headers)).json()["items"]
    assert len(ev_b) == 2
    assert all(item["decision"] == "BLOCK" and item["client_name"] == "Client-B" for item in ev_b)

    # 5. Run dns-anomaly traffic via SyntheticTrafficGenerator as Client-B -> HIGH alert, status unchanged
    generator = SyntheticTrafficGenerator(
        endpoint=doh_b,
        profile="dns-anomaly",
        qps=5000.0,
        seed=42,
        client=client,
    )
    sim_summary = await generator.run()
    assert sim_summary.failed == 0
    assert sim_summary.sent >= 15

    alerts_resp = await client.get(f"/api/v1/alerts?client_id={client_b['id']}", headers=admin_headers)
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()["items"]
    assert any(a["severity"] == "HIGH" and a["status"] == "open" for a in alerts)

    clients_list = (await client.get("/api/v1/clients", headers=admin_headers)).json()["items"]
    cb_state = next(c for c in clients_list if c["id"] == client_b["id"])
    assert cb_state["status"] == "active"
    assert cb_state["profile"] == "balanced"

    # 6. Candidate draft policy blocking example.com. + historical replay -> newly_blocked > 0 while live ALLOW
    draft_resp = await client.post(
        "/api/v1/policies/versions",
        headers=admin_headers,
        json={
            "description": "Candidate block for example.com.",
            "rules": [
                {"domain": "ads.lab.test.", "match_type": "suffix", "action": "block", "category": "ads"},
                {"domain": "tracker.lab.test.", "match_type": "suffix", "action": "block", "category": "tracker"},
                {"domain": "example.com.", "match_type": "exact", "action": "block", "category": "custom"},
            ],
        },
    )
    assert draft_resp.status_code == 201
    draft = draft_resp.json()
    assert draft["is_active"] is False

    now = utc_now()
    replay_resp = await client.post(
        "/api/v1/simulations/replay",
        headers=admin_headers,
        json={
            "since": (now - timedelta(hours=1)).isoformat(),
            "until": (now + timedelta(hours=1)).isoformat(),
            "candidate_policy_version": draft["id"],
        },
    )
    assert replay_resp.status_code == 200
    replay = replay_resp.json()
    assert replay["newly_blocked"] >= 2
    assert any(d["qname"] == "example.com." and d["change_type"] == "ALLOW->BLOCK" for d in replay["top_changed_domains"])

    still_allowed = await _doh_post(client, doh_a, "example.com.", "A")
    assert still_allowed.status_code == 200
    assert _extract_answers(still_allowed.content, "A") == ["93.184.216.34"]

    # 7. Activate candidate policy -> next Client-A lookup for example.com. is sinkholed before cache
    act_resp = await client.post(f"/api/v1/policies/versions/{draft['id']}/activate", headers=admin_headers)
    assert act_resp.status_code == 200
    assert act_resp.json()["is_active"] is True

    sinkholed = await _doh_post(client, doh_a, "example.com.", "A")
    assert sinkholed.status_code == 200
    assert _extract_answers(sinkholed.content, "A") == ["0.0.0.0"]

    # 8. Revoke Client-B -> Client-B DoH returns HTTP 401 while Client-A continues working
    rev_resp = await client.delete(f"/api/v1/clients/{client_b['id']}", headers=admin_headers)
    assert rev_resp.status_code == 200
    assert rev_resp.json()["status"] == "revoked"

    revoked_doh = await _doh_post(client, doh_b, "allowed.lab.test.", "A")
    assert revoked_doh.status_code == 401

    active_doh = await _doh_post(client, doh_a, "allowed.lab.test.", "A")
    assert active_doh.status_code == 200
    assert _extract_answers(active_doh.content, "A") == ["93.184.216.34"]


@pytest.mark.asyncio
async def test_benchmark_script_offline_and_redacts_client_token(
    acceptance_env,
    tmp_path: Path,
) -> None:
    _, client, _ = acceptance_env
    admin_headers = {"Authorization": "Bearer phase7-local-admin-secret"}
    enrolled = (
        await client.post("/api/v1/clients", json={"name": "Bench-Client"}, headers=admin_headers)
    ).json()
    raw_token = enrolled["token"]
    doh_url = enrolled["doh_url"]

    report = await benchmark.run_benchmark(
        doh_url,
        count=5,
        allowed_domain="example.com",
        blocked_domain="ads.lab.test",
        base_url="http://sinkmesh.test",
        admin_token="phase7-local-admin-secret",
        client=client,
    )
    assert [c.sent for c in report.classes] == [5, 5, 5]
    assert all(c.failed == 0 and c.succeeded == 5 for c in report.classes)
    assert report.cache_telemetry is not None
    # 1 warmup miss + 5 cached hits + 5 fresh misses => 5 hits / 11 cache lookups
    assert report.cache_telemetry["delta_hits"] == 5
    assert report.cache_telemetry["delta_misses"] == 6
    assert report.cache_telemetry["cache_hit_ratio"] == round(5 / 11, 4)

    markdown = benchmark.format_markdown_report(report)
    json_path = tmp_path / "bench.json"
    json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

    assert raw_token not in markdown
    assert raw_token not in json_path.read_text(encoding="utf-8")
    assert "/doh/<redacted>/dns-query" in markdown


@pytest.mark.asyncio
async def test_seed_demo_data_is_idempotent() -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            v1 = await seed_default_policy(session)
            v2 = await seed_default_policy(session)
            assert v1.id == v2.id
            assert v1.version_number == 1
            assert v1.is_active is True

            versions = (await session.execute(select(PolicyVersion))).scalars().all()
            rules = (await session.execute(select(PolicyRule))).scalars().all()
            assert len(versions) == 1
            assert {r.domain for r in rules} == {"ads.lab.test.", "tracker.lab.test."}
    finally:
        await engine.dispose()
