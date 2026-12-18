"""Phase 5 tests: synthetic traffic profiles, DoH traffic generator, and CLI scripts."""

from __future__ import annotations

import base64

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import httpx
import pytest
from sqlalchemy import select

from backend.config import get_settings
from backend.database.models import AnomalyAlert, Client, QueryEvent
from backend.intelligence import SEVERITY_HIGH
from backend.main import create_app, lifespan
from backend.security.policy_engine import PolicyEngine, PolicyRuleSpec
from backend.simulation.profiles import VALID_PROFILES, generate_query_plan
from backend.simulation.traffic_generator import SyntheticTrafficGenerator
from scripts import doh_client, smoke_test


def _decode_rfc8484_request(request: httpx.Request) -> dns.message.Message:
    if request.method == "POST":
        return dns.message.from_wire(request.content)
    b64 = request.url.params["dns"]
    padded = b64 + "=" * (-len(b64) % 4)
    return dns.message.from_wire(base64.urlsafe_b64decode(padded))


@pytest.mark.parametrize("profile", VALID_PROFILES)
def test_query_plan_generation_is_deterministic_per_seed(profile: str) -> None:
    plan_a = generate_query_plan(profile, seed=12345)
    plan_b = generate_query_plan(profile, seed=12345)
    assert plan_a == plan_b
    assert len(plan_a) >= 15
    assert all(item.qname.endswith(".test.") for item in plan_a)

    if profile == "dns-anomaly":
        qnames = {item.qname for item in plan_a}
        assert len(qnames) == len(plan_a) >= 15
        for item in plan_a:
            assert item.qname.endswith(".sim.anomaly.lab.test.")
            leftmost = item.qname.split(".", 1)[0]
            assert 24 <= len(leftmost) <= 40


def test_query_plan_rejects_invalid_profile_or_count() -> None:
    with pytest.raises(ValueError, match="Unknown traffic profile"):
        generate_query_plan("nonexistent")
    with pytest.raises(ValueError, match="count"):
        generate_query_plan("normal", count=0)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["POST", "GET"])
async def test_traffic_generator_post_and_get_over_mock_transport(method: str) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        query = _decode_rfc8484_request(request)
        reply = dns.message.make_response(query)
        q_rr = query.question[0]
        if q_rr.rdtype == dns.rdatatype.AAAA:
            reply.answer.append(dns.rrset.from_text(q_rr.name, 60, "IN", "AAAA", "::"))
        else:
            reply.answer.append(dns.rrset.from_text(q_rr.name, 60, "IN", "A", "0.0.0.0"))
        return httpx.Response(
            200,
            content=reply.to_wire(),
            headers={"content-type": "application/dns-message"},
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as http:
        gen = SyntheticTrafficGenerator(
            endpoint="https://doh.example.test/doh/tok/dns-query",
            profile="tracker",
            count=6,
            qps=10_000.0,
            seed=7,
            method=method,
            client=http,
        )
        summary = await gen.run()

    assert summary.profile == "tracker"
    assert summary.sent == 6
    assert summary.succeeded == 6
    assert summary.failed == 0
    assert summary.sinkholed_count == 6
    assert summary.rcodes == {"NOERROR": 6}
    assert len(summary.latencies_ms) == 6
    assert summary.median_ms >= 0.0
    assert summary.p95_ms >= summary.median_ms


@pytest.mark.asyncio
async def test_traffic_generator_counts_http_failures_cleanly() -> None:
    transport = httpx.MockTransport(lambda req: httpx.Response(503, content=b"unavailable"))
    async with httpx.AsyncClient(transport=transport) as http:
        gen = SyntheticTrafficGenerator(
            endpoint="https://doh.example.test/doh/tok/dns-query",
            profile="burst",
            count=4,
            qps=10_000.0,
            client=http,
        )
        summary = await gen.run()

    assert summary.sent == 4
    assert summary.succeeded == 0
    assert summary.failed == 4
    assert summary.sinkholed_count == 0


@pytest.mark.asyncio
async def test_traffic_generator_tracker_profile_end_to_end_doh_sinkholes_and_persists(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    monkeypatch.setenv("CLIENT_RATE_LIMIT_RPS", "500")
    monkeypatch.setenv("CLIENT_RATE_LIMIT_BURST", "500")
    get_settings.cache_clear()

    test_app = create_app()
    try:
        async with lifespan(test_app):
            pe: PolicyEngine = test_app.state.policy_engine
            async with test_app.state.sessionmaker() as session:
                client_row, token = await test_app.state.auth.enroll_client(
                    session, name="sim-tracker-client"
                )
                client_id = client_row.id
                # Ensure ads.lab.test. and tracker.lab.test. suffix block rules are active
                ver = await pe.create_policy_version(
                    session,
                    "seed tracker sinkhole rules",
                    rules=[
                        PolicyRuleSpec(domain="ads.lab.test.", match_type="suffix", action="block", category="ads"),
                        PolicyRuleSpec(domain="tracker.lab.test.", match_type="suffix", action="block", category="tracker"),
                    ],
                )
                await pe.activate_policy_version(session, ver.id)

            transport = httpx.ASGITransport(app=test_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sinkmesh.test") as http:
                gen = SyntheticTrafficGenerator(
                    endpoint=f"http://sinkmesh.test/doh/{token}/dns-query",
                    profile="tracker",
                    count=8,
                    qps=5_000.0,
                    seed=99,
                    method="POST",
                    client=http,
                )
                summary = await gen.run()

            assert summary.succeeded == 8
            assert summary.sinkholed_count == 8

            async with test_app.state.sessionmaker() as session:
                events = (
                    await session.execute(
                        select(QueryEvent).where(QueryEvent.client_id == client_id)
                    )
                ).scalars().all()
                assert len(events) == 8
                assert all(ev.decision == "BLOCK" for ev in events)
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_traffic_generator_dns_anomaly_profile_triggers_high_alert_over_doh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    monkeypatch.setenv("ANOMALY_WINDOW_SECONDS", "300")
    monkeypatch.setenv("ANOMALY_MIN_EVENTS", "10")
    monkeypatch.setenv("CLIENT_RATE_LIMIT_RPS", "500")
    monkeypatch.setenv("CLIENT_RATE_LIMIT_BURST", "500")
    get_settings.cache_clear()

    test_app = create_app()
    try:
        async with lifespan(test_app):
            async def _mock_forward(raw_wire: bytes):
                query = dns.message.from_wire(raw_wire)
                reply = dns.message.make_response(query)
                qname_text = query.question[0].name.to_text().lower()
                if qname_text.endswith(".anomaly.lab.test."):
                    reply.set_rcode(dns.rcode.NXDOMAIN)
                else:
                    reply.answer.append(
                        dns.rrset.from_text(query.question[0].name, 60, "IN", "A", "198.51.100.10")
                    )
                return reply, reply.to_wire(), 0.9

            monkeypatch.setattr(test_app.state.upstream, "forward", _mock_forward)

            async with test_app.state.sessionmaker() as session:
                client_row, token = await test_app.state.auth.enroll_client(
                    session, name="sim-anomaly-client"
                )
                client_id = client_row.id

            transport = httpx.ASGITransport(app=test_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sinkmesh.test") as http:
                gen = SyntheticTrafficGenerator(
                    endpoint=f"http://sinkmesh.test/doh/{token}/dns-query",
                    profile="dns-anomaly",
                    count=16,
                    qps=5_000.0,
                    seed=2026,
                    method="GET",
                    client=http,
                )
                summary = await gen.run()

            assert summary.succeeded == 16
            assert summary.rcodes == {"NXDOMAIN": 16}

            async with test_app.state.sessionmaker() as session:
                alerts = (
                    await session.execute(
                        select(AnomalyAlert).where(AnomalyAlert.client_id == client_id)
                    )
                ).scalars().all()
                assert len(alerts) == 1
                assert alerts[0].severity == SEVERITY_HIGH
                assert alerts[0].score >= 75
                assert alerts[0].status == "open"

                refreshed = (
                    await session.execute(select(Client).where(Client.id == client_id))
                ).scalar_one()
                assert refreshed.status == "active"
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_doh_client_query_and_response_formatting_with_mock_transport() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        query = _decode_rfc8484_request(request)
        reply = dns.message.make_response(query)
        q_rr = query.question[0]
        if q_rr.rdtype == dns.rdatatype.A:
            reply.answer.append(dns.rrset.from_text(q_rr.name, 120, "IN", "A", "93.184.216.34"))
        elif q_rr.rdtype == dns.rdatatype.AAAA:
            reply.answer.append(dns.rrset.from_text(q_rr.name, 60, "IN", "AAAA", "::"))
        return httpx.Response(
            200,
            content=reply.to_wire(),
            headers={"content-type": "application/dns-message"},
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as http:
        res_post = await doh_client.send_doh_query(
            "https://doh.example.test/doh/token/dns-query",
            "example.com.",
            "A",
            method="POST",
            client=http,
        )
        assert res_post.qname == "example.com."
        assert res_post.qtype == "A"
        assert res_post.rcode == "NOERROR"
        assert res_post.answers == ["93.184.216.34"]
        formatted = doh_client.format_doh_result(res_post)
        assert "QNAME:   example.com." in formatted
        assert "RCODE:   NOERROR" in formatted
        assert "93.184.216.34" in formatted

        res_get = await doh_client.send_doh_query(
            "https://doh.example.test/doh/token/dns-query",
            "ads.lab.test.",
            "AAAA",
            method="GET",
            client=http,
        )
        assert res_get.qtype == "AAAA"
        assert res_get.answers == ["::"]


def test_doh_client_cli_exits_nonzero_on_http_and_wire_errors(
    capsys: pytest.CaptureFixture[str],
) -> None:
    err_transport = httpx.MockTransport(lambda req: httpx.Response(401, content=b"unauthorized"))
    http_err_client = httpx.AsyncClient(transport=err_transport)
    try:
        code = doh_client.main(
            ["--endpoint", "https://doh.example.test/doh/bad/dns-query", "--name", "example.com."],
            client=http_err_client,
        )
        assert code == 1
        assert "HTTP 401" in capsys.readouterr().err
    finally:
        import asyncio

        asyncio.run(http_err_client.aclose())

    bad_wire_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200, content=b"not-a-dns-packet", headers={"content-type": "application/dns-message"}
        )
    )
    bad_wire_client = httpx.AsyncClient(transport=bad_wire_transport)
    try:
        code2 = doh_client.main(
            ["--endpoint", "https://doh.example.test/doh/tok/dns-query", "--name", "example.com."],
            client=bad_wire_client,
        )
        assert code2 == 1
        assert "Malformed DNS wire response" in capsys.readouterr().err
    finally:
        import asyncio

        asyncio.run(bad_wire_client.aclose())


@pytest.mark.asyncio
async def test_smoke_test_script_passes_all_five_checks_with_mock_transport() -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/health":
            return httpx.Response(200, json={"service": "sinkmesh", "status": "ok"})
        query = _decode_rfc8484_request(request)
        reply = dns.message.make_response(query)
        q_rr = query.question[0]
        qname_text = q_rr.name.to_text().lower()
        if qname_text == "ads.lab.test.":
            ip = "::" if q_rr.rdtype == dns.rdatatype.AAAA else "0.0.0.0"
            rr_type = "AAAA" if q_rr.rdtype == dns.rdatatype.AAAA else "A"
            reply.answer.append(dns.rrset.from_text(q_rr.name, 60, "IN", rr_type, ip))
        else:
            reply.answer.append(dns.rrset.from_text(q_rr.name, 300, "IN", "A", "93.184.216.34"))
        return httpx.Response(
            200, content=reply.to_wire(), headers={"content-type": "application/dns-message"}
        )

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as http:
        steps = await smoke_test.run_smoke_checks(
            "http://127.0.0.1:8000", "demo-token", client=http
        )

    assert len(steps) == 5
    assert all(step.passed for step in steps)
    summary_text = smoke_test.format_smoke_summary(steps)
    assert "5/5 checks passed" in summary_text
