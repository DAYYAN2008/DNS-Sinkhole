"""Phase 5 tests: Policy Time Machine (immutable versions, live shadow mode, offline replay)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import httpx
import pytest
from sqlalchemy import select

from backend.config import Settings, get_settings
from backend.database.init_db import init_db
from backend.database.models import Client, PolicyRule, PolicyVersion, QueryEvent
from backend.database.session import create_engine_and_sessionmaker
from backend.dns_engine.cache import DNSCache
from backend.dns_engine.cname_inspector import CNAMEInspector
from backend.dns_engine.parser import parse_dns_query
from backend.dns_engine.resolver import DNSResolver
from backend.main import create_app, lifespan
from backend.security.policy_engine import (
    ALLOW,
    BLOCK,
    PolicyEngine,
    PolicyRuleSpec,
    PolicyVersionNotFoundError,
    activate_policy_version,
    create_policy_version,
    load_version_from_db,
)
from backend.simulation.replay import (
    CHANGE_ALLOW_TO_BLOCK,
    CHANGE_BLOCK_TO_ALLOW,
    get_shadow_impact_summary,
    replay_historical_events,
)


@pytest.mark.asyncio
async def test_create_policy_version_increments_and_stays_immutable() -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            existing = (await session.execute(select(PolicyVersion))).scalars().all()
            base_max = max((v.version_number for v in existing), default=0)

            v_a = await create_policy_version(
                session,
                description="Block tracker2",
                rules=[
                    PolicyRuleSpec(
                        domain="Tracker2.Lab.Test",
                        match_type="exact",
                        action="block",
                        category="tracker",
                    )
                ],
                created_by="alice@tailnet",
            )
            assert v_a.version_number == base_max + 1
            assert v_a.is_active is False

            v_b = await create_policy_version(
                session,
                description="Add subdomain suffix rule",
                rules=[
                    {"domain": "tracker2.lab.test.", "match_type": "exact", "action": "block"},
                    {"domain": "telemetry.lab.test", "match_type": "suffix", "action": "block"},
                ],
                created_by="bob@tailnet",
            )
            assert v_b.version_number == base_max + 2
            assert v_b.is_active is False

            rules_a = (
                await session.execute(select(PolicyRule).where(PolicyRule.version_id == v_a.id))
            ).scalars().all()
            assert len(rules_a) == 1
            assert rules_a[0].domain == "tracker2.lab.test."
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_create_policy_version_rejects_invalid_inputs() -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            with pytest.raises(ValueError, match="domain"):
                await create_policy_version(
                    session, "bad empty", [{"domain": "  ", "match_type": "exact", "action": "block"}]
                )
            with pytest.raises(ValueError, match="root"):
                await create_policy_version(
                    session, "bad root", [{"domain": ".", "match_type": "exact", "action": "block"}]
                )
            with pytest.raises(ValueError, match="match_type"):
                await create_policy_version(
                    session, "bad mt", [{"domain": "a.test.", "match_type": "regex", "action": "block"}]
                )
            with pytest.raises(ValueError, match="action"):
                await create_policy_version(
                    session, "bad act", [{"domain": "a.test.", "match_type": "exact", "action": "drop"}]
                )
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_load_version_from_db_raises_when_missing() -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            with pytest.raises(PolicyVersionNotFoundError):
                await load_version_from_db(session, 999_999)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_activate_policy_version_swaps_snapshot_and_keeps_single_active() -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    policy_engine = PolicyEngine()
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            v1 = await policy_engine.create_policy_version(
                session, "v1 allow all", rules=[], created_by="admin"
            )
            v2 = await policy_engine.create_policy_version(
                session,
                "v2 block strict.lab.test",
                rules=[PolicyRuleSpec(domain="strict.lab.test.", match_type="exact", action="block")],
                created_by="admin",
            )

            snap1 = await policy_engine.activate_policy_version(session, v1.id)
            assert snap1.version_id == v1.id
            assert policy_engine.evaluate("strict.lab.test.", "c1").action == ALLOW

            snap2 = await policy_engine.activate_policy_version(session, v2.id)
            assert snap2.version_id == v2.id
            assert policy_engine.evaluate("strict.lab.test.", "c1").action == BLOCK

            active_rows = (
                await session.execute(
                    select(PolicyVersion).where(PolicyVersion.is_active.is_(True))
                )
            ).scalars().all()
            assert [row.id for row in active_rows] == [v2.id]
    finally:
        await engine.dispose()


def test_policy_engine_shadow_set_evaluate_and_clear() -> None:
    pe = PolicyEngine()
    assert pe.shadow_snapshot is None
    assert pe.evaluate_shadow("tracker2.lab.test.", "client-1") is None

    from backend.security.policy_engine import CompiledRule, PolicySnapshot

    shadow_snap = PolicySnapshot(
        version_id=42,
        version_number=42,
        rules=(CompiledRule.compile("r-42", "tracker2.lab.test.", "exact", "block"),),
    )
    pe.set_shadow_snapshot(shadow_snap)
    assert pe.shadow_snapshot is shadow_snap
    assert pe.evaluate("tracker2.lab.test.", "client-1").action == ALLOW
    shadow_decision = pe.evaluate_shadow("tracker2.lab.test.", "client-1")
    assert shadow_decision is not None
    assert shadow_decision.action == BLOCK
    assert shadow_decision.policy_version_id == 42

    pe.clear_shadow_snapshot()
    assert pe.shadow_snapshot is None
    assert pe.evaluate_shadow("tracker2.lab.test.", "client-1") is None


@pytest.mark.asyncio
async def test_live_shadow_mode_doh_returns_live_answer_and_records_shadow_block(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    get_settings.cache_clear()

    test_app = create_app()
    try:
        async with lifespan(test_app):
            async def _mock_upstream_forward(raw_wire: bytes):
                q = dns.message.from_wire(raw_wire)
                r = dns.message.make_response(q)
                qname = q.question[0].name
                r.answer.append(
                    dns.rrset.from_text(qname, 120, "IN", "A", "93.184.216.34")
                )
                return r, r.to_wire(), 1.2

            monkeypatch.setattr(test_app.state.upstream, "forward", _mock_upstream_forward)

            pe: PolicyEngine = test_app.state.policy_engine
            async with test_app.state.sessionmaker() as session:
                enrolled_client, token = await test_app.state.auth.enroll_client(
                    session, name="shadow-laptop", profile="balanced"
                )
                client_id = enrolled_client.id
                active_ver = await pe.create_policy_version(
                    session, "baseline allow tracker2", rules=[], created_by="ops"
                )
                await pe.activate_policy_version(session, active_ver.id)

                candidate_ver = await pe.create_policy_version(
                    session,
                    "shadow block tracker2",
                    rules=[
                        PolicyRuleSpec(
                            domain="tracker2.lab.test.",
                            match_type="exact",
                            action="block",
                            category="tracker",
                        )
                    ],
                    created_by="ops",
                )
                shadow_snap = await pe.load_version_from_db(session, candidate_ver.id)
                pe.set_shadow_snapshot(shadow_snap)

            transport = httpx.ASGITransport(app=test_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sinkmesh.test") as http:
                wire = dns.message.make_query("tracker2.lab.test.", dns.rdatatype.A).to_wire()
                resp = await http.post(
                    f"/doh/{token}/dns-query",
                    content=wire,
                    headers={
                        "content-type": "application/dns-message",
                        "accept": "application/dns-message",
                    },
                )
                assert resp.status_code == 200
                dns_reply = dns.message.from_wire(resp.content)
                assert dns_reply.rcode() == dns.rcode.NOERROR
                answers = [rdata.to_text() for rr in dns_reply.answer for rdata in rr]
                assert answers == ["93.184.216.34"]  # NOT sinkholed 0.0.0.0!

            async with test_app.state.sessionmaker() as session:
                ev = (
                    await session.execute(
                        select(QueryEvent).where(QueryEvent.client_id == client_id)
                    )
                ).scalar_one()
                assert ev.decision == "ALLOW"
                assert ev.shadow_decision == "BLOCK"
                assert ev.policy_version_id == active_ver.id
                assert ev.shadow_policy_version_id == candidate_ver.id

                summary = await get_shadow_impact_summary(
                    session, shadow_policy_version_id=candidate_ver.id
                )
                assert summary["total_events"] == 1
                assert summary["unchanged"] == 0
                assert summary["newly_blocked"] == 1
                assert summary["newly_allowed"] == 0
                assert summary["affected_clients"] == 1
                assert summary["top_changed_domains"][0].qname == "tracker2.lab.test."
                assert summary["top_changed_domains"][0].change_type == CHANGE_ALLOW_TO_BLOCK
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_live_shadow_mode_live_block_with_shadow_allow_records_newly_allowed(
    test_settings: Settings,
) -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    upstream_called = False

    class _FailIfCalledUpstream:
        async def forward(self, raw_wire: bytes):
            nonlocal upstream_called
            upstream_called = True
            raise AssertionError("Upstream must not be called on live policy block")

    try:
        await init_db(engine)
        pe = PolicyEngine()
        async with sessionmaker() as session:
            client = Client(name="office-desktop", token_hash="e" * 64)
            session.add(client)
            await session.commit()
            await session.refresh(client)

            live_ver = await pe.create_policy_version(
                session,
                "block legacy.lab.test",
                rules=[PolicyRuleSpec(domain="legacy.lab.test.", match_type="exact", action="block")],
            )
            await pe.activate_policy_version(session, live_ver.id)

            shadow_ver = await pe.create_policy_version(
                session, "relax legacy.lab.test", rules=[]
            )
            pe.set_shadow_snapshot(await pe.load_version_from_db(session, shadow_ver.id))

        resolver = DNSResolver(
            pe, DNSCache(50, 5, 300), _FailIfCalledUpstream(), CNAMEInspector(), sessionmaker, test_settings
        )
        wq = dns.message.make_query("legacy.lab.test.", dns.rdatatype.A).to_wire()
        pq = parse_dns_query(wq, test_settings.MAX_DOH_QUERY_BYTES)
        rw = await resolver.handle_query(pq, wq, client)

        assert upstream_called is False
        reply = dns.message.from_wire(rw)
        assert [rd.to_text() for rr in reply.answer for rd in rr] == ["0.0.0.0"]

        async with sessionmaker() as session:
            summary = await get_shadow_impact_summary(
                session, shadow_policy_version_id=shadow_ver.id
            )
            assert summary["newly_allowed"] == 1
            assert summary["newly_blocked"] == 0
            assert summary["top_changed_domains"][0].change_type == CHANGE_BLOCK_TO_ALLOW
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_rate_limited_query_skips_shadow_evaluation(test_settings: Settings) -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    try:
        await init_db(engine)
        pe = PolicyEngine()
        async with sessionmaker() as session:
            client = Client(name="rl-node", token_hash="f" * 64)
            session.add(client)
            await session.commit()
            await session.refresh(client)

            shadow_ver = await pe.create_policy_version(
                session,
                "shadow block all.test",
                rules=[PolicyRuleSpec(domain="test.", match_type="suffix", action="block")],
            )
            pe.set_shadow_snapshot(await pe.load_version_from_db(session, shadow_ver.id))

        resolver = DNSResolver(
            pe, DNSCache(50, 5, 300), object(), CNAMEInspector(), sessionmaker, test_settings
        )
        wq = dns.message.make_query("any.lab.test.", dns.rdatatype.A).to_wire()
        pq = parse_dns_query(wq, test_settings.MAX_DOH_QUERY_BYTES)
        rw = await resolver.record_rate_limited_and_build_servfail(pq, client)
        assert dns.message.from_wire(rw).rcode() == dns.rcode.SERVFAIL

        async with sessionmaker() as session:
            ev = (await session.execute(select(QueryEvent))).scalar_one()
            assert ev.decision == "RATE_LIMITED"
            assert ev.shadow_decision is None
            assert ev.shadow_policy_version_id is None
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_historical_replay_counts_expiring_exceptions_and_preserves_active_policy() -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    t0 = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    t_expiry = t0 + timedelta(minutes=30)
    t_before = t0 + timedelta(minutes=10)
    t_after = t0 + timedelta(minutes=45)

    try:
        await init_db(engine)
        async with sessionmaker() as session:
            c1 = Client(name="alpha-workstation", token_hash="1" * 64, profile="balanced")
            c2 = Client(name="beta-server", token_hash="2" * 64, profile="balanced")
            session.add_all([c1, c2])
            await session.flush()

            baseline = await create_policy_version(
                session,
                "baseline block oldads.lab.test",
                rules=[PolicyRuleSpec(domain="oldads.lab.test.", match_type="exact", action="block")],
            )
            await activate_policy_version(session, baseline.id)

            # Candidate:
            # 1) stops blocking oldads.lab.test. -> BLOCK->ALLOW
            # 2) blocks newads.lab.test. (suffix) -> ALLOW->BLOCK
            # 3) blocks temp.lab.test. globally, EXCEPT temporary allow for c1 until t_expiry
            candidate = await create_policy_version(
                session,
                "candidate policy with expiring exception",
                rules=[
                    PolicyRuleSpec(domain="newads.lab.test.", match_type="suffix", action="block"),
                    PolicyRuleSpec(domain="temp.lab.test.", match_type="exact", action="block", priority=1),
                    PolicyRuleSpec(
                        domain="temp.lab.test.",
                        match_type="exact",
                        action="allow",
                        client_id=c1.id,
                        priority=10,
                        expires_at=t_expiry,
                    ),
                ],
            )

            # Seed historical events
            session.add_all(
                [
                    # c1: 2 ALLOW on a.newads.lab.test. -> 2 newly_blocked
                    QueryEvent(
                        received_at=t_before,
                        client_id=c1.id,
                        qname="a.newads.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="NOERROR",
                        decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                        policy_version_id=baseline.id,
                    ),
                    QueryEvent(
                        received_at=t_before + timedelta(seconds=5),
                        client_id=c1.id,
                        qname="a.newads.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="NOERROR",
                        decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                        policy_version_id=baseline.id,
                    ),
                    # c1: temp.lab.test. BEFORE expiry -> candidate ALLOW (unchanged)
                    QueryEvent(
                        received_at=t_before,
                        client_id=c1.id,
                        qname="temp.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="NOERROR",
                        decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                        policy_version_id=baseline.id,
                    ),
                    # c1: temp.lab.test. AFTER expiry -> candidate BLOCK (newly_blocked!)
                    QueryEvent(
                        received_at=t_after,
                        client_id=c1.id,
                        qname="temp.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="NOERROR",
                        decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                        policy_version_id=baseline.id,
                    ),
                    # c1: oldads.lab.test. was BLOCK -> candidate ALLOW (newly_allowed)
                    QueryEvent(
                        received_at=t_before,
                        client_id=c1.id,
                        qname="oldads.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="NOERROR",
                        decision="BLOCK",
                        reason_code="MATCHED_BLOCK_RULE",
                        policy_version_id=baseline.id,
                    ),
                    # c2: only benign docs.lab.test. ALLOW -> unchanged (unaffected client)
                    QueryEvent(
                        received_at=t_before,
                        client_id=c2.id,
                        qname="docs.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="NOERROR",
                        decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                        policy_version_id=baseline.id,
                    ),
                    # Non-comparable ERROR row (must be ignored)
                    QueryEvent(
                        received_at=t_before,
                        client_id=c2.id,
                        qname="newads.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="SERVFAIL",
                        decision="ERROR",
                        reason_code="UPSTREAM_TIMEOUT",
                        policy_version_id=baseline.id,
                    ),
                    # Out-of-window row (must be ignored)
                    QueryEvent(
                        received_at=t0 - timedelta(hours=2),
                        client_id=c2.id,
                        qname="newads.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="NOERROR",
                        decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                        policy_version_id=baseline.id,
                    ),
                ]
            )
            await session.commit()

            replay = await replay_historical_events(
                session,
                candidate_version_id=candidate.id,
                since=t0,
                until=t0 + timedelta(hours=1),
            )

            assert replay.baseline_policy_version == baseline.id
            assert replay.candidate_policy_version == candidate.id
            assert replay.total_events == 6
            assert replay.unchanged == 2
            assert replay.newly_blocked == 3
            assert replay.newly_allowed == 1
            assert replay.affected_clients == 1

            # Most impacted client (c1) sorted first
            assert replay.client_impacts[0].client_id == c1.id
            assert replay.client_impacts[0].newly_blocked == 3
            assert replay.client_impacts[0].newly_allowed == 1
            assert replay.client_impacts[1].client_id == c2.id
            assert replay.client_impacts[1].unchanged == 1

            # Top changed domain has count=2 (a.newads.lab.test.)
            assert replay.top_changed_domains[0].qname == "a.newads.lab.test."
            assert replay.top_changed_domains[0].count == 2
            assert replay.top_changed_domains[0].change_type == CHANGE_ALLOW_TO_BLOCK

            # Candidate version was NOT activated
            refreshed_cand = (
                await session.execute(
                    select(PolicyVersion).where(PolicyVersion.id == candidate.id)
                )
            ).scalar_one()
            assert refreshed_cand.is_active is False
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_historical_replay_client_filter_and_top_n() -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    now = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            c1 = Client(name="node-1", token_hash="3" * 64)
            c2 = Client(name="node-2", token_hash="4" * 64)
            session.add_all([c1, c2])
            await session.flush()

            cand = await create_policy_version(
                session,
                "block two domains",
                rules=[
                    PolicyRuleSpec(domain="d1.lab.test.", match_type="exact", action="block"),
                    PolicyRuleSpec(domain="d2.lab.test.", match_type="exact", action="block"),
                ],
            )
            session.add_all(
                [
                    QueryEvent(
                        received_at=now, client_id=c1.id, qname="d1.lab.test.", qtype="A",
                        qclass="IN", rcode="NOERROR", decision="ALLOW", reason_code="DEFAULT_ALLOW",
                    ),
                    QueryEvent(
                        received_at=now, client_id=c1.id, qname="d2.lab.test.", qtype="A",
                        qclass="IN", rcode="NOERROR", decision="ALLOW", reason_code="DEFAULT_ALLOW",
                    ),
                    QueryEvent(
                        received_at=now, client_id=c2.id, qname="d1.lab.test.", qtype="A",
                        qclass="IN", rcode="NOERROR", decision="ALLOW", reason_code="DEFAULT_ALLOW",
                    ),
                ]
            )
            await session.commit()

            res = await replay_historical_events(
                session,
                candidate_version_id=cand.id,
                since=now - timedelta(minutes=1),
                until=now + timedelta(minutes=1),
                client_id=c1.id,
                top_n=1,
            )
            assert res.total_events == 2
            assert len(res.client_impacts) == 1
            assert res.client_impacts[0].client_id == c1.id
            assert len(res.top_changed_domains) == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_historical_replay_respects_client_observe_profile() -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    now = datetime(2026, 12, 18, 13, 0, 0, tzinfo=timezone.utc)
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            observe_client = Client(name="observe-box", token_hash="5" * 64, profile="observe")
            balanced_client = Client(name="balanced-box", token_hash="6" * 64, profile="balanced")
            session.add_all([observe_client, balanced_client])
            await session.flush()

            # Global 'tracker' category block is bypassed for 'observe' profile but blocks 'balanced'
            cand = await create_policy_version(
                session,
                "tracker category block",
                rules=[
                    PolicyRuleSpec(
                        domain="trk.lab.test.",
                        match_type="exact",
                        action="block",
                        category="tracker",
                    )
                ],
            )
            session.add_all(
                [
                    QueryEvent(
                        received_at=now, client_id=observe_client.id, qname="trk.lab.test.",
                        qtype="A", qclass="IN", rcode="NOERROR", decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                    ),
                    QueryEvent(
                        received_at=now, client_id=balanced_client.id, qname="trk.lab.test.",
                        qtype="A", qclass="IN", rcode="NOERROR", decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                    ),
                ]
            )
            await session.commit()

            res = await replay_historical_events(
                session, cand.id, now - timedelta(seconds=10), now + timedelta(seconds=10)
            )
            assert res.newly_blocked == 1
            assert res.unchanged == 1
            assert res.affected_clients == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_shadow_impact_summary_filters_by_since_and_version() -> None:
    engine, sessionmaker = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    t0 = datetime(2026, 12, 18, 14, 0, 0, tzinfo=timezone.utc)
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            c1 = Client(name="sensor", token_hash="7" * 64)
            session.add(c1)
            await session.flush()

            session.add_all(
                [
                    QueryEvent(
                        received_at=t0 - timedelta(minutes=20),
                        client_id=c1.id,
                        qname="old.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="NOERROR",
                        decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                        shadow_decision="BLOCK",
                        shadow_policy_version_id=10,
                    ),
                    QueryEvent(
                        received_at=t0,
                        client_id=c1.id,
                        qname="recent.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="NOERROR",
                        decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                        shadow_decision="BLOCK",
                        shadow_policy_version_id=10,
                    ),
                    QueryEvent(
                        received_at=t0,
                        client_id=c1.id,
                        qname="otherver.lab.test.",
                        qtype="A",
                        qclass="IN",
                        rcode="NOERROR",
                        decision="ALLOW",
                        reason_code="DEFAULT_ALLOW",
                        shadow_decision="BLOCK",
                        shadow_policy_version_id=11,
                    ),
                ]
            )
            await session.commit()

            summary = await get_shadow_impact_summary(
                session,
                shadow_policy_version_id=10,
                since=t0 - timedelta(minutes=5),
            )
            assert summary["total_events"] == 1
            assert summary["newly_blocked"] == 1
            assert summary["top_changed_domains"][0]["qname"] == "recent.lab.test."
    finally:
        await engine.dispose()
