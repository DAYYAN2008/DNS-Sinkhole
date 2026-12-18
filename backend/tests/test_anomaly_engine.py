"""Phase 4 tests: explainable behavioural DNS anomaly engine & DoH wiring."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
from types import SimpleNamespace

import dns.message
import dns.rcode
import dns.rdatatype
import httpx
import pytest
from sqlalchemy import select

from backend.config import Settings, get_settings
from backend.database.init_db import init_db
from backend.database.models import AnomalyAlert, Client, QueryEvent
from backend.database.session import create_engine_and_sessionmaker
from backend.dns_engine.cache import DNSCache
from backend.dns_engine.cname_inspector import CNAMEInspector
from backend.dns_engine.parser import parse_dns_query
from backend.dns_engine.resolver import DNSResolver
from backend.dns_engine.upstream import UpstreamTimeoutError
from backend.intelligence import (
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_NONE,
    AnomalyDetector,
    ClientWindowStore,
    WindowEvent,
    canonicalize_qname,
    extract_features,
    extract_leftmost_label,
    normalized_label_entropy,
    score_window,
)
from backend.main import create_app, lifespan
from backend.security.policy_engine import BLOCK, PolicyEngine


class FakeClock:
    """Deterministic monotonic + UTC clock pair for offline window tests."""

    def __init__(self, start_mono: float = 1000.0) -> None:
        self.mono = start_mono
        self.utc = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.utc += timedelta(seconds=seconds)

    def now_mono(self) -> float:
        return self.mono

    def now_utc(self) -> datetime:
        return self.utc


ALPHANUM = "0123456789abcdefghijklmnopqrstuvwxyz"


def _high_entropy_label(index: int, length: int = 48) -> str:
    """Deterministic high-entropy alphanumeric label of ``length`` chars."""
    rng = random.Random(10_000 + index)
    pool = list(ALPHANUM)
    rng.shuffle(pool)
    return "".join(pool[i % len(pool)] for i in range(length))


def _medium_entropy_label(index: int, length: int = 26) -> str:
    """Deterministic moderate-length label (16 distinct chars) for MEDIUM band tests."""
    rng = random.Random(20_000 + index)
    pool = list(ALPHANUM[:16])
    rng.shuffle(pool)
    return "".join(pool[i % len(pool)] for i in range(length))


def _make_event(
    clock: FakeClock,
    qname: str,
    *,
    rcode: str = "NOERROR",
    decision: str = "ALLOW",
    qtype: str = "A",
) -> WindowEvent:
    canon = canonicalize_qname(qname)
    return WindowEvent(
        monotonic_ts=clock.now_mono(),
        observed_at=clock.now_utc(),
        qname=canon,
        leftmost_label=extract_leftmost_label(canon),
        qtype=qtype,
        rcode=rcode,
        decision=decision,
    )


# --- 1. Canonicalization, label extraction, and entropy ---------------------


def test_extract_leftmost_label_and_canonicalize() -> None:
    assert canonicalize_qname("") == "."
    assert canonicalize_qname(".") == "."
    assert canonicalize_qname("Sub.Example.TEST") == "sub.example.test."
    assert extract_leftmost_label("") == ""
    assert extract_leftmost_label(".") == ""
    assert extract_leftmost_label("Api.Service.Example.Test.") == "api"


def test_normalized_label_entropy_short_labels_return_zero() -> None:
    assert normalized_label_entropy("") == 0.0
    assert normalized_label_entropy("example") == 0.0
    assert normalized_label_entropy("abcdefghijk.") == 0.0  # 11 chars after stripping '.'


def test_normalized_label_entropy_repeated_single_char_returns_zero() -> None:
    assert normalized_label_entropy("a" * 12) == 0.0
    assert normalized_label_entropy("z" * 40) == 0.0


def test_normalized_label_entropy_high_entropy_and_clamping() -> None:
    full_alphanum = ALPHANUM  # 36 distinct chars -> exact 1.0
    assert normalized_label_entropy(full_alphanum) == pytest.approx(1.0, abs=1e-9)
    random_like = _high_entropy_label(1, length=48)
    assert normalized_label_entropy(random_like) > 0.90
    # Including hyphens/underscores (>36 distinct symbols) still clamps to 1.0
    assert normalized_label_entropy(ALPHANUM + "-_") == 1.0


# --- 2. Rolling observation windows -----------------------------------------


def test_window_store_evicts_expired_entries_with_fake_clock() -> None:
    clock = FakeClock()
    store = ClientWindowStore(window_seconds=300, clock=clock.now_mono)

    store.record("client-a", _make_event(clock, "one.example.test."))
    clock.advance(150.0)
    store.record("client-a", _make_event(clock, "two.example.test."))
    clock.advance(151.0)  # first event is now 301s old (> 300s), second is 151s old
    active = store.record("client-a", _make_event(clock, "three.example.test."))

    assert [e.qname for e in active] == ["two.example.test.", "three.example.test."]
    clock.advance(400.0)
    assert store.get_window("client-a") == []


def test_window_store_client_isolation_and_clear() -> None:
    clock = FakeClock()
    store = ClientWindowStore(window_seconds=60, clock=clock.now_mono)
    store.record("c1", _make_event(clock, "a.test."))
    store.record("c2", _make_event(clock, "b.test."))

    store.clear("c1")
    assert store.get_window("c1") == []
    assert len(store.get_window("c2")) == 1

    store.clear()
    assert store.get_window("c2") == []


def test_window_store_rejects_non_positive_window() -> None:
    with pytest.raises(ValueError, match="window_seconds"):
        ClientWindowStore(window_seconds=0)


# --- 3. Feature extraction --------------------------------------------------


def test_extract_features_empty_and_single_event() -> None:
    empty = extract_features([])
    assert empty.event_count == 0
    assert empty.queries_per_second == 0.0
    assert empty.unique_name_ratio == 0.0

    clock = FakeClock()
    single = extract_features([_make_event(clock, "www.example.test.", rcode="NXDOMAIN")])
    assert single.event_count == 1
    assert single.nxdomain_count == 1
    assert single.nxdomain_ratio == 1.0
    assert single.queries_per_second == 0.0
    assert single.unique_name_ratio == 0.0  # gated below min_events=10


def test_extract_features_clipping_and_ratios() -> None:
    clock = FakeClock()
    events: list[WindowEvent] = []
    for i in range(10):
        label = _high_entropy_label(i, length=55)  # > 50 chars -> long_label_score clips to 1.0
        events.append(_make_event(clock, f"{label}.lab.test.", rcode="NXDOMAIN"))
        clock.advance(0.05)  # total span 0.45s -> clamped to 1.0s => 10 qps => rate_score clips to 1.0

    fv = extract_features(events, min_events=10)
    assert fv.event_count == 10
    assert fv.max_label_length == 55
    assert fv.long_label_score == 1.0
    assert fv.unique_qnames == 10
    assert fv.unique_name_ratio == 1.0
    assert fv.nxdomain_count == 10
    assert fv.nxdomain_ratio == 1.0
    assert fv.queries_per_second == pytest.approx(10.0)
    assert fv.query_rate_score == 1.0


# --- 4. Scorer, sample gating, benign vs anomalous profiles -----------------


def test_low_sample_gate_blocks_alerts_on_nine_extreme_queries() -> None:
    clock = FakeClock()
    detector = AnomalyDetector(
        window_seconds=300,
        min_events=10,
        alert_cooldown_seconds=60,
        clock=clock.now_mono,
        utc_now=clock.now_utc,
    )
    for i in range(9):
        qname = f"{_high_entropy_label(i, 52)}.lab.test."
        alert = detector.evaluate_event("client-low", qname, "A", "NXDOMAIN", "ALLOW")
        assert alert is None
        clock.advance(0.05)

    snapshot = detector.get_client_snapshot("client-low")
    assert snapshot.features.event_count == 9
    assert snapshot.sufficient_samples is False
    assert snapshot.severity == SEVERITY_NONE
    assert "malware detected" not in snapshot.explanation.lower()


def test_benign_profile_produces_low_score_and_no_alert() -> None:
    clock = FakeClock()
    detector = AnomalyDetector(
        window_seconds=300,
        min_events=10,
        clock=clock.now_mono,
        utc_now=clock.now_utc,
    )
    domains = ["example.test.", "api.example.test.", "cdn.example.test."]
    for i in range(15):
        alert = detector.evaluate_event("client-benign", domains[i % 3], "A", "NOERROR", "ALLOW")
        assert alert is None
        clock.advance(5.0)

    snapshot = detector.get_client_snapshot("client-benign")
    assert snapshot.sufficient_samples is True
    assert snapshot.score < 50
    assert snapshot.severity == SEVERITY_NONE
    assert "not proof of malware or tunnelling" in snapshot.explanation.lower()
    assert "do not auto-quarantine" in snapshot.recommended_action.lower()


def test_synthetic_dns_anomaly_profile_emits_high_explainable_alert() -> None:
    clock = FakeClock()
    detector = AnomalyDetector(
        window_seconds=300,
        min_events=10,
        alert_cooldown_seconds=60,
        clock=clock.now_mono,
        utc_now=clock.now_utc,
    )
    emitted = []
    for i in range(15):
        qname = f"{_high_entropy_label(i, 48)}.lab.test."
        alert = detector.evaluate_event("client-anom", qname, "TXT", "NXDOMAIN", "ALLOW")
        if alert is not None:
            emitted.append(alert)
        clock.advance(0.15)

    # Alert fires once threshold is reached (query 10) and cooldown suppresses 11..15
    assert len(emitted) == 1
    alert = emitted[0]
    assert alert.severity == SEVERITY_HIGH
    assert alert.score >= 75
    assert len(alert.sample_names) == 5
    assert len(set(alert.sample_names)) == 5
    assert all(name.endswith(".lab.test.") for name in alert.sample_names)

    expected_keys = {
        "event_count",
        "entropy_score",
        "max_label_length",
        "long_label_score",
        "unique_qnames",
        "unique_name_ratio",
        "nxdomain_count",
        "nxdomain_ratio",
        "queries_per_second",
        "query_rate_score",
        "explanation",
        "recommended_action",
    }
    assert expected_keys.issubset(alert.indicators.keys())
    explanation_lower = alert.indicators["explanation"].lower()
    action_lower = alert.indicators["recommended_action"].lower()
    assert "malware detected" not in explanation_lower
    assert "malware detected" not in action_lower
    assert "warrants" in explanation_lower and "review" in explanation_lower
    assert "not proof of malware or tunnelling" in explanation_lower
    assert "do not auto-quarantine" in action_lower
    assert "replay" in action_lower or "sample" in action_lower


def test_score_window_accepts_event_sequence_and_medium_band() -> None:
    clock = FakeClock()
    events = []
    for i in range(10):
        events.append(_make_event(clock, f"{_medium_entropy_label(i, 26)}.lab.test.", rcode="NXDOMAIN"))
        clock.advance(2.0)

    assessment = score_window(events, min_events=10)
    assert assessment.sufficient_samples is True
    assert 50 <= assessment.score <= 74
    assert assessment.severity == SEVERITY_MEDIUM


def test_cooldown_suppression_and_medium_to_high_escalation() -> None:
    clock = FakeClock()
    detector = AnomalyDetector(
        window_seconds=300,
        min_events=10,
        alert_cooldown_seconds=60,
        clock=clock.now_mono,
        utc_now=clock.now_utc,
    )

    # First 10 moderate queries -> emits MEDIUM at query 10
    first_alert = None
    for i in range(10):
        res = detector.evaluate_event(
            "client-esc", f"{_medium_entropy_label(i, 26)}.lab.test.", "A", "NXDOMAIN", "ALLOW"
        )
        if res is not None:
            first_alert = res
        clock.advance(2.0)

    assert first_alert is not None
    assert first_alert.severity == SEVERITY_MEDIUM

    # Query 11 (2s later, still MEDIUM) is suppressed by 60s cooldown
    suppressed_medium = detector.evaluate_event(
        "client-esc", f"{_medium_entropy_label(10, 26)}.lab.test.", "A", "NXDOMAIN", "ALLOW"
    )
    assert suppressed_medium is None

    # Query 12 (2s later, within cooldown): 56-char high-entropy NXDOMAIN pushes max_label_length
    # and score into HIGH (>=75) -> immediate escalation alert!
    clock.advance(2.0)
    escalated = detector.evaluate_event(
        "client-esc", f"{_high_entropy_label(99, 56)}.lab.test.", "A", "NXDOMAIN", "ALLOW"
    )
    assert escalated is not None
    assert escalated.severity == SEVERITY_HIGH
    assert escalated.score >= 75

    # Query 13 (1s later, still HIGH) -> suppressed during HIGH cooldown
    clock.advance(1.0)
    suppressed_high = detector.evaluate_event(
        "client-esc", f"{_high_entropy_label(100, 56)}.lab.test.", "A", "NXDOMAIN", "ALLOW"
    )
    assert suppressed_high is None

    # Advance past 60s cooldown -> emits HIGH again
    clock.advance(61.0)
    post_cooldown = detector.evaluate_event(
        "client-esc", f"{_high_entropy_label(101, 56)}.lab.test.", "A", "NXDOMAIN", "ALLOW"
    )
    assert post_cooldown is not None
    assert post_cooldown.severity == SEVERITY_HIGH


def test_sample_names_prioritize_highest_entropy_longest_labels() -> None:
    clock = FakeClock()
    detector = AnomalyDetector(
        window_seconds=300,
        min_events=10,
        clock=clock.now_mono,
        utc_now=clock.now_utc,
    )
    # Mix 4 short benign queries and 6 unique 50-char high-entropy NXDOMAIN queries
    alert = None
    for i in range(4):
        assert detector.evaluate_event("c-mix", f"s{i}.lab.test.", "A", "NXDOMAIN", "ALLOW") is None
        clock.advance(0.1)
    high_qnames = {f"{_high_entropy_label(i, 50)}.lab.test." for i in range(6)}
    for i in range(6):
        qname = f"{_high_entropy_label(i, 50)}.lab.test."
        alert = detector.evaluate_event("c-mix", qname, "A", "NXDOMAIN", "ALLOW") or alert
        clock.advance(0.1)

    assert alert is not None
    assert len(alert.sample_names) == 5
    # All 5 selected sample names should come from the long high-entropy set, not s0..s3
    assert set(alert.sample_names).issubset(high_qnames)


def test_get_client_snapshot_unknown_and_expired_window() -> None:
    clock = FakeClock()
    detector = AnomalyDetector(
        window_seconds=60,
        min_events=10,
        clock=clock.now_mono,
        utc_now=clock.now_utc,
    )
    empty_snap = detector.get_client_snapshot("never-seen")
    assert empty_snap.score == 0
    assert empty_snap.severity == SEVERITY_NONE
    assert empty_snap.sufficient_samples is False

    for i in range(10):
        detector.evaluate_event(
            "ephemeral", f"{_high_entropy_label(i, 48)}.lab.test.", "A", "NXDOMAIN", "ALLOW"
        )
        clock.advance(0.1)
    assert detector.get_client_snapshot("ephemeral").severity == SEVERITY_HIGH

    clock.advance(120.0)
    expired_snap = detector.get_client_snapshot("ephemeral")
    assert expired_snap.features.event_count == 0
    assert expired_snap.severity == SEVERITY_NONE


def test_detector_validation_and_per_client_cooldown_isolation() -> None:
    with pytest.raises(ValueError, match="min_events"):
        AnomalyDetector(min_events=0)
    with pytest.raises(ValueError, match="alert_cooldown_seconds"):
        AnomalyDetector(alert_cooldown_seconds=-1)

    clock = FakeClock()
    detector = AnomalyDetector(
        window_seconds=300,
        min_events=10,
        alert_cooldown_seconds=60,
        clock=clock.now_mono,
        utc_now=clock.now_utc,
    )
    alerts_a = [
        detector.evaluate_event("client-a", f"{_high_entropy_label(i, 48)}.lab.test.", "A", "NXDOMAIN", "ALLOW")
        for i in range(10)
    ]
    alerts_b = [
        detector.evaluate_event("client-b", f"{_high_entropy_label(i, 48)}.lab.test.", "A", "NXDOMAIN", "ALLOW")
        for i in range(10)
    ]
    assert sum(a is not None for a in alerts_a) == 1
    assert sum(b is not None for b in alerts_b) == 1


@pytest.mark.asyncio
async def test_persist_alert_writes_open_row(tmp_path: Path) -> None:
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'persist.db').as_posix()}"
    engine, sessionmaker = create_engine_and_sessionmaker(db_url)
    clock = FakeClock()
    detector = AnomalyDetector(clock=clock.now_mono, utc_now=clock.now_utc)
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            client = Client(name="unit-node", token_hash="a" * 64)
            session.add(client)
            await session.commit()
            client_id = client.id

        alert_data = None
        for i in range(10):
            alert_data = (
                detector.evaluate_event(
                    client_id, f"{_high_entropy_label(i, 48)}.lab.test.", "A", "NXDOMAIN", "ALLOW"
                )
                or alert_data
            )
            clock.advance(0.1)
        assert alert_data is not None

        async with sessionmaker() as session:
            persisted = await detector.persist_alert(session, alert_data)
            assert persisted.id
            assert persisted.status == "open"

        async with sessionmaker() as session:
            stored = (await session.execute(select(AnomalyAlert))).scalar_one()
            assert stored.client_id == client_id
            assert stored.severity == SEVERITY_HIGH
            assert json.loads(stored.sample_names_json) == alert_data.sample_names
            assert json.loads(stored.indicator_json)["nxdomain_count"] == 10
    finally:
        await engine.dispose()


# --- 5. Resolver fault-isolation & blocked-query observation ----------------


class _StubUpstream:
    async def forward(self, raw_wire: bytes):
        req = dns.message.from_wire(raw_wire)
        resp = dns.message.make_response(req)
        resp.set_rcode(dns.rcode.NXDOMAIN)
        return resp, resp.to_wire(), 1.0


@pytest.mark.asyncio
async def test_resolver_survives_anomaly_evaluation_and_persistence_faults(
    tmp_path: Path, test_settings: Settings
) -> None:
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'faults.db').as_posix()}"
    engine, sessionmaker = create_engine_and_sessionmaker(db_url)
    degraded_flags: list[bool] = []
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            client = Client(name="fault-node", token_hash="b" * 64)
            session.add(client)
            await session.commit()
            await session.refresh(client)

        # Case 1: evaluate_event throws unexpected error -> wire response still succeeds, DB not marked degraded
        class _BrokenEvalDetector(AnomalyDetector):
            def evaluate_event(self, *args, **kwargs):
                raise RuntimeError("boom in eval")

        resolver_eval_fault = DNSResolver(
            PolicyEngine(),
            DNSCache(100, 5, 300),
            _StubUpstream(),
            CNAMEInspector(),
            sessionmaker,
            test_settings,
            storage_health_callback=degraded_flags.append,
            anomaly_detector=_BrokenEvalDetector(),
        )
        wire_q = dns.message.make_query("alpha.lab.test.", dns.rdatatype.A).to_wire()
        parsed_q = parse_dns_query(wire_q, test_settings.MAX_DOH_QUERY_BYTES)
        resp_wire = await resolver_eval_fault.handle_query(parsed_q, wire_q, client)
        assert dns.message.from_wire(resp_wire).rcode() == dns.rcode.NXDOMAIN
        assert degraded_flags[-1] is False

        # Case 2: persist_alert throws DB error -> wire response still succeeds AND storage marked degraded
        clock = FakeClock()

        class _BrokenPersistDetector(AnomalyDetector):
            async def persist_alert(self, session, alert_data):
                raise RuntimeError("simulated sqlite write failure")

        detector = _BrokenPersistDetector(
            min_events=2, clock=clock.now_mono, utc_now=clock.now_utc
        )
        resolver_persist_fault = DNSResolver(
            PolicyEngine(),
            DNSCache(100, 5, 300),
            _StubUpstream(),
            CNAMEInspector(),
            sessionmaker,
            test_settings,
            storage_health_callback=degraded_flags.append,
            anomaly_detector=detector,
        )
        for i in range(2):
            wq = dns.message.make_query(f"{_high_entropy_label(i, 48)}.lab.test.", dns.rdatatype.A).to_wire()
            pq = parse_dns_query(wq, test_settings.MAX_DOH_QUERY_BYTES)
            rw = await resolver_persist_fault.handle_query(pq, wq, client)
            assert dns.message.from_wire(rw).rcode() == dns.rcode.NXDOMAIN
            clock.advance(0.1)

        assert degraded_flags[-1] is True
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_resolver_records_policy_blocked_queries_in_anomaly_window(
    tmp_path: Path, test_settings: Settings
) -> None:
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'blocked.db').as_posix()}"
    engine, sessionmaker = create_engine_and_sessionmaker(db_url)
    clock = FakeClock()
    detector = AnomalyDetector(clock=clock.now_mono, utc_now=clock.now_utc)

    class _BlockStubPolicy:
        def evaluate(self, name, client_id, profile):
            return SimpleNamespace(
                action=BLOCK,
                reason_code="CUSTOM_BLOCK",
                policy_version_id=None,
                matched_rule_id=None,
            )

    policy = _BlockStubPolicy()
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            client = Client(name="block-node", token_hash="c" * 64)
            session.add(client)
            await session.commit()
            await session.refresh(client)

        resolver = DNSResolver(
            policy,
            DNSCache(100, 5, 300),
            _StubUpstream(),
            CNAMEInspector(),
            sessionmaker,
            test_settings,
            anomaly_detector=detector,
        )
        wq = dns.message.make_query("sub.blocked.test.", dns.rdatatype.A).to_wire()
        pq = parse_dns_query(wq, test_settings.MAX_DOH_QUERY_BYTES)
        rw = await resolver.handle_query(pq, wq, client)
        assert dns.message.from_wire(rw).rcode() == dns.rcode.NOERROR

        window = detector.window_store.get_window(client.id)
        assert len(window) == 1
        assert window[0].decision == "BLOCK"
        assert window[0].qname == "sub.blocked.test."
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_resolver_records_upstream_error_in_anomaly_window(
    tmp_path: Path, test_settings: Settings
) -> None:
    class _TimeoutUpstream:
        async def forward(self, raw_wire: bytes):
            raise UpstreamTimeoutError("upstream timed out")

    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'upstream_err.db').as_posix()}"
    engine, sessionmaker = create_engine_and_sessionmaker(db_url)
    clock = FakeClock()
    detector = AnomalyDetector(clock=clock.now_mono, utc_now=clock.now_utc)
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            client = Client(name="err-node", token_hash="d" * 64)
            session.add(client)
            await session.commit()
            await session.refresh(client)

        resolver = DNSResolver(
            PolicyEngine(),
            DNSCache(100, 5, 300),
            _TimeoutUpstream(),
            CNAMEInspector(),
            sessionmaker,
            test_settings,
            anomaly_detector=detector,
        )
        wq = dns.message.make_query("timeout.lab.test.", dns.rdatatype.A).to_wire()
        pq = parse_dns_query(wq, test_settings.MAX_DOH_QUERY_BYTES)
        rw = await resolver.handle_query(pq, wq, client)
        assert dns.message.from_wire(rw).rcode() == dns.rcode.SERVFAIL

        window = detector.window_store.get_window(client.id)
        assert len(window) == 1
        assert window[0].decision == "ERROR"
        assert window[0].rcode == "SERVFAIL"
    finally:
        await engine.dispose()


# --- 6. End-to-end DoH integration via httpx.ASGITransport ------------------


@pytest.mark.asyncio
async def test_doh_end_to_end_persists_anomaly_alert_without_quarantining_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "doh_e2e.db"
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("ANOMALY_WINDOW_SECONDS", "300")
    monkeypatch.setenv("ANOMALY_MIN_EVENTS", "10")
    monkeypatch.setenv("CLIENT_RATE_LIMIT_RPS", "500")
    monkeypatch.setenv("CLIENT_RATE_LIMIT_BURST", "500")
    get_settings.cache_clear()

    test_app = create_app()
    try:
        async with lifespan(test_app):
            assert test_app.state.anomaly_detector is test_app.state.resolver.anomaly_detector

            async def _mock_forward(raw_wire: bytes):
                query_msg = dns.message.from_wire(raw_wire)
                reply_msg = dns.message.make_response(query_msg)
                reply_msg.set_rcode(dns.rcode.NXDOMAIN)
                return reply_msg, reply_msg.to_wire(), 1.5

            monkeypatch.setattr(test_app.state.upstream, "forward", _mock_forward)

            async with test_app.state.sessionmaker() as session:
                enrolled_client, token = await test_app.state.auth.enroll_client(
                    session, name="lab-sensor-01", profile="balanced"
                )
                client_id = enrolled_client.id

            transport = httpx.ASGITransport(app=test_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://sinkmesh.test") as http:
                for i in range(15):
                    qname = f"{_high_entropy_label(i, 48)}.lab.test."
                    wire = dns.message.make_query(qname, dns.rdatatype.A).to_wire()
                    response = await http.post(
                        f"/doh/{token}/dns-query",
                        content=wire,
                        headers={
                            "content-type": "application/dns-message",
                            "accept": "application/dns-message",
                        },
                    )
                    assert response.status_code == 200
                    parsed_reply = dns.message.from_wire(response.content)
                    assert parsed_reply.rcode() == dns.rcode.NXDOMAIN

            async with test_app.state.sessionmaker() as session:
                alerts = (
                    await session.execute(
                        select(AnomalyAlert).where(AnomalyAlert.client_id == client_id)
                    )
                ).scalars().all()
                assert len(alerts) == 1
                alert = alerts[0]
                assert alert.severity == SEVERITY_HIGH
                assert alert.score >= 75
                assert alert.status == "open"
                indicators = json.loads(alert.indicator_json)
                samples = json.loads(alert.sample_names_json)
                assert len(samples) == 5
                assert "malware detected" not in indicators["explanation"].lower()
                assert "do not auto-quarantine" in indicators["recommended_action"].lower()

                events = (
                    await session.execute(
                        select(QueryEvent).where(QueryEvent.client_id == client_id)
                    )
                ).scalars().all()
                assert len(events) == 15

                refreshed_client = (
                    await session.execute(select(Client).where(Client.id == client_id))
                ).scalar_one()
                assert refreshed_client.status == "active"
                assert refreshed_client.profile == "balanced"
    finally:
        get_settings.cache_clear()
