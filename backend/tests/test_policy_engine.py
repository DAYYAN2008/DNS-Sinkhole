from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend.security.policy_engine import CompiledRule as R, PolicyEngine, PolicySnapshot

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def ev(rules, qname="www.example.test.", client="c1", profile="balanced"):
    return PolicyEngine(PolicySnapshot(1, 1, tuple(rules))).evaluate(qname, client, profile, NOW)


def test_suffix_label_boundary():
    r = R.compile("r", "example.test.", "suffix", "block")
    assert ev([r], "example.test.").action == "BLOCK"
    assert ev([r], "a.b.example.test.").action == "BLOCK"
    d = ev([r], "notexample.test.")
    assert (d.action, d.reason_code, d.decision_source) == ("ALLOW", "DEFAULT_ALLOW", "default")


def test_exact_does_not_match_subdomain():
    assert ev([R.compile("r", "example.test.", "exact", "block")]).action == "ALLOW"


def test_rule_domain_is_normalized():
    assert ev([R.compile("r", "WWW.Example.TEST", "exact", "block")]).action == "BLOCK"


def test_deeper_suffix_wins():
    rules = [R.compile("a", "example.test.", "suffix", "block"),
             R.compile("b", "www.example.test.", "suffix", "allow")]
    d = ev(rules)
    assert (d.action, d.matched_rule_id, d.reason_code) == ("ALLOW", "b", "MATCHED_ALLOW_RULE")


def test_exact_beats_suffix_same_depth():
    rules = [R.compile("s", "www.example.test.", "suffix", "block", priority=99),
             R.compile("e", "www.example.test.", "exact", "allow")]
    assert ev(rules).matched_rule_id == "e"


def test_client_rule_beats_global():
    rules = [R.compile("g", "example.test.", "suffix", "block", priority=100),
             R.compile("c", "example.test.", "suffix", "allow", client_id="c1")]
    d = ev(rules, "example.test.")
    assert (d.matched_rule_id, d.decision_source) == ("c", "client_rule")
    assert ev(rules, "example.test.", client="other").matched_rule_id == "g"


def test_priority_and_deny_tiebreak():
    rules = [R.compile("lo", "example.test.", "suffix", "block", priority=1),
             R.compile("hi", "example.test.", "suffix", "allow", priority=2)]
    assert ev(rules, "example.test.").matched_rule_id == "hi"
    tie = [R.compile("a", "example.test.", "suffix", "allow"),
           R.compile("b", "example.test.", "suffix", "block")]
    assert ev(tie, "example.test.").matched_rule_id == "b"


def test_expired_and_disabled_ignored():
    rules = [R.compile("x", "example.test.", "suffix", "block", expires_at=NOW),
             R.compile("y", "example.test.", "suffix", "block", enabled=False)]
    assert ev(rules, "example.test.").action == "ALLOW"
    live = R.compile("z", "example.test.", "suffix", "block", expires_at=NOW + timedelta(seconds=1))
    assert ev([live], "example.test.").action == "BLOCK"


def test_profile_observe_ignores_global_category_blocks():
    rules = [R.compile("g", "ads.test.", "suffix", "block", category="ads"),
             R.compile("cu", "mine.test.", "suffix", "block", category="custom"),
             R.compile("cl", "cl.test.", "suffix", "block", category="ads", client_id="c1")]
    assert ev(rules, "ads.test.", profile="observe").action == "ALLOW"
    assert ev(rules, "mine.test.", profile="observe").action == "BLOCK"
    assert ev(rules, "cl.test.", profile="observe").action == "BLOCK"


def test_profile_balanced_vs_strict():
    rules = [R.compile("s", "strict.test.", "suffix", "block", category="strict")]
    assert ev(rules, "strict.test.", profile="balanced").action == "ALLOW"
    assert ev(rules, "strict.test.", profile="strict").action == "BLOCK"


def test_profile_quarantined():
    allow = R.compile("a", "ok.test.", "suffix", "allow", client_id="c1")
    d = ev([allow], "other.test.", profile="quarantined")
    assert (d.action, d.reason_code, d.decision_source) == ("BLOCK", "CLIENT_QUARANTINED", "profile")
    assert ev([allow], "ok.test.", profile="quarantined").action == "ALLOW"


def test_snapshot_swap_and_immutability():
    eng = PolicyEngine()
    assert eng.evaluate("a.test.", "c").policy_version_id is None
    eng.swap_snapshot(PolicySnapshot(7, 3, (R.compile("r", "a.test.", "exact", "block"),)))
    d = eng.evaluate("a.test.", "c")
    assert d.action == "BLOCK" and d.policy_version_id == 7
    with pytest.raises(Exception):
        d.action = "ALLOW"  # type: ignore[misc]


@pytest.mark.asyncio
async def test_load_active_from_db_and_seed():
    from backend.database.init_db import init_db
    from backend.database.session import create_engine_and_sessionmaker
    from backend.security.demo_seed import seed_default_policy

    engine, sm = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    try:
        await init_db(engine)
        eng = PolicyEngine()
        async with sm() as s:
            assert (await eng.load_active_from_db(s)).rules == ()
            await seed_default_policy(s)
            await seed_default_policy(s)  # idempotent
            snap = await eng.load_active_from_db(s)
        assert snap.version_number == 1 and len(snap.rules) == 2
        assert eng.evaluate("x.ads.lab.test.", "c").action == "BLOCK"
    finally:
        await engine.dispose()
