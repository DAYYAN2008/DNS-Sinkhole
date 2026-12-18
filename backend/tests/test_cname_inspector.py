from __future__ import annotations

import dns.message
import dns.rrset

from backend.dns_engine.cname_inspector import inspect_cname_chain
from backend.security.policy_engine import CompiledRule as R, PolicyEngine, PolicySnapshot


def engine(*rules):
    return PolicyEngine(PolicySnapshot(3, 1, tuple(rules)))


def chain(*names, final_ip="192.0.2.1"):
    r = dns.message.make_response(dns.message.make_query(names[0], "A"))
    for a, b in zip(names, names[1:]):
        r.answer.append(dns.rrset.from_text(a, 60, "IN", "CNAME", b))
    if final_ip:
        r.answer.append(dns.rrset.from_text(names[-1], 60, "IN", "A", final_ip))
    return r


def test_clean_chain_ok():
    res = inspect_cname_chain("a.test.", chain("a.test.", "b.test.", "c.test."), engine(), "c1", "balanced")
    assert (res.status, res.hops, res.matched_alias) == ("ok", 2, None)


def test_no_cname_ok():
    assert inspect_cname_chain("a.test.", chain("a.test."), engine(), "c1", "balanced").status == "ok"


def test_blocked_alias_reports_alias_and_decision():
    eng = engine(R.compile("r1", "tracker.test.", "suffix", "block", category="tracker"))
    res = inspect_cname_chain("A.test.", chain("a.test.", "b.test.", "x.tracker.test."), eng, "c1", "balanced")
    assert res.status == "blocked" and str(res.matched_alias) == "x.tracker.test."
    assert (res.decision.matched_rule_id, res.decision.policy_version_id) == ("r1", 3)


def test_quarantined_client_does_not_block_every_alias():
    res = inspect_cname_chain("a.test.", chain("a.test.", "b.test."), engine(), "c1", "quarantined")
    assert res.status == "ok"


def test_cycle_invalid():
    res = inspect_cname_chain("a.test.", chain("a.test.", "b.test.", "a.test.", final_ip=None), engine(), "c1")
    assert res.status == "invalid"


def test_hop_limit():
    ok = [f"h{i}.test." for i in range(11)]       # 10 hops
    assert inspect_cname_chain(ok[0], chain(*ok), engine(), "c1").status == "ok"
    long = [f"h{i}.test." for i in range(12)]     # 11 hops
    assert inspect_cname_chain(long[0], chain(*long), engine(), "c1").status == "invalid"
