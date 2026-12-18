from __future__ import annotations

import dns.message
import dns.rcode
import dns.rrset

from backend.dns_engine.cache import DNSCache


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def key(name="a.test."):
    return (name, 1, 1, False, False)


def resp(name="a.test.", ttl=60, rcode=dns.rcode.NOERROR, answer=True):
    q = dns.message.make_query(name, "A")
    r = dns.message.make_response(q)
    r.set_rcode(rcode)
    if answer:
        r.answer.append(dns.rrset.from_text(name, ttl, "IN", "A", "192.0.2.1"))
        r.additional.append(dns.rrset.from_text("ns.test.", ttl, "IN", "A", "192.0.2.2"))
    return r


def test_hit_decrements_ttl_and_sets_id():
    clock = Clock()
    c = DNSCache(clock=clock)
    assert c.get(key(), 1) is None
    assert c.put(key(), resp(ttl=60))
    clock.t += 10.9
    hit = c.get(key(), 0xBEEF)
    assert hit.id == 0xBEEF
    assert hit.answer[0].ttl == 50 and hit.additional[0].ttl == 50
    assert c.get(key(), 1).id == 1  # stored copy untouched by earlier mutation


def test_expiry_after_lifetime_and_clamping():
    clock = Clock()
    c = DNSCache(clock=clock, min_ttl=5, max_ttl=100)
    c.put(key("a.test."), resp(ttl=1))      # clamped up to 5
    c.put(key("b.test."), resp("b.test.", ttl=9999))  # clamped down to 100
    clock.t += 4
    assert c.get(key("a.test."), 1) is not None
    clock.t += 1
    assert c.get(key("a.test."), 1) is None
    assert c.stats()["entries"] == 1
    clock.t += 94.9
    assert c.get(key("b.test."), 1).answer[0].ttl == 9999 - 99
    clock.t += 10
    assert c.get(key("b.test."), 1) is None


def test_lru_eviction():
    c = DNSCache(max_entries=2, clock=Clock())
    c.put(key("a.test."), resp("a.test."))
    c.put(key("b.test."), resp("b.test."))
    c.get(key("a.test."), 1)  # a is now most recent
    c.put(key("c.test."), resp("c.test."))
    assert c.get(key("b.test."), 1) is None
    assert c.get(key("a.test."), 1) is not None
    assert c.stats()["evictions"] == 1


def test_only_positive_responses_cached():
    c = DNSCache(clock=Clock())
    assert not c.put(key(), resp(rcode=dns.rcode.SERVFAIL))
    assert not c.put(key(), resp(rcode=dns.rcode.NXDOMAIN))
    assert not c.put(key(), resp(answer=False))  # NODATA
    assert c.stats()["entries"] == 0


def test_stats_hit_ratio_and_clear():
    c = DNSCache(clock=Clock())
    assert c.stats()["hit_ratio"] == 0.0
    c.get(key(), 1)
    c.put(key(), resp())
    c.get(key(), 1)
    s = c.stats()
    assert (s["hits"], s["misses"], s["entries"], s["max_entries"], s["hit_ratio"]) == (1, 1, 1, 2000, 0.5)
    c.clear()
    assert c.stats()["entries"] == 0
