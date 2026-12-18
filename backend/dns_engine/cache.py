"""Positive-only LRU TTL cache (Phase 3)."""

from __future__ import annotations

import copy
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

import dns.message
import dns.rcode
import dns.rdatatype

# (canonical_qname, qtype, qclass, dnssec_ok, checking_disabled)
CacheKey = tuple[str, int, int, bool, bool]


@dataclass(slots=True)
class _Entry:
    response: dns.message.Message
    inserted_at: float
    lifetime: int


class DNSCache:
    def __init__(self, max_entries: int = 2000, min_ttl: int = 5, max_ttl: int = 3600,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.max_entries = max_entries
        self.min_ttl = min_ttl
        self.max_ttl = max_ttl
        self._clock = clock
        self._data: OrderedDict[CacheKey, _Entry] = OrderedDict()
        self.hits = 0
        self.misses = 0
        self.evictions = 0

    @staticmethod
    def is_cacheable(response: dns.message.Message) -> bool:
        return response.rcode() == dns.rcode.NOERROR and len(response.answer) > 0

    def put(self, key: CacheKey, response: dns.message.Message) -> bool:
        if not self.is_cacheable(response):
            return False
        ttl = min(rrset.ttl for rrset in response.answer)
        lifetime = max(self.min_ttl, min(ttl, self.max_ttl))
        self._data[key] = _Entry(copy.deepcopy(response), self._clock(), lifetime)
        self._data.move_to_end(key)
        while len(self._data) > self.max_entries:
            self._data.popitem(last=False)
            self.evictions += 1
        return True

    def get(self, key: CacheKey, query_id: int) -> dns.message.Message | None:
        entry = self._data.get(key)
        if entry is None:
            self.misses += 1
            return None
        elapsed = self._clock() - entry.inserted_at
        if elapsed >= entry.lifetime:
            del self._data[key]
            self.misses += 1
            return None
        self._data.move_to_end(key)
        self.hits += 1
        result = copy.deepcopy(entry.response)
        result.id = query_id
        age = int(elapsed)
        for section in (result.answer, result.authority, result.additional):
            for rrset in section:
                if rrset.rdtype == dns.rdatatype.OPT:
                    continue
                rrset.ttl = max(0, rrset.ttl - age)
        return result

    def stats(self) -> dict:
        total = self.hits + self.misses
        return {
            "entries": len(self._data), "max_entries": self.max_entries,
            "hits": self.hits, "misses": self.misses, "evictions": self.evictions,
            "hit_ratio": self.hits / total if total else 0.0,
        }

    def clear(self) -> None:
        self._data.clear()
