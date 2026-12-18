"""Deterministic DNS fixtures for offline tests (reserved .test names only)."""

from __future__ import annotations

import dns.message
import dns.rdatatype

FIXED_QUERY_ID = 0x1234


def make_query(name: str = "www.example.test.", rdtype: str = "A", **kwargs) -> dns.message.Message:
    query = dns.message.make_query(name, dns.rdatatype.from_text(rdtype), **kwargs)
    query.id = FIXED_QUERY_ID
    return query
