"""CNAME chain inspection (Phase 3): block responses whose alias targets are blocked."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

import dns.message
import dns.name
import dns.rdatatype

from backend.dns_engine.parser import normalize_domain
from backend.security.policy_engine import BLOCK, PolicyDecision, PolicyEngine

MAX_HOPS = 10


@dataclass(frozen=True, slots=True)
class CNAMEInspectionResult:
    status: str  # "ok" | "blocked" | "invalid"
    matched_alias: dns.name.Name | None = None
    decision: PolicyDecision | None = None
    hops: int = 0


def inspect_cname_chain(qname: str | dns.name.Name, response: dns.message.Message,
                        policy_engine: PolicyEngine, client_id: str,
                        client_profile: str = "balanced",
                        now: datetime | None = None) -> CNAMEInspectionResult:
    mapping: dict[dns.name.Name, dns.name.Name] = {}
    for rrset in response.answer:
        if rrset.rdtype == dns.rdatatype.CNAME:
            for rdata in rrset:
                mapping[normalize_domain(rrset.name)] = normalize_domain(rdata.target)
    # A quarantined client's default-deny applies to the query name only;
    # aliases are judged on explicit rules.
    profile = "strict" if client_profile == "quarantined" else client_profile
    current = normalize_domain(qname)
    visited: set[dns.name.Name] = set()
    hops = 0
    while current in mapping:
        if current in visited:
            return CNAMEInspectionResult("invalid", hops=hops)
        visited.add(current)
        hops += 1
        if hops > MAX_HOPS:
            return CNAMEInspectionResult("invalid", hops=hops)
        current = mapping[current]
        decision = policy_engine.evaluate(current, client_id, profile, now)
        if decision.action == BLOCK:
            return CNAMEInspectionResult("blocked", current, decision, hops)
    return CNAMEInspectionResult("ok", hops=hops)


class CNAMEInspector:
    """Thin injectable wrapper around :func:`inspect_cname_chain`."""

    def inspect(self, qname, response, policy_engine, client_id, client_profile="balanced",
                now=None) -> CNAMEInspectionResult:
        return inspect_cname_chain(qname, response, policy_engine, client_id, client_profile, now)
