"""Immutable policy snapshots and deterministic evaluation (Phase 3)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

import dns.name
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import PolicyRule, PolicyVersion, utc_now
from backend.dns_engine.parser import normalize_domain

ALLOW = "ALLOW"
BLOCK = "BLOCK"


@dataclass(frozen=True, slots=True)
class CompiledRule:
    id: str
    name: dns.name.Name
    match_type: str  # "exact" | "suffix"
    action: str  # "allow" | "block"
    category: str
    client_id: str | None = None
    priority: int = 0
    expires_at: datetime | None = None
    enabled: bool = True

    @classmethod
    def compile(cls, id: str, domain: str | dns.name.Name, match_type: str, action: str,  # noqa: A002
                category: str = "custom", client_id: str | None = None, priority: int = 0,
                expires_at: datetime | None = None, enabled: bool = True) -> "CompiledRule":
        return cls(id, normalize_domain(domain), match_type, action.lower(), category,
                   client_id, priority, expires_at, enabled)


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    version_id: int | None
    version_number: int | None
    rules: tuple[CompiledRule, ...] = ()


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    action: str
    reason_code: str
    matched_rule_id: str | None
    matched_domain: str | None
    category: str | None
    policy_version_id: int | None
    decision_source: str


def domain_matches(qname: dns.name.Name, rule_name: dns.name.Name, match_type: str) -> bool:
    if match_type == "exact":
        return qname == rule_name
    if match_type == "suffix":
        return qname == rule_name or qname.is_subdomain(rule_name)
    return False


def _rank(rule: CompiledRule) -> tuple[int, int, int, int, int]:
    return (
        len(rule.name.labels),
        1 if rule.match_type == "exact" else 0,
        1 if rule.client_id is not None else 0,
        rule.priority,
        1 if rule.action == "block" else 0,
    )


def evaluate_snapshot(snapshot: PolicySnapshot, qname: str | dns.name.Name, client_id: str,
                      client_profile: str = "balanced", now: datetime | None = None) -> PolicyDecision:
    qn = normalize_domain(qname)
    now = now or utc_now()
    best: CompiledRule | None = None
    best_key = None
    for rule in snapshot.rules:
        if not rule.enabled or (rule.expires_at is not None and rule.expires_at <= now):
            continue
        if rule.client_id is not None and rule.client_id != client_id:
            continue
        if client_profile == "observe" and (
            rule.action == "block" and rule.client_id is None and rule.category != "custom"
        ):
            continue
        if client_profile not in ("strict", "quarantined", "observe") and rule.category == "strict":
            continue
        if client_profile == "observe" and rule.category == "strict":
            continue
        if not domain_matches(qn, rule.name, rule.match_type):
            continue
        key = _rank(rule)
        if best_key is None or key > best_key:
            best, best_key = rule, key

    vid = snapshot.version_id
    if best is not None:
        blocked = best.action == "block"
        return PolicyDecision(
            BLOCK if blocked else ALLOW,
            "MATCHED_BLOCK_RULE" if blocked else "MATCHED_ALLOW_RULE",
            best.id, best.name.to_text(), best.category, vid,
            "client_rule" if best.client_id is not None else "global_rule",
        )
    if client_profile == "quarantined":
        return PolicyDecision(BLOCK, "CLIENT_QUARANTINED", None, None, None, vid, "profile")
    return PolicyDecision(ALLOW, "DEFAULT_ALLOW", None, None, None, vid, "default")


class PolicyEngine:
    def __init__(self, snapshot: PolicySnapshot | None = None) -> None:
        self._snapshot = snapshot or PolicySnapshot(None, None, ())

    @property
    def snapshot(self) -> PolicySnapshot:
        return self._snapshot

    def swap_snapshot(self, snapshot: PolicySnapshot) -> None:
        self._snapshot = snapshot  # single reference assignment: atomic

    def evaluate(self, qname: str | dns.name.Name, client_id: str, client_profile: str = "balanced",
                 now: datetime | None = None) -> PolicyDecision:
        return evaluate_snapshot(self._snapshot, qname, client_id, client_profile, now)

    async def load_active_from_db(self, session: AsyncSession) -> PolicySnapshot:
        version = (await session.execute(
            select(PolicyVersion).where(PolicyVersion.is_active.is_(True))
            .order_by(PolicyVersion.version_number.desc()).limit(1)
        )).scalar_one_or_none()
        if version is None:
            snapshot = PolicySnapshot(None, None, ())
        else:
            rows = (await session.execute(
                select(PolicyRule).where(PolicyRule.version_id == version.id).order_by(PolicyRule.id)
            )).scalars()
            snapshot = PolicySnapshot(version.id, version.version_number, tuple(
                CompiledRule.compile(r.id, r.domain, r.match_type, r.action, r.category,
                                     r.client_id, r.priority, r.expires_at, r.enabled)
                for r in rows
            ))
        self.swap_snapshot(snapshot)
        return snapshot
