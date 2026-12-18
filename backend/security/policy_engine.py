"""Immutable policy snapshots, versioning, shadow evaluation, and deterministic matching."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import dns.name
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import PolicyRule, PolicyVersion, utc_now
from backend.dns_engine.parser import normalize_domain

ALLOW = "ALLOW"
BLOCK = "BLOCK"
_VALID_MATCH_TYPES = frozenset({"exact", "suffix"})
_VALID_ACTIONS = frozenset({"allow", "block"})


class PolicyVersionNotFoundError(LookupError):
    """Raised when a requested policy version does not exist in storage."""


@dataclass(frozen=True, slots=True)
class PolicyRuleSpec:
    """Validated input specification for creating an immutable policy version rule."""

    domain: str
    match_type: str = "suffix"
    action: str = "block"
    category: str = "custom"
    client_id: str | None = None
    priority: int = 0
    expires_at: datetime | None = None
    reason: str | None = None
    enabled: bool = True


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


async def _compile_snapshot_for_version(
    session: AsyncSession, version: PolicyVersion
) -> PolicySnapshot:
    rows = (
        await session.execute(
            select(PolicyRule).where(PolicyRule.version_id == version.id).order_by(PolicyRule.id)
        )
    ).scalars()
    return PolicySnapshot(
        version.id,
        version.version_number,
        tuple(
            CompiledRule.compile(
                r.id,
                r.domain,
                r.match_type,
                r.action,
                r.category,
                r.client_id,
                r.priority,
                r.expires_at,
                r.enabled,
            )
            for r in rows
        ),
    )


async def load_version_from_db(session: AsyncSession, version_id: int) -> PolicySnapshot:
    """Load and compile an arbitrary ``PolicyVersion`` by ID without activating it."""
    version = (
        await session.execute(select(PolicyVersion).where(PolicyVersion.id == version_id))
    ).scalar_one_or_none()
    if version is None:
        raise PolicyVersionNotFoundError(f"Policy version {version_id} not found")
    return await _compile_snapshot_for_version(session, version)


def _normalize_rule_input(item: Any) -> dict[str, Any]:
    is_map = isinstance(item, Mapping)
    getter = (lambda k, default=None: item.get(k, default)) if is_map else (lambda k, default=None: getattr(item, k, default))

    raw_domain = getter("domain")
    if raw_domain is None and not is_map:
        raw_domain = getattr(item, "name", None)
    if raw_domain is None or (isinstance(raw_domain, str) and not raw_domain.strip()):
        raise ValueError("Policy rule domain must be non-empty")

    qn = normalize_domain(raw_domain)
    if qn == dns.name.root:
        raise ValueError("Policy rule domain cannot be the DNS root")

    raw_match_type = getter("match_type")
    match_type = str(raw_match_type or "").strip().lower()
    if match_type not in _VALID_MATCH_TYPES:
        raise ValueError(f"Invalid match_type {raw_match_type!r}; expected 'exact' or 'suffix'")

    raw_action = getter("action")
    action = str(raw_action or "").strip().lower()
    if action not in _VALID_ACTIONS:
        raise ValueError(f"Invalid action {raw_action!r}; expected 'allow' or 'block'")

    raw_category = getter("category", "custom")
    category = str(raw_category or "custom").strip() or "custom"
    enabled_val = getter("enabled", True)

    return {
        "domain": qn.to_text(),
        "match_type": match_type,
        "action": action,
        "category": category,
        "client_id": getter("client_id", None),
        "priority": int(getter("priority", 0) or 0),
        "expires_at": getter("expires_at", None),
        "reason": getter("reason", None),
        "enabled": True if enabled_val is None else bool(enabled_val),
    }


async def create_policy_version(
    session: AsyncSession,
    description: str = "",
    rules: Sequence[PolicyRuleSpec | Mapping[str, Any] | Any] = (),
    created_by: str = "system",
) -> PolicyVersion:
    """Validate rules and persist a new inactive ``PolicyVersion`` draft (max + 1)."""
    validated_rules = [_normalize_rule_input(rule) for rule in rules]
    current_max = (
        await session.execute(select(func.max(PolicyVersion.version_number)))
    ).scalar_one_or_none()
    next_version_number = int(current_max or 0) + 1

    version = PolicyVersion(
        version_number=next_version_number,
        description=description,
        created_by=created_by,
        is_active=False,
    )
    session.add(version)
    await session.flush()

    for spec in validated_rules:
        session.add(PolicyRule(version_id=version.id, **spec))

    await session.commit()
    await session.refresh(version)
    return version


async def activate_policy_version(
    session: AsyncSession,
    version_id: int,
    policy_engine: "PolicyEngine | None" = None,
) -> PolicySnapshot:
    """Atomically mark ``version_id`` active in DB and swap in-memory snapshot if provided."""
    snapshot = await load_version_from_db(session, version_id)
    await session.execute(
        update(PolicyVersion).where(PolicyVersion.is_active.is_(True)).values(is_active=False)
    )
    await session.execute(
        update(PolicyVersion).where(PolicyVersion.id == version_id).values(is_active=True)
    )
    await session.commit()
    if policy_engine is not None:
        policy_engine.swap_snapshot(snapshot)
    return snapshot


class PolicyEngine:
    def __init__(
        self,
        snapshot: PolicySnapshot | None = None,
        shadow_snapshot: PolicySnapshot | None = None,
    ) -> None:
        self._snapshot = snapshot or PolicySnapshot(None, None, ())
        self._shadow_snapshot: PolicySnapshot | None = shadow_snapshot

    @property
    def snapshot(self) -> PolicySnapshot:
        return self._snapshot

    @property
    def shadow_snapshot(self) -> PolicySnapshot | None:
        return self._shadow_snapshot

    def swap_snapshot(self, snapshot: PolicySnapshot) -> None:
        self._snapshot = snapshot  # single reference assignment: atomic

    def set_shadow_snapshot(self, snapshot: PolicySnapshot) -> None:
        self._shadow_snapshot = snapshot  # single reference assignment: atomic

    def clear_shadow_snapshot(self) -> None:
        self._shadow_snapshot = None

    def evaluate(self, qname: str | dns.name.Name, client_id: str, client_profile: str = "balanced",
                 now: datetime | None = None) -> PolicyDecision:
        return evaluate_snapshot(self._snapshot, qname, client_id, client_profile, now)

    def evaluate_shadow(
        self,
        qname: str | dns.name.Name,
        client_id: str,
        client_profile: str = "balanced",
        now: datetime | None = None,
    ) -> PolicyDecision | None:
        shadow = self._shadow_snapshot
        if shadow is None:
            return None
        return evaluate_snapshot(shadow, qname, client_id, client_profile, now)

    async def load_active_from_db(self, session: AsyncSession) -> PolicySnapshot:
        version = (await session.execute(
            select(PolicyVersion).where(PolicyVersion.is_active.is_(True))
            .order_by(PolicyVersion.version_number.desc()).limit(1)
        )).scalar_one_or_none()
        if version is None:
            snapshot = PolicySnapshot(None, None, ())
        else:
            snapshot = await _compile_snapshot_for_version(session, version)
        self.swap_snapshot(snapshot)
        return snapshot

    async def load_version_from_db(self, session: AsyncSession, version_id: int) -> PolicySnapshot:
        return await load_version_from_db(session, version_id)

    async def create_policy_version(
        self,
        session: AsyncSession,
        description: str = "",
        rules: Sequence[PolicyRuleSpec | Mapping[str, Any] | Any] = (),
        created_by: str = "system",
    ) -> PolicyVersion:
        return await create_policy_version(session, description, rules, created_by)

    async def activate_policy_version(self, session: AsyncSession, version_id: int) -> PolicySnapshot:
        return await activate_policy_version(session, version_id, policy_engine=self)
