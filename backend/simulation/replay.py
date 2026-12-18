"""Policy Time Machine: deterministic historical replay & shadow impact summaries (Phase 5)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import Client, PolicyVersion, QueryEvent, utc_now
from backend.dns_engine.parser import normalize_domain
from backend.security.policy_engine import (
    ALLOW,
    BLOCK,
    PolicySnapshot,
    PolicyVersionNotFoundError,
    evaluate_snapshot,
    load_version_from_db,
)

CHANGE_ALLOW_TO_BLOCK = "ALLOW->BLOCK"
CHANGE_BLOCK_TO_ALLOW = "BLOCK->ALLOW"


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class ClientImpact:
    """Per-client impact breakdown comparing baseline vs candidate/shadow policy."""

    client_id: str
    client_name: str
    total_events: int
    unchanged: int
    newly_blocked: int
    newly_allowed: int

    def __getitem__(self, key: str) -> Any:
        return getattr(self, key)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ChangedDomainImpact:
    """Aggregated flip count and candidate rule attribution for a changed QNAME."""

    qname: str
    change_type: str
    count: int
    matched_rule_id: str | None
    reason_code: str

    def __getitem__(self, key: str) -> Any:
        return getattr(self, key)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class PolicyReplayResult:
    """Full deterministic replay outcome for a candidate policy version."""

    baseline_policy_version: int | None
    candidate_policy_version: int
    total_events: int
    unchanged: int
    newly_blocked: int
    newly_allowed: int
    affected_clients: int
    client_impacts: list[ClientImpact]
    top_changed_domains: list[ChangedDomainImpact]
    generated_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class _ImpactAccumulator:
    """Shared deterministic aggregator for historical replay and live shadow summaries."""

    def __init__(self) -> None:
        self.total_events = 0
        self.unchanged = 0
        self.newly_blocked = 0
        self.newly_allowed = 0
        self._clients: dict[str, list[Any]] = {}
        self._domains: dict[tuple[str, str], list[Any]] = {}

    def add(
        self,
        *,
        client_id: str,
        client_name: str,
        qname: str,
        baseline_action: str,
        candidate_action: str,
        matched_rule_id: str | None,
        reason_code: str,
    ) -> None:
        self.total_events += 1
        bucket = self._clients.get(client_id)
        if bucket is None:
            # [client_name, total, unchanged, newly_blocked, newly_allowed]
            bucket = [client_name, 0, 0, 0, 0]
            self._clients[client_id] = bucket
        bucket[1] += 1

        if baseline_action == candidate_action:
            self.unchanged += 1
            bucket[2] += 1
            return

        if baseline_action == ALLOW and candidate_action == BLOCK:
            self.newly_blocked += 1
            bucket[3] += 1
            change_type = CHANGE_ALLOW_TO_BLOCK
        else:
            self.newly_allowed += 1
            bucket[4] += 1
            change_type = CHANGE_BLOCK_TO_ALLOW

        key = (qname, change_type)
        dom = self._domains.get(key)
        if dom is None:
            self._domains[key] = [1, matched_rule_id, reason_code]
        else:
            dom[0] += 1
            dom[1] = matched_rule_id
            dom[2] = reason_code

    def build_client_impacts(self) -> list[ClientImpact]:
        impacts = [
            ClientImpact(
                client_id=cid,
                client_name=vals[0],
                total_events=vals[1],
                unchanged=vals[2],
                newly_blocked=vals[3],
                newly_allowed=vals[4],
            )
            for cid, vals in self._clients.items()
        ]
        impacts.sort(
            key=lambda item: (
                -(item.newly_blocked + item.newly_allowed),
                -item.total_events,
                item.client_id,
            )
        )
        return impacts

    def build_top_changed_domains(self, top_n: int = 20) -> list[ChangedDomainImpact]:
        if top_n <= 0:
            return []
        changed = [
            ChangedDomainImpact(
                qname=qname,
                change_type=change_type,
                count=vals[0],
                matched_rule_id=vals[1],
                reason_code=vals[2],
            )
            for (qname, change_type), vals in self._domains.items()
        ]
        changed.sort(key=lambda item: (-item.count, item.qname, item.change_type))
        return changed[:top_n]


async def replay_historical_events(
    session: AsyncSession,
    candidate_version_id: int,
    since: datetime,
    until: datetime,
    client_id: str | None = None,
    top_n: int = 20,
) -> PolicyReplayResult:
    """ deterministically replay stored DNS decisions against ``candidate_version_id`` offline."""
    candidate_snapshot = await load_version_from_db(session, candidate_version_id)
    active_baseline_id = (
        await session.execute(
            select(PolicyVersion.id)
            .where(PolicyVersion.is_active.is_(True))
            .order_by(PolicyVersion.version_number.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    since_utc = _ensure_utc(since)
    until_utc = _ensure_utc(until)

    stmt = (
        select(
            QueryEvent.qname,
            QueryEvent.decision,
            QueryEvent.received_at,
            QueryEvent.policy_version_id,
            Client.id,
            Client.name,
            Client.profile,
        )
        .join(Client, QueryEvent.client_id == Client.id)
        .where(
            QueryEvent.received_at >= since_utc,
            QueryEvent.received_at <= until_utc,
            QueryEvent.decision.in_((ALLOW, BLOCK)),
        )
    )
    if client_id is not None:
        stmt = stmt.where(QueryEvent.client_id == client_id)
    stmt = stmt.order_by(QueryEvent.received_at.asc(), QueryEvent.id.asc())

    rows = (await session.execute(stmt)).all()
    acc = _ImpactAccumulator()
    fallback_baseline_id: int | None = None

    for raw_qname, raw_decision, received_at, event_ver_id, cid, cname, cprofile in rows:
        if event_ver_id is not None:
            fallback_baseline_id = event_ver_id
        qn = normalize_domain(raw_qname)
        canonical_qname = qn.to_text()
        cand_decision = evaluate_snapshot(
            candidate_snapshot,
            qn,
            cid,
            cprofile,
            now=_ensure_utc(received_at),
        )
        acc.add(
            client_id=cid,
            client_name=cname,
            qname=canonical_qname,
            baseline_action=raw_decision.upper(),
            candidate_action=cand_decision.action,
            matched_rule_id=cand_decision.matched_rule_id,
            reason_code=cand_decision.reason_code,
        )

    client_impacts = acc.build_client_impacts()
    affected_clients = sum(
        1 for ci in client_impacts if (ci.newly_blocked + ci.newly_allowed) > 0
    )
    baseline_version = (
        active_baseline_id if active_baseline_id is not None else fallback_baseline_id
    )

    return PolicyReplayResult(
        baseline_policy_version=baseline_version,
        candidate_policy_version=candidate_version_id,
        total_events=acc.total_events,
        unchanged=acc.unchanged,
        newly_blocked=acc.newly_blocked,
        newly_allowed=acc.newly_allowed,
        affected_clients=affected_clients,
        client_impacts=client_impacts,
        top_changed_domains=acc.build_top_changed_domains(top_n=top_n),
        generated_at=utc_now(),
    )


async def get_shadow_impact_summary(
    session: AsyncSession,
    shadow_policy_version_id: int | None = None,
    since: datetime | None = None,
    top_n: int = 20,
) -> dict[str, Any]:
    """Aggregate live shadow-evaluated ``QueryEvent`` rows into an operator impact summary."""
    stmt = (
        select(
            QueryEvent.qname,
            QueryEvent.decision,
            QueryEvent.shadow_decision,
            QueryEvent.shadow_policy_version_id,
            QueryEvent.received_at,
            Client.id,
            Client.name,
            Client.profile,
        )
        .join(Client, QueryEvent.client_id == Client.id)
        .where(
            QueryEvent.shadow_decision.is_not(None),
            QueryEvent.decision.in_((ALLOW, BLOCK)),
            QueryEvent.shadow_decision.in_((ALLOW, BLOCK)),
        )
    )
    if shadow_policy_version_id is not None:
        stmt = stmt.where(QueryEvent.shadow_policy_version_id == shadow_policy_version_id)
    if since is not None:
        stmt = stmt.where(QueryEvent.received_at >= _ensure_utc(since))
    stmt = stmt.order_by(QueryEvent.received_at.asc(), QueryEvent.id.asc())

    rows = (await session.execute(stmt)).all()
    snapshot_cache: dict[int, PolicySnapshot | None] = {}
    acc = _ImpactAccumulator()
    observed_shadow_version: int | None = shadow_policy_version_id

    for (
        raw_qname,
        raw_live,
        raw_shadow,
        row_shadow_vid,
        received_at,
        cid,
        cname,
        cprofile,
    ) in rows:
        if observed_shadow_version is None and row_shadow_vid is not None:
            observed_shadow_version = row_shadow_vid

        qn = normalize_domain(raw_qname)
        canonical_qname = qn.to_text()
        shadow_action = raw_shadow.upper()
        matched_rule_id: str | None = None
        reason_code = f"SHADOW_{shadow_action}"

        if row_shadow_vid is not None:
            if row_shadow_vid not in snapshot_cache:
                try:
                    snapshot_cache[row_shadow_vid] = await load_version_from_db(
                        session, row_shadow_vid
                    )
                except PolicyVersionNotFoundError:
                    snapshot_cache[row_shadow_vid] = None
            snap = snapshot_cache[row_shadow_vid]
            if snap is not None:
                eval_res = evaluate_snapshot(
                    snap, qn, cid, cprofile, now=_ensure_utc(received_at)
                )
                matched_rule_id = eval_res.matched_rule_id
                reason_code = eval_res.reason_code

        acc.add(
            client_id=cid,
            client_name=cname,
            qname=canonical_qname,
            baseline_action=raw_live.upper(),
            candidate_action=shadow_action,
            matched_rule_id=matched_rule_id,
            reason_code=reason_code,
        )

    client_impacts = acc.build_client_impacts()
    affected_clients = sum(
        1 for ci in client_impacts if (ci.newly_blocked + ci.newly_allowed) > 0
    )

    return {
        "shadow_policy_version_id": observed_shadow_version,
        "total_events": acc.total_events,
        "unchanged": acc.unchanged,
        "newly_blocked": acc.newly_blocked,
        "newly_allowed": acc.newly_allowed,
        "affected_clients": affected_clients,
        "client_impacts": client_impacts,
        "top_changed_domains": acc.build_top_changed_domains(top_n=top_n),
    }
