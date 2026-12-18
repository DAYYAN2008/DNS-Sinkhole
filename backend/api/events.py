"""Cursor-paginated query events feed & clear-data API (``/api/v1/events``)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import delete, func, select

from backend.database.models import AnomalyAlert, Client, QueryEvent
from backend.security.admin_auth import AdminIdentity, log_admin_action, require_admin

router = APIRouter(
    prefix="/api/v1/events",
    tags=["events"],
    dependencies=[Depends(require_admin)],
)

_MAX_LIMIT = 500


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _serialize_event(event: QueryEvent, client_name: str | None) -> dict[str, Any]:
    return {
        "id": event.id,
        "received_at": event.received_at,
        "client_id": event.client_id,
        "client_name": client_name,
        "qname": event.qname,
        "qtype": event.qtype,
        "qclass": event.qclass,
        "rcode": event.rcode,
        "decision": event.decision,
        "reason_code": event.reason_code,
        "matched_rule_id": event.matched_rule_id,
        "policy_version_id": event.policy_version_id,
        "shadow_decision": event.shadow_decision,
        "shadow_policy_version_id": event.shadow_policy_version_id,
        "cache_hit": event.cache_hit,
        "upstream_latency_ms": event.upstream_latency_ms,
        "total_latency_ms": event.total_latency_ms,
    }


@router.get("")
async def list_events(
    request: Request,
    after_id: int | None = None,
    before_id: int | None = None,
    limit: int = 50,
    client_id: str | None = None,
    action: str | None = None,
    rcode: str | None = None,
    qname: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> dict[str, Any]:
    capped_limit = max(1, min(limit, _MAX_LIMIT))

    stmt = select(QueryEvent, Client.name).outerjoin(Client, QueryEvent.client_id == Client.id)
    if after_id is not None:
        stmt = stmt.where(QueryEvent.id > after_id)
    if before_id is not None:
        stmt = stmt.where(QueryEvent.id < before_id)
    if client_id:
        stmt = stmt.where(QueryEvent.client_id == client_id.strip())
    if action:
        stmt = stmt.where(QueryEvent.decision == action.strip().upper())
    if rcode:
        stmt = stmt.where(QueryEvent.rcode == rcode.strip().upper())
    if qname and qname.strip():
        needle = qname.strip().lower()
        stmt = stmt.where(func.lower(QueryEvent.qname).contains(needle))
    if since is not None:
        stmt = stmt.where(QueryEvent.received_at >= _ensure_utc(since))
    if until is not None:
        stmt = stmt.where(QueryEvent.received_at <= _ensure_utc(until))

    stmt = stmt.order_by(QueryEvent.id.desc()).limit(capped_limit + 1)

    async with request.app.state.sessionmaker() as session:
        rows = (await session.execute(stmt)).all()

    has_more = len(rows) > capped_limit
    page = rows[:capped_limit]
    items = [_serialize_event(ev, cname) for ev, cname in page]
    next_cursor = items[-1]["id"] if has_more and items else None
    latest_id = items[0]["id"] if items else after_id
    return {
        "items": items,
        "next_cursor": next_cursor,
        "latest_id": latest_id,
        "has_more": has_more,
    }


@router.delete("")
async def clear_events(
    request: Request,
    include_alerts: bool = False,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, int]:
    async with request.app.state.sessionmaker() as session:
        ev_result = await session.execute(delete(QueryEvent))
        deleted_events = int(ev_result.rowcount or 0)
        deleted_alerts = 0
        if include_alerts:
            al_result = await session.execute(delete(AnomalyAlert))
            deleted_alerts = int(al_result.rowcount or 0)
        await session.commit()

    log_admin_action(
        admin.identity,
        "events.clear",
        "query_events",
        {
            "deleted_events": deleted_events,
            "deleted_alerts": deleted_alerts,
            "include_alerts": include_alerts,
        },
    )
    return {"deleted_events": deleted_events, "deleted_alerts": deleted_alerts}
