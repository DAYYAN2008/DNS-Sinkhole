"""Analytics summary, anomaly alerts, and runtime settings API (``/api/v1/*``)."""

from __future__ import annotations

from collections import Counter
from datetime import timedelta
import json
import math
from statistics import median
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import func, select

from backend.api.errors import APIError
from backend.database.models import AnomalyAlert, Client, QueryEvent, SystemSetting, utc_now
from backend.security.admin_auth import AdminIdentity, log_admin_action, require_admin

router = APIRouter(
    prefix="/api/v1",
    tags=["analytics"],
    dependencies=[Depends(require_admin)],
)

_MAX_ALERTS_LIMIT = 200
_ALLOWED_ALERT_STATUSES = frozenset({"open", "acknowledged", "dismissed"})
_ALLOWED_ALERT_SEVERITIES = frozenset({"MEDIUM", "HIGH"})


class UpdateAlertRequest(BaseModel):
    status: Literal["acknowledged", "dismissed"]


def _parse_json_field(raw: str, fallback: Any) -> Any:
    try:
        return json.loads(raw)
    except Exception:  # noqa: BLE001
        return fallback


def _serialize_alert(alert: AnomalyAlert, client_name: str | None) -> dict[str, Any]:
    return {
        "id": alert.id,
        "client_id": alert.client_id,
        "client_name": client_name,
        "window_start": alert.window_start,
        "window_end": alert.window_end,
        "score": alert.score,
        "severity": alert.severity,
        "indicators": _parse_json_field(alert.indicator_json, {}),
        "sample_names": _parse_json_field(alert.sample_names_json, []),
        "status": alert.status,
        "created_at": alert.created_at,
    }


def _latency_stats(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"avg": None, "median": None, "p95": None}
    ordered = sorted(values)
    avg_val = sum(ordered) / len(ordered)
    med_val = float(median(ordered))
    p95_idx = max(0, min(len(ordered) - 1, math.ceil(0.95 * len(ordered)) - 1))
    return {
        "avg": round(avg_val, 3),
        "median": round(med_val, 3),
        "p95": round(ordered[p95_idx], 3),
    }


def _format_settings_response(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    return {
        "upstream_doh_url": settings.UPSTREAM_DOH_URL,
        "host": settings.HOST,
        "port": settings.PORT,
        "cache_max_entries": settings.CACHE_MAX_ENTRIES,
        "cache_min_ttl_seconds": settings.CACHE_MIN_TTL_SECONDS,
        "cache_max_ttl_seconds": settings.CACHE_MAX_TTL_SECONDS,
        "client_rate_limit_rps": settings.CLIENT_RATE_LIMIT_RPS,
        "client_rate_limit_burst": settings.CLIENT_RATE_LIMIT_BURST,
        "anomaly_window_seconds": settings.ANOMALY_WINDOW_SECONDS,
        "anomaly_min_events": settings.ANOMALY_MIN_EVENTS,
        "event_retention_days": settings.EVENT_RETENTION_DAYS,
    }


@router.get("/summary")
async def get_summary(request: Request, hours: int = 24) -> dict[str, Any]:
    if not (1 <= hours <= 168):
        raise APIError(400, "INVALID_HOURS", "hours must be between 1 and 168")

    cutoff = utc_now() - timedelta(hours=hours)
    async with request.app.state.sessionmaker() as session:
        event_rows = (
            await session.execute(
                select(
                    QueryEvent.qname,
                    QueryEvent.decision,
                    QueryEvent.cache_hit,
                    QueryEvent.total_latency_ms,
                ).where(QueryEvent.received_at >= cutoff)
            )
        ).all()

        total_clients = int(
            (await session.execute(select(func.count(Client.id)))).scalar_one() or 0
        )
        active_clients = int(
            (
                await session.execute(
                    select(func.count(Client.id)).where(Client.status == "active")
                )
            ).scalar_one()
            or 0
        )
        open_alerts_count = int(
            (
                await session.execute(
                    select(func.count(AnomalyAlert.id)).where(AnomalyAlert.status == "open")
                )
            ).scalar_one()
            or 0
        )
        recent_alert_rows = (
            await session.execute(
                select(AnomalyAlert, Client.name)
                .outerjoin(Client, AnomalyAlert.client_id == Client.id)
                .order_by(AnomalyAlert.created_at.desc())
                .limit(5)
            )
        ).all()

    total_queries = len(event_rows)
    allowed_count = 0
    blocked_count = 0
    error_count = 0
    rate_limited_count = 0
    event_cache_hits = 0

    all_lat: list[float] = []
    cached_lat: list[float] = []
    upstream_lat: list[float] = []
    blocked_lat: list[float] = []
    blocked_domains: Counter[str] = Counter()

    for qname, decision, cache_hit, total_lat in event_rows:
        dec = (decision or "").upper()
        lat = float(total_lat or 0.0)
        all_lat.append(lat)

        if dec == "ALLOW":
            allowed_count += 1
        elif dec == "BLOCK":
            blocked_count += 1
            blocked_lat.append(lat)
            blocked_domains[qname] += 1
        elif dec == "ERROR":
            error_count += 1
        elif dec == "RATE_LIMITED":
            rate_limited_count += 1

        if cache_hit:
            event_cache_hits += 1
            cached_lat.append(lat)
        elif dec == "ALLOW":
            upstream_lat.append(lat)

    blocked_ratio = round(blocked_count / total_queries, 4) if total_queries > 0 else 0.0
    event_cache_hit_ratio = (
        round(event_cache_hits / total_queries, 4) if total_queries > 0 else 0.0
    )

    live_cache_stats = request.app.state.cache.stats()
    policy_engine = request.app.state.policy_engine
    active_snap = policy_engine.snapshot
    shadow_snap = policy_engine.shadow_snapshot

    top_blocked = [
        {"domain": dom, "count": cnt}
        for dom, cnt in sorted(blocked_domains.items(), key=lambda x: (-x[1], x[0]))[:10]
    ]

    return {
        "hours": hours,
        "total_queries": total_queries,
        "allowed_count": allowed_count,
        "blocked_count": blocked_count,
        "error_count": error_count,
        "rate_limited_count": rate_limited_count,
        "blocked_ratio": blocked_ratio,
        "cache": {
            **live_cache_stats,
            "event_cache_hits": event_cache_hits,
            "event_cache_hit_ratio": event_cache_hit_ratio,
        },
        "latency_ms": {
            "overall": _latency_stats(all_lat),
            "cached": _latency_stats(cached_lat),
            "upstream": _latency_stats(upstream_lat),
            "blocked": _latency_stats(blocked_lat),
        },
        "active_clients_count": active_clients,
        "total_clients_count": total_clients,
        "open_alerts_count": open_alerts_count,
        "active_policy_version": (
            {"id": active_snap.version_id, "version_number": active_snap.version_number}
            if active_snap.version_id is not None
            else None
        ),
        "shadow_policy_version": (
            {"id": shadow_snap.version_id, "version_number": shadow_snap.version_number}
            if shadow_snap is not None and shadow_snap.version_id is not None
            else None
        ),
        "recent_alerts": [_serialize_alert(al, cname) for al, cname in recent_alert_rows],
        "top_blocked_domains": top_blocked,
    }


@router.get("/alerts")
async def list_alerts(
    request: Request,
    status: str | None = None,
    severity: str | None = None,
    client_id: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    capped_limit = max(1, min(limit, _MAX_ALERTS_LIMIT))
    stmt = select(AnomalyAlert, Client.name).outerjoin(Client, AnomalyAlert.client_id == Client.id)

    if status:
        norm_status = status.strip().lower()
        if norm_status not in _ALLOWED_ALERT_STATUSES:
            raise APIError(400, "INVALID_STATUS", "status must be open, acknowledged, or dismissed")
        stmt = stmt.where(AnomalyAlert.status == norm_status)
    if severity:
        norm_sev = severity.strip().upper()
        if norm_sev not in _ALLOWED_ALERT_SEVERITIES:
            raise APIError(400, "INVALID_SEVERITY", "severity must be MEDIUM or HIGH")
        stmt = stmt.where(AnomalyAlert.severity == norm_sev)
    if client_id:
        stmt = stmt.where(AnomalyAlert.client_id == client_id.strip())

    stmt = stmt.order_by(AnomalyAlert.created_at.desc()).limit(capped_limit)
    async with request.app.state.sessionmaker() as session:
        rows = (await session.execute(stmt)).all()

    return {"items": [_serialize_alert(al, cname) for al, cname in rows]}


@router.patch("/alerts/{alert_id}")
async def update_alert(
    alert_id: str,
    body: UpdateAlertRequest,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    async with request.app.state.sessionmaker() as session:
        row = (
            await session.execute(
                select(AnomalyAlert, Client.name)
                .outerjoin(Client, AnomalyAlert.client_id == Client.id)
                .where(AnomalyAlert.id == alert_id)
            )
        ).one_or_none()
        if row is None:
            raise APIError(404, "ALERT_NOT_FOUND", f"Alert {alert_id} not found")

        alert, client_name = row
        alert.status = body.status
        await session.commit()
        await session.refresh(alert)

    log_admin_action(admin.identity, "alert.update", alert.id, {"status": body.status})
    return _serialize_alert(alert, client_name)


@router.get("/settings")
async def get_runtime_settings(request: Request) -> dict[str, Any]:
    return _format_settings_response(request)


@router.patch("/settings")
async def update_runtime_settings(
    payload: dict[str, Any],
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    if "upstream_doh_url" in payload:
        raise APIError(
            400,
            "UPSTREAM_IMMUTABLE",
            "upstream_doh_url is read-only and cannot be modified at runtime",
        )

    allowed_keys = {
        "event_retention_days",
        "anomaly_min_events",
        "client_rate_limit_rps",
        "client_rate_limit_burst",
    }
    unknown = set(payload.keys()) - allowed_keys
    if unknown:
        raise APIError(
            400,
            "INVALID_SETTING",
            f"Unsupported or read-only setting(s): {', '.join(sorted(unknown))}",
        )

    settings = request.app.state.settings
    updated: dict[str, Any] = {}

    if "event_retention_days" in payload:
        val = payload["event_retention_days"]
        if isinstance(val, bool) or not isinstance(val, int) or not (1 <= val <= 365):
            raise APIError(400, "INVALID_SETTING", "event_retention_days must be an integer between 1 and 365")
        updated["event_retention_days"] = val

    if "anomaly_min_events" in payload:
        val = payload["anomaly_min_events"]
        if isinstance(val, bool) or not isinstance(val, int) or not (1 <= val <= 10000):
            raise APIError(400, "INVALID_SETTING", "anomaly_min_events must be an integer between 1 and 10000")
        updated["anomaly_min_events"] = val

    if "client_rate_limit_rps" in payload:
        val = payload["client_rate_limit_rps"]
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not (0 < float(val) <= 10000):
            raise APIError(400, "INVALID_SETTING", "client_rate_limit_rps must be > 0 and <= 10000")
        updated["client_rate_limit_rps"] = float(val)

    if "client_rate_limit_burst" in payload:
        val = payload["client_rate_limit_burst"]
        if isinstance(val, bool) or not isinstance(val, int) or not (1 <= val <= 100000):
            raise APIError(400, "INVALID_SETTING", "client_rate_limit_burst must be an integer between 1 and 100000")
        updated["client_rate_limit_burst"] = val

    if updated:
        async with request.app.state.sessionmaker() as session:
            now = utc_now()
            for key, value in updated.items():
                existing = await session.get(SystemSetting, key)
                if existing is None:
                    session.add(SystemSetting(key=key, value=str(value), updated_at=now))
                else:
                    existing.value = str(value)
                    existing.updated_at = now
            await session.commit()

        if "event_retention_days" in updated:
            settings.EVENT_RETENTION_DAYS = updated["event_retention_days"]
        if "anomaly_min_events" in updated:
            settings.ANOMALY_MIN_EVENTS = updated["anomaly_min_events"]
            request.app.state.anomaly_detector.min_events = updated["anomaly_min_events"]
        if "client_rate_limit_rps" in updated:
            settings.CLIENT_RATE_LIMIT_RPS = updated["client_rate_limit_rps"]
            request.app.state.rate_limiter.rps = float(updated["client_rate_limit_rps"])
        if "client_rate_limit_burst" in updated:
            settings.CLIENT_RATE_LIMIT_BURST = updated["client_rate_limit_burst"]
            request.app.state.rate_limiter.burst = float(updated["client_rate_limit_burst"])

        log_admin_action(admin.identity, "settings.update", "system_settings", updated)

    return _format_settings_response(request)
