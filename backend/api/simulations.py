"""Policy Time Machine historical replay API (``/api/v1/simulations/*``)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel

from backend.api.errors import APIError
from backend.security.admin_auth import AdminIdentity, log_admin_action, require_admin
from backend.security.policy_engine import PolicyVersionNotFoundError
from backend.simulation.replay import replay_historical_events

router = APIRouter(
    prefix="/api/v1/simulations",
    tags=["simulations"],
    dependencies=[Depends(require_admin)],
)

_MAX_REPLAY_SPAN = timedelta(days=30)


class ReplayRequest(BaseModel):
    since: datetime
    until: datetime
    candidate_policy_version: int
    client_id: str | None = None


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


@router.post("/replay")
async def run_replay(
    body: ReplayRequest,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    since_utc = _ensure_utc(body.since)
    until_utc = _ensure_utc(body.until)
    if since_utc >= until_utc:
        raise APIError(400, "INVALID_TIME_RANGE", "since must be strictly earlier than until")
    if (until_utc - since_utc) > _MAX_REPLAY_SPAN:
        raise APIError(400, "TIME_RANGE_TOO_LARGE", "Replay window cannot exceed 30 days")

    async with request.app.state.sessionmaker() as session:
        try:
            result = await replay_historical_events(
                session,
                candidate_version_id=body.candidate_policy_version,
                since=since_utc,
                until=until_utc,
                client_id=body.client_id.strip() if body.client_id else None,
            )
        except PolicyVersionNotFoundError as exc:
            raise APIError(404, "POLICY_VERSION_NOT_FOUND", str(exc)) from None

    log_admin_action(
        admin.identity,
        "simulation.replay",
        str(body.candidate_policy_version),
        {
            "since": since_utc.isoformat(),
            "until": until_utc.isoformat(),
            "client_id": body.client_id,
            "total_events": result.total_events,
        },
    )
    return result.to_dict()
