"""Client enrollment and lifecycle management API (``/api/v1/clients/*``)."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select

from backend.api.errors import APIError
from backend.database.models import Client, QueryEvent
from backend.security.admin_auth import AdminIdentity, log_admin_action, require_admin

router = APIRouter(
    prefix="/api/v1/clients",
    tags=["clients"],
    dependencies=[Depends(require_admin)],
)

ProfileLiteral = Literal["observe", "balanced", "strict", "quarantined"]


class CreateClientRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    profile: ProfileLiteral = "balanced"
    tailscale_login: str | None = Field(default=None, max_length=255)


class UpdateClientRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    profile: ProfileLiteral | None = None
    status: str | None = None


def _resolve_public_base_url(request: Request) -> str:
    public_base = (request.app.state.settings.PUBLIC_BASE_URL or "").strip()
    if public_base:
        return public_base.rstrip("/")
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme).split(",")[0].strip()
    host = (
        request.headers.get("x-forwarded-host")
        or request.headers.get("host")
        or request.url.netloc
    ).split(",")[0].strip()
    return f"{proto}://{host}".rstrip("/")


def _serialize_client(
    client: Client,
    *,
    request_count: int = 0,
    blocked_count: int = 0,
) -> dict[str, Any]:
    return {
        "id": client.id,
        "name": client.name,
        "profile": client.profile,
        "status": client.status,
        "tailscale_login": client.tailscale_login,
        "created_at": client.created_at,
        "last_seen_at": client.last_seen_at,
        "revoked_at": client.revoked_at,
        "request_count": request_count,
        "blocked_count": blocked_count,
    }


@router.get("")
async def list_clients(request: Request) -> dict[str, Any]:
    async with request.app.state.sessionmaker() as session:
        clients = (
            await session.execute(select(Client).order_by(Client.created_at.desc(), Client.id.asc()))
        ).scalars().all()
        counts_rows = (
            await session.execute(
                select(
                    QueryEvent.client_id,
                    func.count(QueryEvent.id),
                    func.coalesce(
                        func.sum(case((QueryEvent.decision == "BLOCK", 1), else_=0)),
                        0,
                    ),
                ).group_by(QueryEvent.client_id)
            )
        ).all()

    counts = {cid: (int(total), int(blocked)) for cid, total, blocked in counts_rows}
    items = [
        _serialize_client(
            c,
            request_count=counts.get(c.id, (0, 0))[0],
            blocked_count=counts.get(c.id, (0, 0))[1],
        )
        for c in clients
    ]
    return {"items": items}


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_client(
    body: CreateClientRequest,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    name = body.name.strip()
    if not name:
        raise APIError(400, "INVALID_NAME", "Client name must be non-empty")

    async with request.app.state.sessionmaker() as session:
        client, raw_token = await request.app.state.auth.enroll_client(
            session,
            name=name,
            profile=body.profile,
            tailscale_login=body.tailscale_login.strip() if body.tailscale_login else None,
        )

    base = _resolve_public_base_url(request)
    doh_url = f"{base}/doh/{raw_token}/dns-query"
    doh_url_get = f"{doh_url}{{?dns}}"
    log_admin_action(
        admin.identity,
        "client.create",
        client.id,
        {"name": client.name, "profile": client.profile},
    )
    return {
        **_serialize_client(client, request_count=0, blocked_count=0),
        "token": raw_token,
        "doh_url": doh_url,
        "doh_url_get": doh_url_get,
    }


@router.patch("/{client_id}")
async def update_client(
    client_id: str,
    body: UpdateClientRequest,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    async with request.app.state.sessionmaker() as session:
        client = (
            await session.execute(select(Client).where(Client.id == client_id))
        ).scalar_one_or_none()
        if client is None:
            raise APIError(404, "CLIENT_NOT_FOUND", f"Client {client_id} not found")

        changes: dict[str, Any] = {}
        if body.name is not None:
            cleaned = body.name.strip()
            if not cleaned:
                raise APIError(400, "INVALID_NAME", "Client name must be non-empty")
            client.name = cleaned
            changes["name"] = cleaned
        if body.profile is not None:
            client.profile = body.profile
            changes["profile"] = body.profile
        if body.status is not None:
            desired_status = body.status.strip().lower()
            if desired_status != "active":
                raise APIError(400, "INVALID_STATUS", "Use DELETE /api/v1/clients/{id} to revoke a client")
            if client.status == "revoked":
                raise APIError(409, "CLIENT_REVOKED", "Revoked clients cannot be reactivated")
            client.status = "active"
            changes["status"] = "active"

        await session.commit()
        await session.refresh(client)

        row = (
            await session.execute(
                select(
                    func.count(QueryEvent.id),
                    func.coalesce(
                        func.sum(case((QueryEvent.decision == "BLOCK", 1), else_=0)),
                        0,
                    ),
                ).where(QueryEvent.client_id == client.id)
            )
        ).one()

    log_admin_action(admin.identity, "client.update", client.id, changes)
    return _serialize_client(client, request_count=int(row[0]), blocked_count=int(row[1]))


@router.delete("/{client_id}")
async def revoke_client(
    client_id: str,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    async with request.app.state.sessionmaker() as session:
        client = (
            await session.execute(select(Client).where(Client.id == client_id))
        ).scalar_one_or_none()
        if client is None:
            raise APIError(404, "CLIENT_NOT_FOUND", f"Client {client_id} not found")

        revoked = await request.app.state.auth.revoke_client(session, client_id)
        if not revoked:
            raise APIError(404, "CLIENT_NOT_FOUND", f"Client {client_id} not found")
        await session.refresh(client)

    log_admin_action(admin.identity, "client.revoke", client.id, {"name": client.name})
    return {
        "id": client.id,
        "status": client.status,
        "revoked_at": client.revoked_at,
    }
