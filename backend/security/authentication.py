"""Client token authentication. Only SHA-256 token hashes are stored."""

from __future__ import annotations

import hashlib
import hmac
import secrets

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import Client, utc_now


def generate_client_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_token(presented: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_token(presented), stored_hash)


class ClientAuthService:
    async def enroll_client(
        self,
        session: AsyncSession,
        name: str,
        profile: str = "balanced",
        tailscale_login: str | None = None,
    ) -> tuple[Client, str]:
        token = generate_client_token()
        client = Client(
            name=name, token_hash=hash_token(token), profile=profile, tailscale_login=tailscale_login
        )
        session.add(client)
        await session.commit()
        return client, token

    async def authenticate(self, session: AsyncSession, token: str) -> Client | None:
        if not token:
            return None
        client = (
            await session.execute(select(Client).where(Client.token_hash == hash_token(token)))
        ).scalar_one_or_none()
        if client is None or client.status != "active":
            return None
        if not verify_token(token, client.token_hash):
            return None
        return client

    async def revoke_client(self, session: AsyncSession, client_id: str) -> bool:
        result = await session.execute(
            update(Client).where(Client.id == client_id).values(status="revoked", revoked_at=utc_now())
        )
        await session.commit()
        return result.rowcount > 0

    async def touch_last_seen(self, session: AsyncSession, client_id: str) -> None:
        await session.execute(update(Client).where(Client.id == client_id).values(last_seen_at=utc_now()))
        await session.commit()