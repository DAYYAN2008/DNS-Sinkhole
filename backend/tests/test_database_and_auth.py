from __future__ import annotations

import pytest
import pytest_asyncio
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError

from backend.database.init_db import init_db
from backend.database.models import Client, QueryEvent
from backend.database.session import create_engine_and_sessionmaker
from backend.security.authentication import (
    ClientAuthService,
    generate_client_token,
    hash_token,
    verify_token,
)


@pytest_asyncio.fixture
async def db():
    engine, sm = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    await init_db(engine)
    yield sm
    await engine.dispose()


@pytest.mark.asyncio
async def test_schema_idempotent_and_complete():
    engine, _ = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    await init_db(engine)
    await init_db(engine)
    async with engine.connect() as conn:
        tables = await conn.run_sync(lambda c: set(inspect(c).get_table_names()))
    await engine.dispose()
    assert tables == {"clients", "policy_versions", "policy_rules", "query_events",
                      "anomaly_alerts", "system_settings"}


@pytest.mark.asyncio
async def test_foreign_keys_enforced(db):
    async with db() as s:
        s.add(QueryEvent(client_id="missing", qname="a.test.", qtype="A", qclass="IN",
                         rcode="NOERROR", decision="ALLOW", reason_code="X", total_latency_ms=1.0))
        with pytest.raises(IntegrityError):
            await s.commit()


@pytest.mark.asyncio
async def test_file_db_creates_parent_and_wal(tmp_path):
    path = tmp_path / "nested" / "dir" / "t.db"
    engine, _ = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{path.as_posix()}")
    await init_db(engine)
    async with engine.connect() as conn:
        mode = (await conn.execute(text("PRAGMA journal_mode"))).scalar()
    await engine.dispose()
    assert path.exists() and mode == "wal"


def test_token_helpers():
    t = generate_client_token()
    assert len(t) >= 43 and t != generate_client_token()
    h = hash_token(t)
    assert len(h) == 64 and h != t
    assert verify_token(t, h) and not verify_token("other", h)


@pytest.mark.asyncio
async def test_enroll_stores_hash_only(db):
    svc = ClientAuthService()
    async with db() as s:
        client, token = await svc.enroll_client(s, "laptop", tailscale_login="a@b.test")
        row = (await s.execute(select(Client))).scalar_one()
    assert row.token_hash == hash_token(token) != token
    assert row.profile == "balanced" and row.status == "active"
    assert row.created_at.tzinfo is not None and row.last_seen_at is None
    assert token not in repr(vars(client).values()).replace(client.token_hash, "")


@pytest.mark.asyncio
async def test_authenticate_active_revoked_unknown(db):
    svc = ClientAuthService()
    async with db() as s:
        client, token = await svc.enroll_client(s, "phone")
        assert (await svc.authenticate(s, token)).id == client.id
        assert await svc.authenticate(s, "nope") is None
        assert await svc.authenticate(s, "") is None
        assert await svc.revoke_client(s, client.id) is True
        assert await svc.authenticate(s, token) is None
        assert await svc.revoke_client(s, "missing") is False
        row = (await s.execute(select(Client))).scalar_one()
        assert row.status == "revoked" and row.revoked_at is not None


@pytest.mark.asyncio
async def test_touch_last_seen(db):
    svc = ClientAuthService()
    async with db() as s:
        client, _ = await svc.enroll_client(s, "x")
        await svc.touch_last_seen(s, client.id)
        row = (await s.execute(select(Client))).scalar_one()
        assert row.last_seen_at.tzinfo is not None