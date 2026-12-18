"""Idempotent schema creation. Run: python -m backend.database.init_db"""

from __future__ import annotations

import asyncio

from sqlalchemy.ext.asyncio import AsyncEngine

from backend.config import get_settings
from backend.database.models import Base
from backend.database.session import create_engine_and_sessionmaker


async def init_db(engine: AsyncEngine | None = None) -> None:
    owned = engine is None
    if engine is None:
        engine, _ = create_engine_and_sessionmaker(get_settings().DATABASE_URL)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    finally:
        if owned:
            await engine.dispose()


if __name__ == "__main__":
    asyncio.run(init_db())
    print("database initialized")