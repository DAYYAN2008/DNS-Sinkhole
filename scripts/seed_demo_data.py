"""Seed demo data. Run: python -m scripts.seed_demo_data"""

from __future__ import annotations

import asyncio

from backend.config import get_settings
from backend.database.init_db import init_db
from backend.database.session import create_engine_and_sessionmaker
from backend.security.demo_seed import seed_default_policy


async def main() -> None:
    engine, sessionmaker = create_engine_and_sessionmaker(get_settings().DATABASE_URL)
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            version = await seed_default_policy(session)
        print(f"default policy ready: version {version.version_number}")
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
