"""Idempotently seed demo data. Run: python -m scripts.seed_demo_data"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Sequence

from backend.config import get_settings
from backend.database.init_db import init_db
from backend.database.session import create_engine_and_sessionmaker
from backend.security.demo_seed import seed_default_policy


async def seed_demo_database(database_url: str | None = None) -> int:
    """Initialize schema if needed and idempotently seed PolicyVersion 1."""
    db_url = database_url or get_settings().DATABASE_URL
    engine, sessionmaker = create_engine_and_sessionmaker(db_url)
    try:
        await init_db(engine)
        async with sessionmaker() as session:
            version = await seed_default_policy(session)
        print(f"default policy ready: version {version.version_number}")
        return int(version.version_number)
    finally:
        await engine.dispose()


def _build_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser(
        description="Idempotently seed the SINKMESH default active policy (ads.lab.test., tracker.lab.test.)."
    )


def main(argv: Sequence[str] | None = None) -> int:
    _build_parser().parse_args(argv)
    asyncio.run(seed_demo_database())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
