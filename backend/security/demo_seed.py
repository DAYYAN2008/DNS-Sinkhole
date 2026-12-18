"""Idempotent demo policy seeding."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import PolicyRule, PolicyVersion

DEFAULT_RULES = (
    ("ads.lab.test.", "ads"),
    ("tracker.lab.test.", "tracker"),
)


async def seed_default_policy(session: AsyncSession) -> PolicyVersion:
    """Create active PolicyVersion 1 with demo block rules if no version exists."""
    existing = (await session.execute(select(PolicyVersion).limit(1))).scalar_one_or_none()
    if existing is not None:
        return existing
    version = PolicyVersion(version_number=1, description="Demo default policy", is_active=True)
    session.add(version)
    await session.flush()
    for domain, category in DEFAULT_RULES:
        session.add(PolicyRule(version_id=version.id, domain=domain, match_type="suffix",
                               action="block", category=category, priority=50,
                               reason=f"demo {category} block", enabled=True))
    await session.commit()
    return version
