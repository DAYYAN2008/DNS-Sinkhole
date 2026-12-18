"""Deterministic synthetic DNS query plan profiles (Phase 5)."""

from __future__ import annotations

from dataclasses import dataclass
import random

ALPHANUM = "0123456789abcdefghijklmnopqrstuvwxyz"

VALID_PROFILES: tuple[str, ...] = (
    "normal",
    "tracker",
    "dns-anomaly",
    "burst",
    "mixed",
)

DEFAULT_PROFILE_COUNTS: dict[str, int] = {
    "normal": 20,
    "tracker": 16,
    "dns-anomaly": 20,
    "burst": 40,
    "mixed": 24,
}

BENIGN_DOMAINS: tuple[str, ...] = (
    "app.lab.test.",
    "cdn.lab.test.",
    "docs.lab.test.",
)

TRACKER_DOMAINS: tuple[str, ...] = (
    "ads.lab.test.",
    "pixel.ads.lab.test.",
    "banner.ads.lab.test.",
    "tracker.lab.test.",
    "metrics.tracker.lab.test.",
    "beacon.tracker.lab.test.",
)

BURST_DOMAINS: tuple[str, ...] = (
    "burst.lab.test.",
    "ping.lab.test.",
)


@dataclass(frozen=True, slots=True)
class PlannedQuery:
    """Single planned DNS query in a synthetic simulation run."""

    qname: str
    qtype: str = "A"


def _unique_anomalous_label(
    rng: random.Random,
    seen: set[str],
    *,
    force_length: int | None = None,
) -> str:
    while True:
        length = force_length if force_length is not None else rng.randint(24, 40)
        base = rng.sample(ALPHANUM, k=min(length, len(ALPHANUM)))
        if length > len(ALPHANUM):
            base.extend(rng.choices(ALPHANUM, k=length - len(ALPHANUM)))
            rng.shuffle(base)
        label = "".join(base)
        if label not in seen:
            seen.add(label)
            return label


def generate_query_plan(
    profile: str,
    count: int | None = None,
    seed: int = 42,
) -> list[PlannedQuery]:
    """Generate a deterministic list of ``PlannedQuery`` items for ``profile``."""
    normalized_profile = profile.strip().lower()
    if normalized_profile not in VALID_PROFILES:
        raise ValueError(
            f"Unknown traffic profile {profile!r}; expected one of {', '.join(VALID_PROFILES)}"
        )

    total = DEFAULT_PROFILE_COUNTS[normalized_profile] if count is None else int(count)
    if total < 1:
        raise ValueError("count must be >= 1")

    rng = random.Random(seed)
    plan: list[PlannedQuery] = []

    if normalized_profile == "normal":
        for _ in range(total):
            qname = rng.choice(BENIGN_DOMAINS)
            qtype = "AAAA" if rng.random() < 0.25 else "A"
            plan.append(PlannedQuery(qname=qname, qtype=qtype))
        return plan

    if normalized_profile == "tracker":
        for idx in range(total):
            qname = TRACKER_DOMAINS[idx % len(TRACKER_DOMAINS)] if idx < 2 else rng.choice(TRACKER_DOMAINS)
            if idx == 0:
                qtype = "A"
            elif idx == 1:
                qtype = "AAAA"
            else:
                qtype = "AAAA" if rng.random() < 0.35 else "A"
            plan.append(PlannedQuery(qname=qname, qtype=qtype))
        return plan

    if normalized_profile == "dns-anomaly":
        seen: set[str] = set()
        for idx in range(total):
            # Ensure max label length reaches upper bound (40) early while staying in 24..40
            forced = 40 if idx == 0 else None
            label = _unique_anomalous_label(rng, seen, force_length=forced)
            qtype = "TXT" if (idx % 5 == 4) else "A"
            plan.append(PlannedQuery(qname=f"{label}.sim.anomaly.lab.test.", qtype=qtype))
        return plan

    if normalized_profile == "burst":
        for idx in range(total):
            qname = BURST_DOMAINS[idx % len(BURST_DOMAINS)]
            plan.append(PlannedQuery(qname=qname, qtype="A"))
        return plan

    # mixed: benign traffic interleaved with a short anomalous burst
    seen_mixed: set[str] = set()
    for idx in range(total):
        if idx % 3 == 2:
            label = _unique_anomalous_label(rng, seen_mixed, force_length=38 if idx == 2 else None)
            plan.append(PlannedQuery(qname=f"{label}.sim.anomaly.lab.test.", qtype="A"))
        else:
            qname = rng.choice(BENIGN_DOMAINS)
            qtype = "AAAA" if rng.random() < 0.2 else "A"
            plan.append(PlannedQuery(qname=qname, qtype=qtype))
    return plan
