"""In-memory per-client token bucket."""

from __future__ import annotations

import time
from collections.abc import Callable


class RateLimiter:
    def __init__(self, rps: float = 30.0, burst: int = 60, clock: Callable[[], float] = time.monotonic):
        self.rps = float(rps)
        self.burst = float(burst)
        self._clock = clock
        self._buckets: dict[str, tuple[float, float]] = {}  # id -> (tokens, last)

    def allow(self, client_id: str) -> bool:
        now = self._clock()
        tokens, last = self._buckets.get(client_id, (self.burst, now))
        tokens = min(self.burst, tokens + max(0.0, now - last) * self.rps)
        allowed = tokens >= 1.0
        if allowed:
            tokens -= 1.0
        self._buckets[client_id] = (tokens, now)
        return allowed

    def reset(self) -> None:
        self._buckets.clear()