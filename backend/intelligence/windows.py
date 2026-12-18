"""Per-client rolling DNS observation windows (Phase 4)."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
import time


def canonicalize_qname(qname: str) -> str:
    """Return canonical lowercase DNS name with trailing dot (``'.'`` for root)."""
    cleaned = qname.strip().lower().rstrip(".")
    if not cleaned:
        return "."
    return f"{cleaned}."


def extract_leftmost_label(qname: str) -> str:
    """Strip trailing dot and return the first lowercase label, or ``''`` for root."""
    stripped = qname.strip().lower().rstrip(".")
    if not stripped:
        return ""
    return stripped.split(".", 1)[0]


@dataclass(slots=True, frozen=True)
class WindowEvent:
    """Compact per-query observation stored in a client's rolling window."""

    monotonic_ts: float
    observed_at: datetime
    qname: str
    leftmost_label: str
    qtype: str
    rcode: str
    decision: str


class ClientWindowStore:
    """In-memory sliding observation window per ``client_id``."""

    def __init__(
        self,
        window_seconds: int = 300,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self._window_seconds = window_seconds
        self._clock = clock
        self._windows: dict[str, deque[WindowEvent]] = {}

    @property
    def window_seconds(self) -> int:
        return self._window_seconds

    def _evict(self, client_id: str, bucket: deque[WindowEvent], now: float) -> list[WindowEvent]:
        while bucket and (now - bucket[0].monotonic_ts) > self._window_seconds:
            bucket.popleft()
        if not bucket:
            self._windows.pop(client_id, None)
            return []
        return list(bucket)

    def record(self, client_id: str, event: WindowEvent) -> list[WindowEvent]:
        """Append ``event``, evict expired entries, and return active window events."""
        now = float(self._clock())
        bucket = self._windows.get(client_id)
        if bucket is None:
            bucket = deque()
            self._windows[client_id] = bucket
        bucket.append(event)
        return self._evict(client_id, bucket, now)

    def get_window(self, client_id: str, now: float | None = None) -> list[WindowEvent]:
        """Evict expired entries for ``client_id`` and return active window events."""
        bucket = self._windows.get(client_id)
        if bucket is None:
            return []
        resolved_now = float(self._clock()) if now is None else float(now)
        return self._evict(client_id, bucket, resolved_now)

    def clear(self, client_id: str | None = None) -> None:
        """Clear one client's window or all tracked client windows."""
        if client_id is None:
            self._windows.clear()
        else:
            self._windows.pop(client_id, None)
