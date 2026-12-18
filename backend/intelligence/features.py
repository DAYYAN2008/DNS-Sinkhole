"""Statistical DNS anomaly feature extraction (Phase 4)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
import math

from backend.intelligence.windows import WindowEvent

_MAX_ALPHANUM_ENTROPY = math.log2(36.0)


def _clip(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def normalized_label_entropy(label: str) -> float:
    """Normalized Shannon character entropy in ``[0.0, 1.0]`` for labels >= 12 chars."""
    cleaned = label.lower().rstrip(".")
    length = len(cleaned)
    if length < 12:
        return 0.0
    counts = Counter(cleaned)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    if entropy <= 0.0:
        return 0.0
    return _clip(entropy / _MAX_ALPHANUM_ENTROPY, 0.0, 1.0)


@dataclass(slots=True, frozen=True)
class FeatureVector:
    """Normalized anomaly indicators and raw supporting metrics for a client window."""

    event_count: int
    entropy_score: float
    max_label_length: int
    long_label_score: float
    unique_qnames: int
    unique_name_ratio: float
    nxdomain_count: int
    nxdomain_ratio: float
    queries_per_second: float
    query_rate_score: float


def extract_features(events: Sequence[WindowEvent], min_events: int = 10) -> FeatureVector:
    """Compute normalized and raw statistical indicators across ``events``."""
    event_count = len(events)
    if event_count == 0:
        return FeatureVector(
            event_count=0,
            entropy_score=0.0,
            max_label_length=0,
            long_label_score=0.0,
            unique_qnames=0,
            unique_name_ratio=0.0,
            nxdomain_count=0,
            nxdomain_ratio=0.0,
            queries_per_second=0.0,
            query_rate_score=0.0,
        )

    entropy_score = sum(normalized_label_entropy(e.leftmost_label) for e in events) / event_count
    max_label_length = max(len(e.leftmost_label) for e in events)
    long_label_score = _clip((max_label_length - 20) / 30.0, 0.0, 1.0)

    unique_qnames = len({e.qname for e in events})
    unique_name_ratio = (unique_qnames / event_count) if event_count >= min_events else 0.0

    nxdomain_count = sum(1 for e in events if e.rcode.upper() == "NXDOMAIN")
    nxdomain_ratio = nxdomain_count / event_count

    if event_count >= 2:
        elapsed = max(1.0, events[-1].monotonic_ts - events[0].monotonic_ts)
        queries_per_second = event_count / elapsed
    else:
        queries_per_second = 0.0
    query_rate_score = _clip(queries_per_second / 5.0, 0.0, 1.0)

    return FeatureVector(
        event_count=event_count,
        entropy_score=entropy_score,
        max_label_length=max_label_length,
        long_label_score=long_label_score,
        unique_qnames=unique_qnames,
        unique_name_ratio=unique_name_ratio,
        nxdomain_count=nxdomain_count,
        nxdomain_ratio=nxdomain_ratio,
        queries_per_second=queries_per_second,
        query_rate_score=query_rate_score,
    )
