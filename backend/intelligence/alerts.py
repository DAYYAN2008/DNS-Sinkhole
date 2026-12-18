"""Alert deduplication, persistence, and anomaly detector facade (Phase 4)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import time
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import AnomalyAlert, utc_now as _default_utc_now
from backend.intelligence.features import extract_features, normalized_label_entropy
from backend.intelligence.scorer import (
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_NONE,
    RiskAssessment,
    score_window,
)
from backend.intelligence.windows import (
    ClientWindowStore,
    WindowEvent,
    canonicalize_qname,
    extract_leftmost_label,
)

_SEVERITY_RANK: dict[str, int] = {
    SEVERITY_NONE: 0,
    SEVERITY_MEDIUM: 1,
    SEVERITY_HIGH: 2,
}


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _select_sample_names(events: Sequence[WindowEvent], limit: int = 5) -> list[str]:
    """Pick up to ``limit`` distinct QNAMEs prioritizing highest entropy and longest labels."""
    distinct: dict[str, str] = {}
    for event in events:
        distinct.setdefault(event.qname, event.leftmost_label)
    ranked = sorted(
        distinct.items(),
        key=lambda item: (
            -normalized_label_entropy(item[1]),
            -len(item[1]),
            item[0],
        ),
    )
    return [qname for qname, _ in ranked[:limit]]


@dataclass(slots=True, frozen=True)
class AnomalyAlertData:
    """In-memory alert payload ready for database persistence."""

    client_id: str
    window_start: datetime
    window_end: datetime
    score: int
    severity: str
    indicators: dict[str, Any]
    sample_names: list[str]


class AnomalyDetector:
    """Stateful per-client DNS behavioural anomaly engine with cooldown and escalation."""

    def __init__(
        self,
        window_seconds: int = 300,
        min_events: int = 10,
        alert_cooldown_seconds: int = 60,
        clock: Callable[[], float] = time.monotonic,
        utc_now: Callable[[], datetime] = _default_utc_now,
    ) -> None:
        if min_events < 1:
            raise ValueError("min_events must be >= 1")
        if alert_cooldown_seconds < 0:
            raise ValueError("alert_cooldown_seconds must be >= 0")
        self.window_seconds = window_seconds
        self.min_events = min_events
        self.alert_cooldown_seconds = alert_cooldown_seconds
        self._clock = clock
        self._utc_now = utc_now
        self.window_store = ClientWindowStore(window_seconds=window_seconds, clock=clock)
        self._last_alerts: dict[str, tuple[float, str]] = {}

    def evaluate_event(
        self,
        client_id: str,
        qname: str,
        qtype: str,
        rcode: str,
        decision: str,
    ) -> AnomalyAlertData | None:
        """Record a completed DNS query event and return an alert payload when warranted."""
        now_mono = float(self._clock())
        now_utc = _ensure_utc(self._utc_now())
        canonical_qname = canonicalize_qname(qname)
        event = WindowEvent(
            monotonic_ts=now_mono,
            observed_at=now_utc,
            qname=canonical_qname,
            leftmost_label=extract_leftmost_label(canonical_qname),
            qtype=qtype.strip().upper(),
            rcode=rcode.strip().upper(),
            decision=decision.strip().upper(),
        )
        window = self.window_store.record(client_id, event)
        features = extract_features(window, min_events=self.min_events)
        assessment = score_window(features, min_events=self.min_events)
        if assessment.severity == SEVERITY_NONE:
            return None

        previous = self._last_alerts.get(client_id)
        if previous is not None:
            last_mono, last_severity = previous
            in_cooldown = (now_mono - last_mono) < self.alert_cooldown_seconds
            escalated = _SEVERITY_RANK[assessment.severity] > _SEVERITY_RANK[last_severity]
            if in_cooldown and not escalated:
                return None

        self._last_alerts[client_id] = (now_mono, assessment.severity)
        indicators: dict[str, Any] = {
            "event_count": features.event_count,
            "entropy_score": round(features.entropy_score, 4),
            "max_label_length": features.max_label_length,
            "long_label_score": round(features.long_label_score, 4),
            "unique_qnames": features.unique_qnames,
            "unique_name_ratio": round(features.unique_name_ratio, 4),
            "nxdomain_count": features.nxdomain_count,
            "nxdomain_ratio": round(features.nxdomain_ratio, 4),
            "queries_per_second": round(features.queries_per_second, 4),
            "query_rate_score": round(features.query_rate_score, 4),
            "explanation": assessment.explanation,
            "recommended_action": assessment.recommended_action,
        }
        return AnomalyAlertData(
            client_id=client_id,
            window_start=min(e.observed_at for e in window),
            window_end=max(e.observed_at for e in window),
            score=assessment.score,
            severity=assessment.severity,
            indicators=indicators,
            sample_names=_select_sample_names(window, limit=5),
        )

    async def persist_alert(
        self,
        session: AsyncSession,
        alert_data: AnomalyAlertData,
    ) -> AnomalyAlert:
        """Persist ``alert_data`` to ``anomaly_alerts`` with ``status='open'``."""
        alert = AnomalyAlert(
            client_id=alert_data.client_id,
            window_start=_ensure_utc(alert_data.window_start),
            window_end=_ensure_utc(alert_data.window_end),
            score=alert_data.score,
            severity=alert_data.severity,
            indicator_json=json.dumps(alert_data.indicators, sort_keys=True),
            sample_names_json=json.dumps(alert_data.sample_names),
            status="open",
            created_at=_ensure_utc(self._utc_now()),
        )
        session.add(alert)
        await session.commit()
        return alert

    def get_client_snapshot(self, client_id: str) -> RiskAssessment:
        """Return current live window assessment for ``client_id`` without emitting alerts."""
        window = self.window_store.get_window(client_id)
        features = extract_features(window, min_events=self.min_events)
        return score_window(features, min_events=self.min_events)
