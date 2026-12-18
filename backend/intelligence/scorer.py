"""Explainable heuristic DNS risk scorer (Phase 4)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from backend.intelligence.features import FeatureVector, extract_features
from backend.intelligence.windows import WindowEvent

SEVERITY_NONE = "NONE"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_HIGH = "HIGH"


@dataclass(slots=True, frozen=True)
class RiskAssessment:
    """Explainable heuristic risk output for a client's active DNS window."""

    score: int
    severity: str
    features: FeatureVector
    sufficient_samples: bool
    explanation: str
    recommended_action: str


def _top_contributing_indicators(features: FeatureVector) -> list[str]:
    weighted = [
        (0.25 * features.entropy_score, f"high label entropy ({features.entropy_score:.2f})"),
        (
            0.15 * features.long_label_score,
            f"long labels (max {features.max_label_length} chars)",
        ),
        (
            0.20 * features.unique_name_ratio,
            f"high unique-name ratio ({features.unique_name_ratio:.2f})",
        ),
        (
            0.20 * features.nxdomain_ratio,
            f"elevated NXDOMAIN ratio ({features.nxdomain_ratio:.2f})",
        ),
        (
            0.20 * features.query_rate_score,
            f"elevated query rate ({features.queries_per_second:.2f} qps)",
        ),
    ]
    significant = [label for contribution, label in sorted(weighted, key=lambda item: item[0], reverse=True) if contribution >= 0.02]
    return significant[:3]


def score_features(features: FeatureVector, min_events: int = 10) -> RiskAssessment:
    """Score extracted features with sample gating and non-accusatory explanations."""
    weighted_sum = (
        0.25 * features.entropy_score
        + 0.15 * features.long_label_score
        + 0.20 * features.unique_name_ratio
        + 0.20 * features.nxdomain_ratio
        + 0.20 * features.query_rate_score
    )
    score = max(0, min(100, int(round(100.0 * weighted_sum))))

    if features.event_count < min_events:
        sufficient_samples = False
        severity = SEVERITY_NONE
        explanation = (
            f"Insufficient sample volume ({features.event_count}/{min_events} queries in window) "
            "to establish a behavioural baseline; this pattern warrants review only if activity "
            "continues and is not proof of malware or tunnelling."
        )
        recommended_action = (
            "Continue passive observation; inspect the event sample or run a controlled policy "
            "replay if follow-up review is needed, and do not auto-quarantine the client."
        )
        return RiskAssessment(
            score=score,
            severity=severity,
            features=features,
            sufficient_samples=sufficient_samples,
            explanation=explanation,
            recommended_action=recommended_action,
        )

    sufficient_samples = True
    if score >= 75:
        severity = SEVERITY_HIGH
    elif score >= 50:
        severity = SEVERITY_MEDIUM
    else:
        severity = SEVERITY_NONE

    top_indicators = _top_contributing_indicators(features)
    if severity == SEVERITY_NONE:
        signal_note = f" (notable indicators: {', '.join(top_indicators)})" if top_indicators else ""
        explanation = (
            f"Behavioural risk score {score}/100 across {features.event_count} queries remains within "
            f"normal operating thresholds{signal_note}; any minor deviation warrants routine review "
            "only and is not proof of malware or tunnelling."
        )
        recommended_action = (
            "No immediate change needed; inspect the event sample or run a controlled policy "
            "replay if auditing this client, and do not auto-quarantine the client."
        )
    else:
        drivers = ", ".join(top_indicators) if top_indicators else "combined statistical indicators"
        explanation = (
            f"{severity} behavioural DNS anomaly score ({score}/100) across {features.event_count} "
            f"queries, driven by {drivers}. This pattern warrants operator review and is not proof "
            "of malware or tunnelling."
        )
        recommended_action = (
            "Inspect the event sample or run a controlled policy replay before adjusting rules; "
            "do not auto-quarantine the client."
        )

    return RiskAssessment(
        score=score,
        severity=severity,
        features=features,
        sufficient_samples=sufficient_samples,
        explanation=explanation,
        recommended_action=recommended_action,
    )


def score_window(
    window_or_features: Sequence[WindowEvent] | FeatureVector,
    min_events: int = 10,
) -> RiskAssessment:
    """Evaluate either a ``FeatureVector`` or a sequence of ``WindowEvent`` items."""
    if isinstance(window_or_features, FeatureVector):
        features = window_or_features
    else:
        features = extract_features(window_or_features, min_events=min_events)
    return score_features(features, min_events=min_events)
