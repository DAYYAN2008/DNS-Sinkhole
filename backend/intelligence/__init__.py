"""Explainable behavioural DNS anomaly intelligence package (Phase 4)."""

from backend.intelligence.alerts import AnomalyAlertData, AnomalyDetector
from backend.intelligence.features import FeatureVector, extract_features, normalized_label_entropy
from backend.intelligence.scorer import (
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    SEVERITY_NONE,
    RiskAssessment,
    score_features,
    score_window,
)
from backend.intelligence.windows import (
    ClientWindowStore,
    WindowEvent,
    canonicalize_qname,
    extract_leftmost_label,
)

__all__ = [
    "AnomalyAlertData",
    "AnomalyDetector",
    "ClientWindowStore",
    "FeatureVector",
    "RiskAssessment",
    "SEVERITY_HIGH",
    "SEVERITY_MEDIUM",
    "SEVERITY_NONE",
    "WindowEvent",
    "canonicalize_qname",
    "extract_features",
    "extract_leftmost_label",
    "normalized_label_entropy",
    "score_features",
    "score_window",
]
