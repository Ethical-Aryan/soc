"""Isolation Forest behavioural anomaly scoring with feature-level explanations."""

import hashlib
import math
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import numpy as np

from app.engine.detection.contracts import EventRecord
from app.engine.ml.baseline_trainer import load_or_train_model
from app.engine.ml.features import FEATURE_NAMES, EntityWindowVector, extract_entity_window_features


@dataclass(frozen=True, slots=True)
class FeatureContribution:
    feature: str
    value: float
    baseline_mean: float
    z_score: float
    description: str


@dataclass(frozen=True, slots=True)
class MlAnomalyCandidate:
    rule_id: str
    rule_name: str
    model_version: str
    entity_key: str
    window_start: datetime
    window_end: datetime
    severity: str  # low | medium | high | critical (kept distinct from anomaly_score & confidence)
    confidence: float  # 0.0 - 1.0
    anomaly_score: float  # 0.0 - 1.0 (normalized Isolation Forest anomaly intensity)
    risk_score: float  # 0.0 - 100.0 (transparent hybrid score)
    risk_breakdown: dict[str, Any]
    title: str
    explanation: str
    recommended_steps: list[str]
    top_features: list[FeatureContribution]
    correlation_usernames: list[str]
    correlation_source_ips: list[str]
    correlation_hostnames: list[str]
    trigger_event_db_ids: list[str]
    evidence_event_ids: list[str]
    dedupe_key: str


def _normalize_anomaly_score(decision_val: float) -> float:
    """Map IsolationForest decision_function (negative=outlier, positive=inlier) into [0, 1]."""
    # Calibrated sigmoid centered at decision_function=0 (the IsolationForest boundary)
    prob = 1.0 / (1.0 + math.exp(6.0 * decision_val))
    return round(max(0.0, min(1.0, prob)), 4)


def _explain_vector(
    vec: EntityWindowVector, metadata: dict[str, Any], top_k: int = 3
) -> list[FeatureContribution]:
    means = metadata.get("feature_means", {})
    stds = metadata.get("feature_stds", {})
    contribs: list[FeatureContribution] = []
    for name in FEATURE_NAMES:
        val = float(vec.feature_map[name])
        b_mean = float(means.get(name, 0.0))
        b_std = max(0.25, float(stds.get(name, 1.0)))
        z = (val - b_mean) / b_std
        if z > 0.75:
            contribs.append(
                FeatureContribution(
                    feature=name,
                    value=val,
                    baseline_mean=b_mean,
                    z_score=round(z, 2),
                    description=f"{name}={val:g} (+{z:.1f}σ vs benign baseline {b_mean:.2f})",
                )
            )
    contribs.sort(key=lambda c: c.z_score, reverse=True)
    return contribs[:top_k]


def evaluate_isolation_forest(
    events: list[EventRecord],
    *,
    artifact_dir: Path,
    contamination: float = 0.05,
    window_seconds: int = 900,
    anomaly_threshold: float = 0.52,
    deterministic_event_ids: set[str] | None = None,
) -> tuple[list[MlAnomalyCandidate], dict[str, Any]]:
    """Score entity-window vectors with Isolation Forest and emit explainable ML anomalies."""
    vectors = extract_entity_window_features(events, window_seconds=window_seconds)
    pipeline, metadata = load_or_train_model(artifact_dir, contamination=contamination)
    if not vectors:
        return [], metadata

    mat = np.asarray([v.vector for v in vectors], dtype=np.float64)
    raw_decisions = pipeline.decision_function(mat)
    preds = pipeline.predict(mat)

    det_ev_ids = deterministic_event_ids or set()
    candidates: list[MlAnomalyCandidate] = []

    for idx, vec in enumerate(vectors):
        decision_val = float(raw_decisions[idx])
        norm_score = _normalize_anomaly_score(decision_val)
        is_outlier = int(preds[idx]) == -1 or norm_score >= anomaly_threshold
        if not is_outlier:
            continue

        top_feats = _explain_vector(vec, metadata)
        if not top_feats:
            continue

        corroborated = bool(set(vec.evidence_event_ids) & det_ev_ids)

        # Keep severity, confidence, anomaly_score, and overall risk_score explicitly separated
        if norm_score >= 0.85:
            severity = "high"
        elif norm_score >= 0.65:
            severity = "medium"
        else:
            severity = "low"

        # ML anomaly confidence starts conservative; rises when corroborated by deterministic evidence
        confidence = round(min(0.88, 0.45 + 0.30 * norm_score + (0.12 if corroborated else 0.0)), 3)
        sev_base = {"low": 25.0, "medium": 50.0, "high": 72.0, "critical": 88.0}[severity]
        hybrid_risk = round(
            min(100.0, (sev_base * 0.55 + norm_score * 100.0 * 0.45) * (0.65 + 0.35 * confidence)),
            2,
        )

        feat_summary = "; ".join(c.description for c in top_feats)
        dedupe = hashlib.sha256(
            f"ML-IFOREST-001|{metadata['model_version']}|{vec.entity_key}|{vec.window_start.isoformat()}".encode(
                "utf-8"
            )
        ).hexdigest()

        candidates.append(
            MlAnomalyCandidate(
                rule_id="ML-IFOREST-001",
                rule_name="Isolation Forest Behavioural Anomaly",
                model_version=str(metadata["model_version"]),
                entity_key=vec.entity_key,
                window_start=vec.window_start,
                window_end=vec.window_end,
                severity=severity,
                confidence=confidence,
                anomaly_score=norm_score,
                risk_score=hybrid_risk,
                risk_breakdown={
                    "detection_source": "ml_isolation_forest",
                    "model_version": metadata["model_version"],
                    "raw_decision_function": round(decision_val, 5),
                    "normalized_anomaly_score": norm_score,
                    "severity": severity,
                    "confidence": confidence,
                    "corroborated_by_deterministic": corroborated,
                    "top_contributing_features": [
                        {
                            "feature": c.feature,
                            "value": c.value,
                            "baseline_mean": c.baseline_mean,
                            "z_score": c.z_score,
                        }
                        for c in top_feats
                    ],
                    "formula": "clamp((sev_base*0.55 + anomaly_score*45) * (0.65 + 0.35*confidence), 0, 100)",
                    "final_risk_score": hybrid_risk,
                },
                title=f"Behavioural anomaly for '{vec.entity_key}' (score {norm_score:.2f})",
                explanation=(
                    f"Isolation Forest ({metadata['model_version']}) flagged entity '{vec.entity_key}' "
                    f"in window {vec.window_start.isoformat()}–{vec.window_end.isoformat()} with "
                    f"normalized anomaly score {norm_score:.3f}. Key drivers: {feat_summary}."
                    + (
                        " Corroborated by deterministic rule findings (deterministic verdicts preserved unchanged)."
                        if corroborated
                        else " Treat as a weak behavioural anomaly indicator until verified against raw logs."
                    )
                ),
                recommended_steps=[
                    f"Inspect raw events for entity '{vec.entity_key}' during {vec.window_start.isoformat()}.",
                    "Cross-check top deviating features against approved maintenance or batch activity.",
                    "Escalate only if corroborated by deterministic rule hits or raw evidence.",
                ],
                top_features=top_feats,
                correlation_usernames=vec.usernames,
                correlation_source_ips=vec.source_ips,
                correlation_hostnames=vec.hostnames,
                trigger_event_db_ids=vec.event_db_ids[:15],
                evidence_event_ids=vec.evidence_event_ids[:25],
                dedupe_key=dedupe,
            )
        )

    candidates.sort(key=lambda c: (c.anomaly_score, c.window_end), reverse=True)
    return candidates, metadata
