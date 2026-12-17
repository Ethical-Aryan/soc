"""Configurable, transparent risk scoring keeping severity and confidence distinct."""

from typing import Any

from app.engine.detection.contracts import DetectionConfig

_SEVERITY_BASE_SCORE = {
    "low": 22.0,
    "medium": 46.0,
    "high": 70.0,
    "critical": 88.0,
}

_IMPACT_POINTS = {
    "credential_access": 8.0,
    "initial_access": 6.0,
    "privilege_escalation": 12.0,
    "lateral_movement": 10.0,
    "collection": 9.0,
    "exfiltration": 14.0,
    "discovery": 4.0,
    "reconnaissance": 4.0,
    "account_compromise": 13.0,
}


def compute_risk_score(
    *,
    severity: str,
    confidence: float,
    event_count: int,
    hostnames: list[str],
    impact_category: str,
    config: DetectionConfig,
) -> tuple[float, dict[str, Any]]:
    """Compute bounded 0-100 risk score with full explainable factor breakdown."""
    conf_clamped = max(0.0, min(1.0, round(confidence, 3)))
    base = _SEVERITY_BASE_SCORE.get(severity.lower(), 30.0)

    # Related event volume bonus (capped at +12 so huge scans don't max out weak rules)
    volume_bonus = min(12.0, max(0.0, (max(1, event_count) - 1) * 1.5))
    impact_bonus = _IMPACT_POINTS.get(impact_category.lower(), 5.0)

    # Confidence scales the combined raw score fairly (never collapses to 0 for high severity)
    confidence_multiplier = round(0.45 + 0.55 * conf_clamped, 3)

    # Highest asset criticality among correlated hosts
    asset_mult = config.default_asset_criticality
    critical_host = None
    for host in hostnames:
        h_lower = host.lower()
        for key, mult in config.asset_criticality_map.items():
            if h_lower == key or h_lower.startswith(f"{key}."):
                if mult > asset_mult:
                    asset_mult = mult
                    critical_host = host

    raw = (base + volume_bonus + impact_bonus) * confidence_multiplier * asset_mult
    final_score = round(max(0.0, min(100.0, raw)), 2)

    breakdown = {
        "severity": severity,
        "severity_base": base,
        "confidence": conf_clamped,
        "confidence_multiplier": confidence_multiplier,
        "related_event_count": event_count,
        "event_volume_bonus": round(volume_bonus, 2),
        "impact_category": impact_category,
        "impact_bonus": impact_bonus,
        "asset_criticality_multiplier": asset_mult,
        "highest_criticality_host": critical_host,
        "formula": "clamp((severity_base + volume_bonus + impact_bonus) * (0.45 + 0.55*confidence) * asset_criticality, 0, 100)",
        "final_risk_score": final_score,
    }
    return final_score, breakdown
