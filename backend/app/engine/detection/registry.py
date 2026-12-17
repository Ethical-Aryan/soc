"""Central registry executing all independent VAULTGUARD detection rule modules."""

from app.engine.detection.contracts import (
    BaseDetectionRule,
    DetectionAlert,
    DetectionConfig,
    EventRecord,
)
from app.engine.detection.rules.account_compromise import AccountCompromiseRule
from app.engine.detection.rules.brute_force import BruteForceRule
from app.engine.detection.rules.data_access_anomaly import DataAccessAnomalyRule
from app.engine.detection.rules.network_anomaly import NetworkAnomalyRule
from app.engine.detection.rules.privilege_escalation import PrivilegeEscalationRule
from app.engine.detection.rules.suspicious_login import SuspiciousLoginRule


def get_all_rules() -> list[BaseDetectionRule]:
    """Return ordered list of independent explainable detection rule instances."""
    return [
        BruteForceRule(),
        SuspiciousLoginRule(),
        PrivilegeEscalationRule(),
        AccountCompromiseRule(),
        DataAccessAnomalyRule(),
        NetworkAnomalyRule(),
    ]


def evaluate_all_rules(
    events: list[EventRecord],
    config: DetectionConfig | None = None,
) -> list[DetectionAlert]:
    """Execute enabled rule modules over normalized events and deduplicate outputs."""
    cfg = config or DetectionConfig()
    if not events:
        return []

    deduped: dict[str, DetectionAlert] = {}
    for rule in get_all_rules():
        if cfg.enabled_rule_ids is not None and rule.rule_id not in cfg.enabled_rule_ids:
            continue
        for alert in rule.evaluate(events, cfg):
            existing = deduped.get(alert.dedupe_key)
            if existing is None or alert.risk_score > existing.risk_score:
                deduped[alert.dedupe_key] = alert

    return sorted(
        deduped.values(),
        key=lambda a: (a.risk_score, a.timestamp),
        reverse=True,
    )
