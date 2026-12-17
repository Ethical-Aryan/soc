"""Comprehensive unit tests for all 6 detection rules, risk scoring, and false positives."""

from datetime import UTC, datetime, timedelta

from app.engine.detection.contracts import DetectionConfig, EventRecord
from app.engine.detection.registry import evaluate_all_rules
from app.engine.detection.risk_scoring import compute_risk_score
from app.engine.detection.rules.account_compromise import AccountCompromiseRule
from app.engine.detection.rules.brute_force import BruteForceRule
from app.engine.detection.rules.data_access_anomaly import DataAccessAnomalyRule
from app.engine.detection.rules.network_anomaly import NetworkAnomalyRule
from app.engine.detection.rules.privilege_escalation import PrivilegeEscalationRule
from app.engine.detection.rules.suspicious_login import SuspiciousLoginRule

_T0 = datetime(2026, 12, 16, 12, 0, 0, tzinfo=UTC)


def _ev(
    idx: int,
    *,
    offset_sec: int = 0,
    event_type: str = "authentication",
    action: str = "ssh_login",
    status: str = "failure",
    severity: str = "low",
    source_ip: str | None = "198.51.100.42",
    destination_ip: str | None = "10.14.1.10",
    destination_port: int | None = 22,
    username: str | None = "alice",
    hostname: str | None = "dmz-bastion-01",
    process_name: str | None = None,
    http_path: str | None = None,
    raw_log: str = "synthetic event",
    attributes: dict | None = None,
) -> EventRecord:
    return EventRecord(
        db_id=f"00000000-0000-0000-0000-{idx:012d}",
        event_id=f"VG-EVT-{idx:016d}",
        timestamp=_T0 + timedelta(seconds=offset_sec),
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=destination_port,
        protocol="TCP",
        username=username,
        hostname=hostname,
        event_type=event_type,
        action=action,
        status=status,
        severity=severity,
        process_name=process_name,
        http_method="GET" if http_path else None,
        http_path=http_path,
        http_status=200 if http_path else None,
        raw_log=raw_log,
        source_file="synthetic.json",
        attributes=attributes or {},
    )


def test_risk_score_separates_severity_confidence_and_asset_criticality():
    cfg = DetectionConfig()
    s_default, b_default = compute_risk_score(
        severity="high",
        confidence=0.80,
        event_count=5,
        hostnames=["workstation-01"],
        impact_category="credential_access",
        config=cfg,
    )
    s_prod_db, b_prod_db = compute_risk_score(
        severity="high",
        confidence=0.80,
        event_count=5,
        hostnames=["prod-db-02"],
        impact_category="credential_access",
        config=cfg,
    )
    assert s_prod_db > s_default
    assert b_default["severity"] == "high"
    assert b_default["confidence"] == 0.80
    assert b_prod_db["asset_criticality_multiplier"] == 1.25

    s_low_conf, _ = compute_risk_score(
        severity="high",
        confidence=0.30,
        event_count=5,
        hostnames=["workstation-01"],
        impact_category="credential_access",
        config=cfg,
    )
    assert s_low_conf < s_default


def test_brute_force_rule_positive_and_benign_typos():
    cfg = DetectionConfig(brute_force_failure_threshold=5, brute_force_window_seconds=300)
    rule = BruteForceRule()

    # Normal: 2 password typos -> ZERO alerts (no false positive)
    benign = [_ev(1, offset_sec=0), _ev(2, offset_sec=20), _ev(3, offset_sec=40, status="success")]
    assert rule.evaluate(benign, cfg) == []

    # Attack: 5 failures followed by success -> CRITICAL with high confidence
    attack = [_ev(i, offset_sec=i * 15) for i in range(1, 6)] + [
        _ev(6, offset_sec=100, status="success")
    ]
    alerts = rule.evaluate(attack, cfg)
    assert len(alerts) >= 1
    assert alerts[0].severity == "critical"
    assert alerts[0].confidence >= 0.90
    assert alerts[0].rule_id == "DET-AUTH-BRUTE-001"
    assert len(alerts[0].evidence_event_ids) == 6


def test_suspicious_login_weak_indicator_and_trusted_ip_suppression():
    rule = SuspiciousLoginRule()
    # Trusted VPN IP should not trigger unusual source alert
    cfg_trusted = DetectionConfig(trusted_source_ips={"198.51.100.200"})
    normal_events = [
        _ev(1, offset_sec=0, status="success", source_ip="10.14.0.10"),
        _ev(2, offset_sec=300, status="success", source_ip="198.51.100.200"),
    ]
    assert rule.evaluate(normal_events, cfg_trusted) == []

    # New untrusted external IP -> weak indicator alert (never auto-compromise!)
    cfg = DetectionConfig()
    unusual_events = [
        _ev(1, offset_sec=0, status="success", source_ip="10.14.0.10"),
        _ev(2, offset_sec=300, status="success", source_ip="203.0.113.55"),
    ]
    alerts = rule.evaluate(unusual_events, cfg)
    assert len(alerts) == 1
    assert alerts[0].is_weak_indicator is True
    assert alerts[0].confidence < 0.70


def test_privilege_escalation_rule_positive_and_benign():
    cfg = DetectionConfig()
    rule = PrivilegeEscalationRule()

    benign_sudo = [
        _ev(
            1,
            event_type="linux_system",
            action="sudo_systemctl_status",
            status="success",
            process_name="sudo",
            raw_log="sudo: alice : COMMAND=/usr/bin/systemctl status nginx",
        )
    ]
    assert rule.evaluate(benign_sudo, cfg) == []

    evil_sudo = [
        _ev(
            2,
            event_type="linux_system",
            action="sudo_root_shell",
            status="success",
            process_name="sudo",
            raw_log="sudo: svc_deploy : USER=root ; COMMAND=/usr/bin/python3 -c import pty",
        )
    ]
    alerts = rule.evaluate(evil_sudo, cfg)
    assert len(alerts) == 1
    assert alerts[0].severity == "critical"
    assert alerts[0].mitre_technique == "T1548.003"


def test_account_compromise_requires_multiple_indicators():
    cfg = DetectionConfig(compromise_min_failures=3, compromise_distinct_ip_threshold=2)
    rule = AccountCompromiseRule()

    # Single weak cue (just 1 login from external IP) MUST NOT flag compromise
    single_cue = [_ev(1, status="success", source_ip="203.0.113.10")]
    assert rule.evaluate(single_cue, cfg) == []

    # Multiple correlated indicators: 3 fails + success + second IP + sensitive read
    multi = [
        _ev(1, offset_sec=0, status="failure", source_ip="198.51.100.42"),
        _ev(2, offset_sec=10, status="failure", source_ip="198.51.100.42"),
        _ev(3, offset_sec=20, status="failure", source_ip="198.51.100.42"),
        _ev(4, offset_sec=40, status="success", source_ip="198.51.100.42"),
        _ev(5, offset_sec=90, status="success", source_ip="203.0.113.99"),
        _ev(
            6,
            offset_sec=120,
            event_type="web_server",
            action="http_get",
            status="success",
            http_path="/api/v1/export?file=payroll.csv",
            source_ip="203.0.113.99",
        ),
    ]
    alerts = rule.evaluate(multi, cfg)
    assert len(alerts) == 1
    assert alerts[0].severity == "critical"
    assert alerts[0].confidence >= 0.90


def test_data_access_and_network_anomaly_rules_and_benign():
    cfg = DetectionConfig()

    # Benign web health check & single small internal flow -> ZERO alerts
    benign = [
        _ev(1, event_type="web_server", action="http_get", status="success", http_path="/health"),
        _ev(
            2,
            event_type="network_firewall",
            action="allow",
            status="success",
            source_ip="10.14.0.5",
            destination_ip="10.14.1.24",
            destination_port=443,
            attributes={"bytes_out": 4096},
        ),
    ]
    assert DataAccessAnomalyRule().evaluate(benign, cfg) == []
    assert NetworkAnomalyRule().evaluate(benign, cfg) == []

    # Sensitive resource + outbound exfil + port sweep + unexpected C2 port
    suspicious = [
        _ev(
            10,
            event_type="web_server",
            action="http_get",
            status="success",
            http_path="/api/v1/export?file=/etc/shadow",
        ),
        _ev(
            11,
            event_type="network_firewall",
            action="allow",
            status="success",
            source_ip="10.14.8.10",
            destination_ip="192.0.2.88",
            destination_port=4444,
            attributes={"bytes_out": 600 * 1024 * 1024},
        ),
    ] + [
        _ev(
            20 + p,
            offset_sec=p,
            event_type="network_firewall",
            action="drop",
            status="blocked",
            source_ip="198.51.100.77",
            destination_ip="10.14.1.10",
            destination_port=20 + p,
        )
        for p in range(6)
    ]

    all_alerts = evaluate_all_rules(suspicious, cfg)
    rule_ids = {a.rule_id for a in all_alerts}
    assert "DET-DATA-ANOM-005" in rule_ids
    assert "DET-NET-ANOM-006" in rule_ids
