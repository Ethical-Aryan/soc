"""Unit tests for deterministic attack reconstruction, gap honesty, and benign traffic."""

from datetime import UTC, datetime, timedelta

from app.engine.correlation.reconstructor import (
    DetectionLinkInput,
    reconstruct_incidents,
)
from app.engine.detection.contracts import EventRecord

_T0 = datetime(2026, 12, 16, 1, 0, 0, tzinfo=UTC)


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
    username: str | None = "svc_deploy",
    hostname: str | None = "dmz-bastion-01",
    http_path: str | None = None,
    raw_log: str = "log",
    attributes: dict | None = None,
) -> EventRecord:
    return EventRecord(
        db_id=f"10000000-0000-0000-0000-{idx:012d}",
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
        process_name="sshd" if event_type == "authentication" else None,
        http_method="GET" if http_path else None,
        http_path=http_path,
        http_status=200 if http_path else None,
        raw_log=raw_log,
        source_file="synthetic.json",
        attributes=attributes or {},
    )


def test_normal_benign_activity_produces_zero_incidents():
    normal = [
        _ev(1, offset_sec=0, status="success", source_ip="10.14.0.12", username="alice"),
        _ev(2, offset_sec=120, event_type="web_server", action="http_get", status="success", http_path="/health", username="alice"),
        _ev(3, offset_sec=240, event_type="network_firewall", action="allow", status="success", source_ip="10.14.0.12", destination_ip="10.14.1.24", destination_port=443),
    ]
    assert reconstruct_incidents(normal, []) == []


def test_multi_stage_attack_correlates_without_inventing_missing_stages():
    # Credential compromise -> jumps straight to Exfiltration (no Lateral Movement or Collection!)
    evs = [
        _ev(1, offset_sec=0, status="failure", severity="medium", attributes={"session_id": "sess-99"}),
        _ev(2, offset_sec=20, status="failure", severity="medium", attributes={"session_id": "sess-99"}),
        _ev(3, offset_sec=40, status="success", severity="high", attributes={"session_id": "sess-99"}),
        _ev(
            4,
            offset_sec=300,
            event_type="network_firewall",
            action="allow",
            status="success",
            severity="critical",
            source_ip="10.14.1.10",
            destination_ip="192.0.2.88",
            destination_port=443,
            username="svc_deploy",
            attributes={"bytes_out": 500 * 1024 * 1024},
        ),
    ]
    dets = [
        DetectionLinkInput(
            detection_id="VG-DET-1",
            rule_code="DET-AUTH-BRUTE-001",
            rule_name="Brute force",
            mitre_tactic="Credential Access",
            mitre_technique="T1110.001",
            severity="critical",
            confidence=0.92,
            is_weak_indicator=False,
            status="confirmed",
            event_db_ids=[evs[0].db_id, evs[1].db_id, evs[2].db_id],
        ),
        DetectionLinkInput(
            detection_id="VG-DET-2",
            rule_code="DET-NET-ANOM-006",
            rule_name="Outbound spike",
            mitre_tactic="Exfiltration",
            mitre_technique="T1041",
            severity="critical",
            confidence=0.90,
            is_weak_indicator=False,
            status="new",
            event_db_ids=[evs[3].db_id],
        ),
    ]
    incidents = reconstruct_incidents(evs, dets)
    assert len(incidents) == 1
    inc = incidents[0]

    # Must ONLY list evidenced stages — NEVER invent Privilege Escalation / Lateral Movement / Collection!
    assert inc.observed_stages == ["Credential Compromise", "Exfiltration Indicators"]
    assert "Lateral Movement" not in inc.observed_stages
    assert "Collection" not in inc.observed_stages
    # Missing gap MUST be explicitly documented!
    assert any("intermediate" in m.lower() or "no " in m.lower() for m in inc.missing_evidence)
    # Epistemic breakdown distinguishes confirmed vs suspicious
    assert inc.epistemic_summary["confirmed_observations"] >= 1
    assert inc.epistemic_summary["suspicious_indicators"] >= 1
    # Pivot edge between 10.14.1.10 target and 10.14.1.10 source is recorded explicitly!
    assert any(edge.correlation_type == "ip_pivot" for edge in inc.edges)
    assert any(edge.is_uncertain for edge in inc.edges)


def test_single_stage_weak_detection_stays_honest():
    ev = _ev(1, status="success", source_ip="203.0.113.55", severity="low")
    det = DetectionLinkInput(
        detection_id="VG-DET-WEAK",
        rule_code="DET-AUTH-SUSP-002",
        rule_name="Suspicious login",
        mitre_tactic="Initial Access",
        mitre_technique="T1078",
        severity="low",
        confidence=0.50,
        is_weak_indicator=True,
        status="new",
        event_db_ids=[ev.db_id],
    )
    incidents = reconstruct_incidents([ev], [det])
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.observed_stages == ["Initial Access"]
    assert inc.epistemic_summary["analyst_hypotheses"] == 1
    assert any("not assumed" in m.lower() for m in inc.missing_evidence)
