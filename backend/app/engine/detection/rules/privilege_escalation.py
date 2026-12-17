"""Rule 3: Privilege escalation & unusual privileged account activity."""

from app.engine.detection.contracts import (
    DetectionAlert,
    DetectionConfig,
    EventRecord,
    build_dedupe_key,
    is_private_ip,
)
from app.engine.detection.risk_scoring import compute_risk_score

_PRIV_CHANGE_ACTIONS = (
    "win_event_4672",
    "win_event_4720",
    "win_event_4728",
    "win_event_4732",
    "role_change",
    "grant_admin",
    "privilege_escalation",
)
_RISKY_CMD_MARKERS = ("pty", "/bin/sh", "/bin/bash", "nopasswd", "chmod +s", "visudo", "net localgroup", "mimikatz")


class PrivilegeEscalationRule:
    rule_id = "DET-PRIV-ESC-003"
    name = "Privilege Escalation & Admin Anomaly"
    description = (
        "Detects administrative privilege assignments (e.g. EventID 4672/4728), high-risk "
        "sudo root shell commands, and unusual external privileged account usage."
    )
    mitre_tactic = "Privilege Escalation"
    mitre_technique = "T1548"
    default_severity = "high"

    def evaluate(
        self, events: list[EventRecord], config: DetectionConfig
    ) -> list[DetectionAlert]:
        alerts: list[DetectionAlert] = []
        for ev in sorted(events, key=lambda e: e.timestamp):
            action_l = ev.action.lower()
            raw_l = ev.raw_log.lower()
            user_l = (ev.username or "").lower()

            is_priv_event = any(tok in action_l for tok in _PRIV_CHANGE_ACTIONS)
            is_risky_sudo = ("sudo" in action_l or (ev.process_name or "").lower() == "sudo") and (
                any(m in raw_l for m in _RISKY_CMD_MARKERS) or "root" in action_l
            )
            is_external_priv_login = (
                ev.event_type in {"authentication", "windows_security"}
                and ev.status == "success"
                and user_l in config.privileged_accounts
                and bool(ev.source_ip)
                and not is_private_ip(ev.source_ip)
                and ev.source_ip not in config.trusted_source_ips
            )

            if not (is_priv_event or is_risky_sudo or is_external_priv_login):
                continue

            if is_risky_sudo:
                reason = "high-risk sudo privilege escalation command detected"
                severity = "critical"
                confidence = 0.88
                technique = "T1548.003"
                is_weak = False
            elif is_external_priv_login:
                reason = f"privileged account '{ev.username}' authenticated from external IP {ev.source_ip}"
                severity = "high"
                confidence = 0.72
                technique = "T1078.003"
                is_weak = False
            else:
                reason = f"administrative privilege change/assignment action '{ev.action}'"
                severity = "high"
                confidence = 0.76
                technique = "T1098"
                is_weak = False

            usernames = [ev.username] if ev.username else []
            src_ips = [ev.source_ip] if ev.source_ip else []
            hosts = [ev.hostname] if ev.hostname else []
            risk_score, breakdown = compute_risk_score(
                severity=severity,
                confidence=confidence,
                event_count=1,
                hostnames=hosts,
                impact_category="privilege_escalation",
                config=config,
            )

            alerts.append(
                DetectionAlert(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    mitre_tactic=self.mitre_tactic,
                    mitre_technique=technique,
                    title=f"Privilege anomaly on {ev.hostname or 'unknown host'} ({ev.username or 'unknown'})",
                    explanation=(
                        f"Event {ev.event_id} triggered because {reason}. "
                        f"Verify against approved change tickets and IAM audit trails."
                    ),
                    recommended_steps=[
                        "Confirm whether an approved change ticket or PAM elevation session authorized this privilege action.",
                        "Inspect subsequent commands, scheduled tasks, or lateral connections executed by this identity.",
                        "Revoke unauthorized privilege grants and rotate affected administrative credentials.",
                    ],
                    timestamp=ev.timestamp,
                    window_start=ev.timestamp,
                    window_end=ev.timestamp,
                    severity=severity,
                    confidence=confidence,
                    risk_score=risk_score,
                    risk_breakdown=breakdown,
                    is_weak_indicator=is_weak,
                    correlation_usernames=usernames,
                    correlation_source_ips=src_ips,
                    correlation_hostnames=hosts,
                    trigger_event_db_ids=[ev.db_id],
                    supporting_event_db_ids=[],
                    evidence_event_ids=[ev.event_id],
                    dedupe_key=build_dedupe_key(
                        self.rule_id, ev.timestamp, usernames, src_ips, hosts, [ev.db_id]
                    ),
                )
            )
        return alerts
