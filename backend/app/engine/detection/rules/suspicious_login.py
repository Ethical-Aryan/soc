"""Rule 2: Suspicious login patterns (new/unusual IP, off-hours, abnormal frequency)."""

from collections import defaultdict

from app.engine.detection.contracts import (
    DetectionAlert,
    DetectionConfig,
    EventRecord,
    build_dedupe_key,
    is_private_ip,
)
from app.engine.detection.risk_scoring import compute_risk_score


def _is_login_success(ev: EventRecord) -> bool:
    return ev.event_type in {"authentication", "windows_security"} and ev.status == "success" and any(
        tok in ev.action for tok in ("login", "ssh", "auth", "logon", "4624")
    )


class SuspiciousLoginRule:
    rule_id = "DET-AUTH-SUSP-002"
    name = "Suspicious Login Pattern"
    description = (
        "Flags unusual login behavior including new/external source IPs for an account, "
        "off-hours interactive logins, or abnormally high login frequency."
    )
    mitre_tactic = "Initial Access"
    mitre_technique = "T1078"
    default_severity = "medium"

    def evaluate(
        self, events: list[EventRecord], config: DetectionConfig
    ) -> list[DetectionAlert]:
        logins = sorted([e for e in events if _is_login_success(e)], key=lambda e: e.timestamp)
        if not logins:
            return []

        by_user: dict[str, list[EventRecord]] = defaultdict(list)
        for ev in logins:
            if ev.username:
                by_user[ev.username].append(ev)

        alerts: list[DetectionAlert] = []
        window = config.suspicious_login_window_seconds

        for username, group in by_user.items():
            # 1. Abnormal login frequency burst
            left = 0
            burst: list[EventRecord] = []
            for right in range(len(group)):
                while (group[right].timestamp - group[left].timestamp).total_seconds() > window:
                    left += 1
                cand = group[left : right + 1]
                if len(cand) >= config.suspicious_login_freq_threshold and len(cand) > len(burst):
                    burst = cand

            if burst:
                src_ips = sorted({e.source_ip for e in burst if e.source_ip})
                hosts = sorted({e.hostname for e in burst if e.hostname})
                w_start, w_end = burst[0].timestamp, burst[-1].timestamp
                trigger_ids = [e.db_id for e in burst]
                risk_score, breakdown = compute_risk_score(
                    severity="medium",
                    confidence=0.64,
                    event_count=len(burst),
                    hostnames=hosts,
                    impact_category="initial_access",
                    config=config,
                )
                alerts.append(
                    DetectionAlert(
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        mitre_tactic=self.mitre_tactic,
                        mitre_technique=self.mitre_technique,
                        title=f"Abnormal login frequency for account '{username}'",
                        explanation=(
                            f"Account '{username}' recorded {len(burst)} successful logins within "
                            f"{window}s (threshold={config.suspicious_login_freq_threshold}) across "
                            f"{len(src_ips)} source IP(s). This may reflect automated scripts or stolen credentials."
                        ),
                        recommended_steps=[
                            "Check whether this account is an automated service identity running scheduled jobs.",
                            "Inspect session origins and user-agent / SSH client metadata for anomalies.",
                            "Confirm activity with the account owner before escalating to containment.",
                        ],
                        timestamp=w_end,
                        window_start=w_start,
                        window_end=w_end,
                        severity="medium",
                        confidence=0.64,
                        risk_score=risk_score,
                        risk_breakdown=breakdown,
                        is_weak_indicator=True,
                        correlation_usernames=[username],
                        correlation_source_ips=src_ips,
                        correlation_hostnames=hosts,
                        trigger_event_db_ids=trigger_ids,
                        supporting_event_db_ids=[],
                        evidence_event_ids=[e.event_id for e in burst],
                        dedupe_key=build_dedupe_key(
                            self.rule_id, w_start, [username], src_ips, hosts, trigger_ids
                        ),
                    )
                )

            # 2. Unusual/new external IP (only when NOT in trusted list, marked as weak indicator!)
            seen_ips: set[str] = set()
            for ev in group:
                if not ev.source_ip:
                    continue
                is_external = not is_private_ip(ev.source_ip) and ev.source_ip not in config.trusted_source_ips
                is_new_after_baseline = bool(seen_ips) and ev.source_ip not in seen_ips
                seen_ips.add(ev.source_ip)

                is_off_hours = (
                    config.off_hours_utc_start <= ev.timestamp.hour < config.off_hours_utc_end
                )
                if is_external and (is_new_after_baseline or is_off_hours):
                    reasons = []
                    if is_new_after_baseline:
                        reasons.append("new source IP differing from prior baseline logins")
                    if is_off_hours:
                        reasons.append(f"off-hours UTC logon ({ev.timestamp.hour:02d}:00)")
                    hosts = [ev.hostname] if ev.hostname else []
                    confidence = 0.62 if (is_new_after_baseline and is_off_hours) else 0.50
                    severity = "medium" if is_new_after_baseline else "low"
                    risk_score, breakdown = compute_risk_score(
                        severity=severity,
                        confidence=confidence,
                        event_count=1,
                        hostnames=hosts,
                        impact_category="initial_access",
                        config=config,
                    )
                    alerts.append(
                        DetectionAlert(
                            rule_id=self.rule_id,
                            rule_name=self.name,
                            mitre_tactic=self.mitre_tactic,
                            mitre_technique=self.mitre_technique,
                            title=f"Unusual login source ({ev.source_ip}) for '{username}'",
                            explanation=(
                                f"Successful authentication for '{username}' from external IP "
                                f"{ev.source_ip} matched weak indicator(s): {', '.join(reasons)}. "
                                f"Single unusual logins do NOT confirm compromise without corroborating evidence."
                            ),
                            recommended_steps=[
                                "Verify geolocation/ASN and check whether the user was traveling or using a new ISP/VPN.",
                                "Correlate against recent failed logins, privilege changes, or data exports for this user.",
                                "Mark as benign if verified legitimate or under_investigation if unconfirmed.",
                            ],
                            timestamp=ev.timestamp,
                            window_start=ev.timestamp,
                            window_end=ev.timestamp,
                            severity=severity,
                            confidence=confidence,
                            risk_score=risk_score,
                            risk_breakdown=breakdown,
                            is_weak_indicator=True,
                            correlation_usernames=[username],
                            correlation_source_ips=[ev.source_ip],
                            correlation_hostnames=hosts,
                            trigger_event_db_ids=[ev.db_id],
                            supporting_event_db_ids=[],
                            evidence_event_ids=[ev.event_id],
                            dedupe_key=build_dedupe_key(
                                self.rule_id, ev.timestamp, [username], [ev.source_ip], hosts, [ev.db_id]
                            ),
                        )
                    )

        return alerts
