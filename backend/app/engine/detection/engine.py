"""Pure Python detection engine mapping normalized events to MITRE ATT&CK findings."""

from collections import defaultdict

from app.engine.contracts.dto import DetectedIncidentCandidate, NormalizedEvent

# Default rule catalog seeded into PostgreSQL `detection_rules` when absent.
DEFAULT_DETECTION_RULES: list[dict] = [
    {
        "rule_code": "VG-AUTH-001",
        "name": "SSH Brute Force Followed by Success",
        "description": "Detects repeated failed SSH logins from one IP followed by an accepted session.",
        "source_types": ["auth"],
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110.001",
        "default_severity": "critical",
        "threshold_count": 3,
        "window_seconds": 900,
    },
    {
        "rule_code": "VG-AUTH-004",
        "name": "Sudo Interactive / PTY Privilege Escalation",
        "description": "Detects sudo execution invoking interactive shells or Python PTY bridges.",
        "source_types": ["auth"],
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1548.003",
        "default_severity": "critical",
        "threshold_count": 1,
        "window_seconds": 300,
    },
    {
        "rule_code": "VG-WEB-003",
        "name": "Web Path Traversal & SQL Injection Probe",
        "description": "Detects directory traversal and SQL injection signatures in HTTP access logs.",
        "source_types": ["server"],
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190",
        "default_severity": "high",
        "threshold_count": 1,
        "window_seconds": 300,
    },
    {
        "rule_code": "VG-AUTH-007",
        "name": "Windows Special Privilege Assignment (4672)",
        "description": "Alerts on Event ID 4672 indicating high-privilege logon session assignment.",
        "source_types": ["auth"],
        "mitre_tactic": "Lateral Movement",
        "mitre_technique": "T1021.002",
        "default_severity": "critical",
        "threshold_count": 1,
        "window_seconds": 600,
    },
    {
        "rule_code": "VG-NET-009",
        "name": "Anomalous High-Volume Outbound Transfer",
        "description": "Detects outbound network flows transferring >= 1 GB in a single record.",
        "source_types": ["network"],
        "mitre_tactic": "Exfiltration",
        "mitre_technique": "T1041",
        "default_severity": "critical",
        "threshold_count": 1,
        "window_seconds": 900,
    },
]


def run_detections(
    events: list[NormalizedEvent],
    *,
    brute_force_threshold: int = 3,
    enabled_rule_codes: set[str] | None = None,
) -> list[DetectedIncidentCandidate]:
    """Evaluate pure detection rules over normalized events."""
    if not events:
        return []

    def is_enabled(code: str) -> bool:
        return enabled_rule_codes is None or code in enabled_rule_codes

    candidates: list[DetectedIncidentCandidate] = []

    # 1. VG-AUTH-001: SSH Brute Force (optionally followed by success)
    if is_enabled("VG-AUTH-001"):
        by_src: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            if ev.action in {"ssh_login_failed", "ssh_login_accepted"} and ev.src_ip:
                by_src[ev.src_ip].append(ev)

        for src_ip, group in by_src.items():
            failures = [e for e in group if e.action == "ssh_login_failed"]
            successes = [e for e in group if e.action == "ssh_login_accepted"]
            if len(failures) >= brute_force_threshold:
                ordered = sorted(group, key=lambda e: e.event_timestamp)
                compromised = bool(successes)
                first_seen, last_seen = ordered[0].event_timestamp, ordered[-1].event_timestamp
                candidates.append(
                    DetectedIncidentCandidate(
                        rule_code="VG-AUTH-001",
                        rule_name="SSH Brute Force Followed by Success",
                        title=(
                            f"SSH Brute Force Compromise from {src_ip}"
                            if compromised
                            else f"SSH Brute Force Attempt from {src_ip}"
                        ),
                        summary=(
                            f"Detected {len(failures)} failed SSH logins and "
                            f"{len(successes)} accepted login(s) from {src_ip}."
                        ),
                        severity="critical" if compromised else "high",
                        confidence_score=0.95 if compromised else 0.80,
                        mitre_tactic="Credential Access",
                        mitre_technique="T1110.001",
                        primary_src_ip=src_ip,
                        affected_hosts=sorted({e.host for e in group if e.host}),
                        affected_users=sorted({e.username for e in group if e.username}),
                        trigger_line_numbers=[e.line_number for e in (successes or failures[-1:])],
                        supporting_line_numbers=[e.line_number for e in failures],
                        first_seen_at=first_seen,
                        last_seen_at=last_seen,
                        dwell_time_seconds=max(0, int((last_seen - first_seen).total_seconds())),
                    )
                )

    # 2. VG-AUTH-004: Risky sudo privilege escalation
    if is_enabled("VG-AUTH-004"):
        risky_sudo = [
            e for e in events if e.action == "sudo_command" and e.severity == "critical"
        ]
        if risky_sudo:
            ordered = sorted(risky_sudo, key=lambda e: e.event_timestamp)
            first_seen, last_seen = ordered[0].event_timestamp, ordered[-1].event_timestamp
            candidates.append(
                DetectedIncidentCandidate(
                    rule_code="VG-AUTH-004",
                    rule_name="Sudo Interactive / PTY Privilege Escalation",
                    title="Suspicious Sudo Privilege Escalation",
                    summary=f"Detected {len(risky_sudo)} high-risk sudo command execution(s).",
                    severity="critical",
                    confidence_score=0.92,
                    mitre_tactic="Privilege Escalation",
                    mitre_technique="T1548.003",
                    primary_src_ip=None,
                    affected_hosts=sorted({e.host for e in risky_sudo if e.host}),
                    affected_users=sorted({e.username for e in risky_sudo if e.username}),
                    trigger_line_numbers=[e.line_number for e in risky_sudo],
                    supporting_line_numbers=[],
                    first_seen_at=first_seen,
                    last_seen_at=last_seen,
                    dwell_time_seconds=max(0, int((last_seen - first_seen).total_seconds())),
                )
            )

    # 3. VG-WEB-003: Web attacks (path traversal / SQLi)
    if is_enabled("VG-WEB-003"):
        web_hits = [e for e in events if e.category == "web_attack"]
        if web_hits:
            ordered = sorted(web_hits, key=lambda e: e.event_timestamp)
            first_seen, last_seen = ordered[0].event_timestamp, ordered[-1].event_timestamp
            candidates.append(
                DetectedIncidentCandidate(
                    rule_code="VG-WEB-003",
                    rule_name="Web Path Traversal & SQL Injection Probe",
                    title="Web Application Attack Probes Detected",
                    summary=f"Detected {len(web_hits)} suspicious HTTP traversal or SQLi probe(s).",
                    severity="high",
                    confidence_score=0.84,
                    mitre_tactic="Initial Access",
                    mitre_technique="T1190",
                    primary_src_ip=ordered[0].src_ip,
                    affected_hosts=sorted({e.host for e in web_hits if e.host}),
                    affected_users=[],
                    trigger_line_numbers=[e.line_number for e in web_hits],
                    supporting_line_numbers=[],
                    first_seen_at=first_seen,
                    last_seen_at=last_seen,
                    dwell_time_seconds=max(0, int((last_seen - first_seen).total_seconds())),
                )
            )

    # 4. VG-AUTH-007: Windows Event ID 4672
    if is_enabled("VG-AUTH-007"):
        priv_events = [e for e in events if e.action == "win_event_4672"]
        if priv_events:
            ordered = sorted(priv_events, key=lambda e: e.event_timestamp)
            first_seen, last_seen = ordered[0].event_timestamp, ordered[-1].event_timestamp
            candidates.append(
                DetectedIncidentCandidate(
                    rule_code="VG-AUTH-007",
                    rule_name="Windows Special Privilege Assignment (4672)",
                    title="Privileged Windows Logon Assignment (Event 4672)",
                    summary=f"Observed {len(priv_events)} Event ID 4672 special privilege assignment(s).",
                    severity="critical",
                    confidence_score=0.90,
                    mitre_tactic="Lateral Movement",
                    mitre_technique="T1021.002",
                    primary_src_ip=ordered[0].src_ip,
                    affected_hosts=sorted({e.host for e in priv_events if e.host}),
                    affected_users=sorted({e.username for e in priv_events if e.username}),
                    trigger_line_numbers=[e.line_number for e in priv_events],
                    supporting_line_numbers=[],
                    first_seen_at=first_seen,
                    last_seen_at=last_seen,
                    dwell_time_seconds=max(0, int((last_seen - first_seen).total_seconds())),
                )
            )

    # 5. VG-NET-009: Outbound volume spike (>= 1 GB)
    if is_enabled("VG-NET-009"):
        exfil = [e for e in events if e.category == "exfiltration"]
        if exfil:
            ordered = sorted(exfil, key=lambda e: e.event_timestamp)
            first_seen, last_seen = ordered[0].event_timestamp, ordered[-1].event_timestamp
            candidates.append(
                DetectedIncidentCandidate(
                    rule_code="VG-NET-009",
                    rule_name="Anomalous High-Volume Outbound Transfer",
                    title="Anomalous Outbound Data Transfer Detected",
                    summary=f"Detected {len(exfil)} high-volume outbound transfer flow(s) >= 1 GB.",
                    severity="critical",
                    confidence_score=0.94,
                    mitre_tactic="Exfiltration",
                    mitre_technique="T1041",
                    primary_src_ip=ordered[0].src_ip,
                    affected_hosts=sorted({e.host for e in exfil if e.host}),
                    affected_users=sorted({e.username for e in exfil if e.username}),
                    trigger_line_numbers=[e.line_number for e in exfil],
                    supporting_line_numbers=[],
                    first_seen_at=first_seen,
                    last_seen_at=last_seen,
                    dwell_time_seconds=max(0, int((last_seen - first_seen).total_seconds())),
                )
            )

    return candidates
