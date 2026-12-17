"""Rule 1: Brute-force detection across source IP and username sliding windows."""

from collections import defaultdict

from app.engine.detection.contracts import (
    DetectionAlert,
    DetectionConfig,
    EventRecord,
    build_dedupe_key,
)
from app.engine.detection.risk_scoring import compute_risk_score


def _is_auth_failure(ev: EventRecord) -> bool:
    return ev.event_type in {"authentication", "windows_security"} and ev.status in {
        "failure",
        "blocked",
    } and any(
        tok in ev.action
        for tok in ("login", "ssh", "auth", "logon", "4625", "4771", "mfa", "password")
    )


def _is_auth_success(ev: EventRecord) -> bool:
    return ev.event_type in {"authentication", "windows_security"} and ev.status == "success" and any(
        tok in ev.action for tok in ("login", "ssh", "auth", "logon", "4624")
    )


class BruteForceRule:
    rule_id = "DET-AUTH-BRUTE-001"
    name = "Brute-Force Authentication Attempts"
    description = (
        "Detects repeated failed authentication attempts clustered by source IP or "
        "target account within a sliding window, escalating when followed by success."
    )
    mitre_tactic = "Credential Access"
    mitre_technique = "T1110.001"
    default_severity = "high"

    def evaluate(
        self, events: list[EventRecord], config: DetectionConfig
    ) -> list[DetectionAlert]:
        auth_events = sorted(
            [e for e in events if _is_auth_failure(e) or _is_auth_success(e)],
            key=lambda e: e.timestamp,
        )
        if not auth_events:
            return []

        alerts: list[DetectionAlert] = []
        seen_keys: set[str] = set()
        window = config.brute_force_window_seconds
        threshold = config.brute_force_failure_threshold

        # Group by both source IP and target username to catch stuffing & spraying
        buckets: list[tuple[str, str, list[EventRecord]]] = []
        by_ip: dict[str, list[EventRecord]] = defaultdict(list)
        by_user: dict[str, list[EventRecord]] = defaultdict(list)
        for ev in auth_events:
            if ev.source_ip:
                by_ip[ev.source_ip].append(ev)
            if ev.username:
                by_user[ev.username].append(ev)

        for ip, evs in by_ip.items():
            buckets.append(("source_ip", ip, evs))
        for user, evs in by_user.items():
            buckets.append(("username", user, evs))

        for axis, key_val, group in buckets:
            failures = [e for e in group if _is_auth_failure(e)]
            if len(failures) < threshold:
                continue

            # Sliding window over failure timestamps
            left = 0
            best_window: list[EventRecord] = []
            for right in range(len(failures)):
                while (failures[right].timestamp - failures[left].timestamp).total_seconds() > window:
                    left += 1
                current = failures[left : right + 1]
                if len(current) >= threshold and len(current) > len(best_window):
                    best_window = current

            if not best_window:
                continue

            w_start = best_window[0].timestamp
            w_end = best_window[-1].timestamp
            follow_success = [
                e
                for e in group
                if _is_auth_success(e)
                and w_start <= e.timestamp
                and (e.timestamp - w_end).total_seconds() <= window
            ]

            all_involved = best_window + follow_success
            usernames = sorted({e.username for e in all_involved if e.username})
            src_ips = sorted({e.source_ip for e in all_involved if e.source_ip})
            hosts = sorted({e.hostname for e in all_involved if e.hostname})
            trigger_ids = [e.db_id for e in (follow_success or [best_window[-1]])]
            supporting_ids = [e.db_id for e in best_window if e.db_id not in trigger_ids]

            dedupe = build_dedupe_key(
                self.rule_id, w_start, usernames, src_ips, hosts, trigger_ids
            )
            if dedupe in seen_keys:
                continue
            seen_keys.add(dedupe)

            succeeded = bool(follow_success)
            severity = "critical" if succeeded else "high"
            confidence = 0.92 if succeeded else 0.78
            event_count = len(all_involved)
            end_ts = follow_success[-1].timestamp if follow_success else w_end
            risk_score, breakdown = compute_risk_score(
                severity=severity,
                confidence=confidence,
                event_count=event_count,
                hostnames=hosts,
                impact_category="credential_access",
                config=config,
            )

            title = (
                f"Brute-force followed by successful login ({axis}: {key_val})"
                if succeeded
                else f"Repeated authentication failures ({axis}: {key_val})"
            )
            explanation = (
                f"Observed {len(best_window)} failed login attempts clustered by {axis}='{key_val}' "
                f"within {int((w_end - w_start).total_seconds())}s (threshold={threshold} per {window}s). "
                + (
                    f"Subsequently {len(follow_success)} successful authentication(s) occurred "
                    f"within the same correlation window — strong indicator of credential compromise."
                    if succeeded
                    else "No successful authentication was observed in this window; evaluate for password guessing or misconfigured client."
                )
            )
            steps = [
                f"Review source IP(s) {', '.join(src_ips) or 'unknown'} against threat intelligence and corporate VPN egress ranges.",
                f"Verify with owner(s) of {', '.join(usernames) or 'targeted account(s)'} whether attempts were legitimate or client misconfiguration.",
                "If successful authentication occurred, revoke active sessions, rotate credentials, and enforce MFA.",
                "Apply temporary rate-limiting or IP block rules at the identity/perimeter gateway.",
            ]

            alerts.append(
                DetectionAlert(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    mitre_tactic=self.mitre_tactic,
                    mitre_technique=self.mitre_technique,
                    title=title,
                    explanation=explanation,
                    recommended_steps=steps,
                    timestamp=end_ts,
                    window_start=w_start,
                    window_end=end_ts,
                    severity=severity,
                    confidence=confidence,
                    risk_score=risk_score,
                    risk_breakdown=breakdown,
                    is_weak_indicator=False,
                    correlation_usernames=usernames,
                    correlation_source_ips=src_ips,
                    correlation_hostnames=hosts,
                    trigger_event_db_ids=trigger_ids,
                    supporting_event_db_ids=supporting_ids,
                    evidence_event_ids=[e.event_id for e in all_involved],
                    dedupe_key=dedupe,
                )
            )

        return alerts
