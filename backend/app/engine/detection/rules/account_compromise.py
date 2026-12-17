"""Rule 4: Correlated account compromise indicators (multi-signal — never 1 weak cue)."""

from collections import defaultdict

from app.engine.detection.contracts import (
    DetectionAlert,
    DetectionConfig,
    EventRecord,
    build_dedupe_key,
    extract_bytes_transferred,
)
from app.engine.detection.risk_scoring import compute_risk_score


class AccountCompromiseRule:
    rule_id = "DET-COMP-IND-004"
    name = "Account Compromise Indicator Correlation"
    description = (
        "Correlates failed-then-succeeded logins, multi-IP concurrent sessions, and "
        "post-authentication privileged or sensitive-resource access per account."
    )
    mitre_tactic = "Defense Evasion / Credential Access"
    mitre_technique = "T1078"
    default_severity = "high"

    def evaluate(
        self, events: list[EventRecord], config: DetectionConfig
    ) -> list[DetectionAlert]:
        by_user: dict[str, list[EventRecord]] = defaultdict(list)
        for ev in sorted(events, key=lambda e: e.timestamp):
            if ev.username:
                by_user[ev.username].append(ev)

        alerts: list[DetectionAlert] = []
        window = config.compromise_window_seconds

        for username, group in by_user.items():
            failures = [
                e
                for e in group
                if e.event_type in {"authentication", "windows_security"}
                and e.status in {"failure", "blocked"}
            ]
            successes = [
                e
                for e in group
                if e.event_type in {"authentication", "windows_security"}
                and e.status == "success"
            ]
            if not successes:
                continue

            indicators: list[str] = []
            supporting: list[EventRecord] = []
            triggers: list[EventRecord] = []

            # Indicator A: repeated failed logins followed by success inside window
            fail_then_win = False
            for succ in successes:
                prior_fails = [
                    f
                    for f in failures
                    if 0 <= (succ.timestamp - f.timestamp).total_seconds() <= window
                ]
                if len(prior_fails) >= config.compromise_min_failures:
                    fail_then_win = True
                    triggers.append(succ)
                    supporting.extend(prior_fails)
                    break
            if fail_then_win:
                indicators.append(f"failed logins (>= {config.compromise_min_failures}) followed by success")

            # Indicator B: multiple distinct source IPs authenticating inside window
            distinct_ips = sorted({s.source_ip for s in successes if s.source_ip})
            if len(distinct_ips) >= config.compromise_distinct_ip_threshold:
                span = (successes[-1].timestamp - successes[0].timestamp).total_seconds()
                if span <= window:
                    indicators.append(
                        f"concurrent/multi-source sessions across {len(distinct_ips)} distinct IPs ({', '.join(distinct_ips)})"
                    )
                    for s in successes:
                        if s not in triggers:
                            supporting.append(s)

            # Indicator C: post-login sensitive access, privilege change, or high download
            first_login_ts = successes[0].timestamp
            unusual_post_auth = [
                e
                for e in group
                if 0 <= (e.timestamp - first_login_ts).total_seconds() <= window
                and (
                    any(k in (e.http_path or e.raw_log).lower() for k in config.sensitive_resource_keywords)
                    or "4672" in e.action
                    or "sudo" in e.action
                    or extract_bytes_transferred(e) >= config.data_download_bytes_threshold
                )
            ]
            if unusual_post_auth:
                indicators.append(
                    f"{len(unusual_post_auth)} post-authentication privileged or sensitive action(s)"
                )
                supporting.extend(unusual_post_auth)

            # Enforce policy: require at least 2 correlated indicators (never call compromise on 1 weak cue!)
            if len(indicators) < 2:
                continue

            all_evs = {e.db_id: e for e in (triggers or successes[:1]) + supporting}
            ordered = sorted(all_evs.values(), key=lambda e: e.timestamp)
            src_ips = sorted({e.source_ip for e in ordered if e.source_ip})
            hosts = sorted({e.hostname for e in ordered if e.hostname})
            w_start, w_end = ordered[0].timestamp, ordered[-1].timestamp
            trigger_ids = [e.db_id for e in (triggers or [successes[0]])]
            supporting_ids = [e.db_id for e in ordered if e.db_id not in trigger_ids]

            severity = "critical" if len(indicators) >= 3 or fail_then_win else "high"
            confidence = min(0.95, 0.62 + 0.11 * len(indicators))
            risk_score, breakdown = compute_risk_score(
                severity=severity,
                confidence=confidence,
                event_count=len(ordered),
                hostnames=hosts,
                impact_category="account_compromise",
                config=config,
            )

            alerts.append(
                DetectionAlert(
                    rule_id=self.rule_id,
                    rule_name=self.name,
                    mitre_tactic=self.mitre_tactic,
                    mitre_technique=self.mitre_technique,
                    title=f"Correlated account compromise indicators for '{username}' ({len(indicators)} signals)",
                    explanation=(
                        f"Multiple independent compromise signals correlated for account '{username}' within "
                        f"{window}s: {'; '.join(indicators)}."
                    ),
                    recommended_steps=[
                        f"Place account '{username}' under investigation; confirm sessions across {', '.join(src_ips) or 'observed IPs'}.",
                        "Preserve endpoint, authentication, and network logs before terminating sessions.",
                        "If confirmed unauthorized, revoke tokens, reset credentials, and inspect lateral hosts.",
                    ],
                    timestamp=w_end,
                    window_start=w_start,
                    window_end=w_end,
                    severity=severity,
                    confidence=round(confidence, 3),
                    risk_score=risk_score,
                    risk_breakdown=breakdown,
                    is_weak_indicator=False,
                    correlation_usernames=[username],
                    correlation_source_ips=src_ips,
                    correlation_hostnames=hosts,
                    trigger_event_db_ids=trigger_ids,
                    supporting_event_db_ids=supporting_ids,
                    evidence_event_ids=[e.event_id for e in ordered],
                    dedupe_key=build_dedupe_key(
                        self.rule_id, w_start, [username], src_ips, hosts, trigger_ids
                    ),
                )
            )
        return alerts
