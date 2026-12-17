"""Rule 5: Data access anomalies (volume, sensitive resources, abnormal downloads)."""

from collections import defaultdict

from app.engine.detection.contracts import (
    DetectionAlert,
    DetectionConfig,
    EventRecord,
    build_dedupe_key,
    extract_bytes_transferred,
)
from app.engine.detection.risk_scoring import compute_risk_score


class DataAccessAnomalyRule:
    rule_id = "DET-DATA-ANOM-005"
    name = "Data Access & Download Anomaly"
    description = (
        "Flags sensitive resource access (e.g. /etc/shadow, secrets, pg_dump, export APIs), "
        "unusual file/access bursts, and abnormal download volumes."
    )
    mitre_tactic = "Collection"
    mitre_technique = "T1005"
    default_severity = "high"

    def evaluate(
        self, events: list[EventRecord], config: DetectionConfig
    ) -> list[DetectionAlert]:
        alerts: list[DetectionAlert] = []
        window = config.data_access_window_seconds

        # 1. Sensitive resource access
        sensitive_hits = [
            e
            for e in sorted(events, key=lambda x: x.timestamp)
            if any(
                kw in f"{e.http_path or ''} {e.action} {e.raw_log}".lower()
                for kw in config.sensitive_resource_keywords
            )
            and (e.http_path or "") != "/health"
        ]
        if sensitive_hits:
            # Group by (source_ip or username) so distinct actors produce distinct alerts
            grouped: dict[str, list[EventRecord]] = defaultdict(list)
            for ev in sensitive_hits:
                grouped[ev.source_ip or ev.username or ev.hostname or "unknown"].append(ev)

            for actor_key, group in grouped.items():
                usernames = sorted({e.username for e in group if e.username})
                src_ips = sorted({e.source_ip for e in group if e.source_ip})
                hosts = sorted({e.hostname for e in group if e.hostname})
                w_start, w_end = group[0].timestamp, group[-1].timestamp
                succeeded = any(e.status == "success" for e in group)
                severity = "high" if succeeded else "medium"
                confidence = 0.80 if succeeded else 0.66
                trigger_ids = [e.db_id for e in group]
                risk_score, breakdown = compute_risk_score(
                    severity=severity,
                    confidence=confidence,
                    event_count=len(group),
                    hostnames=hosts,
                    impact_category="collection",
                    config=config,
                )
                alerts.append(
                    DetectionAlert(
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        mitre_tactic=self.mitre_tactic,
                        mitre_technique=self.mitre_technique,
                        title=f"Sensitive resource access by {actor_key} ({len(group)} event(s))",
                        explanation=(
                            f"Actor '{actor_key}' accessed sensitive path/resource markers "
                            f"{len(group)} time(s) (status={'succeeded' if succeeded else 'blocked/failed'})."
                        ),
                        recommended_steps=[
                            "Inspect full request paths/commands to confirm whether sensitive files were actually read or exported.",
                            "Verify authorization and DLP controls on affected endpoints.",
                            "Review outbound network volume following this access window.",
                        ],
                        timestamp=w_end,
                        window_start=w_start,
                        window_end=w_end,
                        severity=severity,
                        confidence=confidence,
                        risk_score=risk_score,
                        risk_breakdown=breakdown,
                        is_weak_indicator=not succeeded and len(group) == 1,
                        correlation_usernames=usernames,
                        correlation_source_ips=src_ips,
                        correlation_hostnames=hosts,
                        trigger_event_db_ids=trigger_ids,
                        supporting_event_db_ids=[],
                        evidence_event_ids=[e.event_id for e in group],
                        dedupe_key=build_dedupe_key(
                            self.rule_id, w_start, usernames, src_ips, hosts, trigger_ids
                        ),
                    )
                )

        # 2. High-volume access burst / abnormal download bytes
        by_actor: dict[str, list[EventRecord]] = defaultdict(list)
        for ev in sorted(events, key=lambda x: x.timestamp):
            if ev.event_type in {"web_server", "linux_system", "network_firewall"}:
                key = ev.username or ev.source_ip or ev.hostname
                if key:
                    by_actor[key].append(ev)

        for actor_key, group in by_actor.items():
            # Abnormal download volume
            large_dl = [
                e for e in group if extract_bytes_transferred(e) >= config.data_download_bytes_threshold
            ]
            if large_dl:
                total_bytes = sum(extract_bytes_transferred(e) for e in large_dl)
                usernames = sorted({e.username for e in large_dl if e.username})
                src_ips = sorted({e.source_ip for e in large_dl if e.source_ip})
                hosts = sorted({e.hostname for e in large_dl if e.hostname})
                w_start, w_end = large_dl[0].timestamp, large_dl[-1].timestamp
                trigger_ids = [e.db_id for e in large_dl]
                risk_score, breakdown = compute_risk_score(
                    severity="critical" if total_bytes >= 500 * 1024 * 1024 else "high",
                    confidence=0.86,
                    event_count=len(large_dl),
                    hostnames=hosts,
                    impact_category="exfiltration",
                    config=config,
                )
                alerts.append(
                    DetectionAlert(
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        mitre_tactic="Exfiltration",
                        mitre_technique="T1041",
                        title=f"Abnormal download/transfer volume by {actor_key} ({total_bytes // (1024*1024)} MB)",
                        explanation=(
                            f"Observed {len(large_dl)} transfer event(s) totaling {total_bytes:,} bytes "
                            f"(threshold={config.data_download_bytes_threshold:,} bytes)."
                        ),
                        recommended_steps=[
                            "Validate whether a scheduled backup or legitimate bulk export explains the transfer.",
                            "Inspect destination IP/domain ownership and verify TLS/proxy logs.",
                            "Quarantine source host if unauthorized data staging is confirmed.",
                        ],
                        timestamp=w_end,
                        window_start=w_start,
                        window_end=w_end,
                        severity="critical" if total_bytes >= 500 * 1024 * 1024 else "high",
                        confidence=0.86,
                        risk_score=risk_score,
                        risk_breakdown=breakdown,
                        is_weak_indicator=False,
                        correlation_usernames=usernames,
                        correlation_source_ips=src_ips,
                        correlation_hostnames=hosts,
                        trigger_event_db_ids=trigger_ids,
                        supporting_event_db_ids=[],
                        evidence_event_ids=[e.event_id for e in large_dl],
                        dedupe_key=build_dedupe_key(
                            self.rule_id, w_start, usernames, src_ips, hosts, trigger_ids
                        ),
                    )
                )

            # High access count in sliding window (skip static/health endpoints)
            data_reads = [e for e in group if (e.http_path or "") not in {"/health", "/favicon.ico"}]
            left = 0
            best_burst: list[EventRecord] = []
            for right in range(len(data_reads)):
                while (data_reads[right].timestamp - data_reads[left].timestamp).total_seconds() > window:
                    left += 1
                cand = data_reads[left : right + 1]
                if len(cand) >= config.data_access_volume_threshold and len(cand) > len(best_burst):
                    best_burst = cand
            if best_burst and not sensitive_hits:
                usernames = sorted({e.username for e in best_burst if e.username})
                src_ips = sorted({e.source_ip for e in best_burst if e.source_ip})
                hosts = sorted({e.hostname for e in best_burst if e.hostname})
                w_start, w_end = best_burst[0].timestamp, best_burst[-1].timestamp
                trigger_ids = [e.db_id for e in best_burst]
                risk_score, breakdown = compute_risk_score(
                    severity="medium",
                    confidence=0.62,
                    event_count=len(best_burst),
                    hostnames=hosts,
                    impact_category="collection",
                    config=config,
                )
                alerts.append(
                    DetectionAlert(
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        mitre_tactic=self.mitre_tactic,
                        mitre_technique=self.mitre_technique,
                        title=f"High-volume access burst by {actor_key} ({len(best_burst)} events)",
                        explanation=(
                            f"Recorded {len(best_burst)} access events by '{actor_key}' within {window}s "
                            f"(threshold={config.data_access_volume_threshold})."
                        ),
                        recommended_steps=[
                            "Confirm whether the burst corresponds to automated crawling, backups, or batch jobs.",
                            "Sample requested URLs/files for signs of enumeration or scraping.",
                        ],
                        timestamp=w_end,
                        window_start=w_start,
                        window_end=w_end,
                        severity="medium",
                        confidence=0.62,
                        risk_score=risk_score,
                        risk_breakdown=breakdown,
                        is_weak_indicator=True,
                        correlation_usernames=usernames,
                        correlation_source_ips=src_ips,
                        correlation_hostnames=hosts,
                        trigger_event_db_ids=trigger_ids,
                        supporting_event_db_ids=[],
                        evidence_event_ids=[e.event_id for e in best_burst],
                        dedupe_key=build_dedupe_key(
                            self.rule_id, w_start, usernames, src_ips, hosts, trigger_ids
                        ),
                    )
                )

        return alerts
