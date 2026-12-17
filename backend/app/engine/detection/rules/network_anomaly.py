"""Rule 6: Network anomalies (frequency, port sweep, outbound spike, unexpected ports)."""

from collections import defaultdict

from app.engine.detection.contracts import (
    DetectionAlert,
    DetectionConfig,
    EventRecord,
    build_dedupe_key,
    extract_bytes_transferred,
    is_private_ip,
)
from app.engine.detection.risk_scoring import compute_risk_score


class NetworkAnomalyRule:
    rule_id = "DET-NET-ANOM-006"
    name = "Network Traffic & Destination Anomaly"
    description = (
        "Detects abnormal connection frequency, multi-port discovery sweeps, suspicious "
        "outbound traffic to external endpoints, and connections to unexpected ports."
    )
    mitre_tactic = "Exfiltration / Discovery"
    mitre_technique = "T1046"
    default_severity = "medium"

    def evaluate(
        self, events: list[EventRecord], config: DetectionConfig
    ) -> list[DetectionAlert]:
        net_events = sorted(
            [e for e in events if e.event_type == "network_firewall"],
            key=lambda e: e.timestamp,
        )
        if not net_events:
            return []

        alerts: list[DetectionAlert] = []
        window = config.net_window_seconds

        by_src: dict[str, list[EventRecord]] = defaultdict(list)
        for ev in net_events:
            if ev.source_ip:
                by_src[ev.source_ip].append(ev)

        for src_ip, group in by_src.items():
            # 1. Port sweep / connection frequency burst
            left = 0
            best_win: list[EventRecord] = []
            for right in range(len(group)):
                while (group[right].timestamp - group[left].timestamp).total_seconds() > window:
                    left += 1
                cand = group[left : right + 1]
                unique_ports = {e.destination_port for e in cand if e.destination_port is not None}
                if (
                    len(cand) >= config.net_connection_freq_threshold
                    or len(unique_ports) >= config.net_unique_ports_threshold
                ) and len(cand) > len(best_win):
                    best_win = cand

            if best_win:
                ports = sorted({e.destination_port for e in best_win if e.destination_port is not None})
                hosts = sorted({e.hostname for e in best_win if e.hostname})
                w_start, w_end = best_win[0].timestamp, best_win[-1].timestamp
                is_sweep = len(ports) >= config.net_unique_ports_threshold
                severity = "high" if is_sweep else "medium"
                confidence = 0.82 if is_sweep else 0.60
                trigger_ids = [e.db_id for e in best_win]
                risk_score, breakdown = compute_risk_score(
                    severity=severity,
                    confidence=confidence,
                    event_count=len(best_win),
                    hostnames=hosts,
                    impact_category="discovery",
                    config=config,
                )
                alerts.append(
                    DetectionAlert(
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        mitre_tactic="Discovery",
                        mitre_technique="T1046",
                        title=(
                            f"Multi-port network discovery sweep from {src_ip} ({len(ports)} ports)"
                            if is_sweep
                            else f"High connection frequency from {src_ip} ({len(best_win)} flows)"
                        ),
                        explanation=(
                            f"Source {src_ip} generated {len(best_win)} firewall flow(s) targeting "
                            f"{len(ports)} distinct port(s) ({ports[:10]}) within {window}s."
                        ),
                        recommended_steps=[
                            "Verify whether an authorized vulnerability scanner is running from this IP.",
                            "Inspect whether any probed ports accepted inbound connections.",
                            "Correlate with subsequent authentication attempts from the same source IP.",
                        ],
                        timestamp=w_end,
                        window_start=w_start,
                        window_end=w_end,
                        severity=severity,
                        confidence=confidence,
                        risk_score=risk_score,
                        risk_breakdown=breakdown,
                        is_weak_indicator=not is_sweep,
                        correlation_usernames=[],
                        correlation_source_ips=[src_ip],
                        correlation_hostnames=hosts,
                        trigger_event_db_ids=trigger_ids,
                        supporting_event_db_ids=[],
                        evidence_event_ids=[e.event_id for e in best_win],
                        dedupe_key=build_dedupe_key(
                            self.rule_id, w_start, [], [src_ip], hosts, trigger_ids
                        ),
                    )
                )

            # 2. Suspicious outbound traffic (internal -> external high volume)
            outbound_spikes = [
                e
                for e in group
                if is_private_ip(e.source_ip)
                and e.destination_ip
                and not is_private_ip(e.destination_ip)
                and extract_bytes_transferred(e) >= config.outbound_bytes_threshold
            ]
            if outbound_spikes:
                total_out = sum(extract_bytes_transferred(e) for e in outbound_spikes)
                dsts = sorted({e.destination_ip for e in outbound_spikes if e.destination_ip})
                hosts = sorted({e.hostname for e in outbound_spikes if e.hostname})
                w_start, w_end = outbound_spikes[0].timestamp, outbound_spikes[-1].timestamp
                trigger_ids = [e.db_id for e in outbound_spikes]
                risk_score, breakdown = compute_risk_score(
                    severity="critical",
                    confidence=0.90,
                    event_count=len(outbound_spikes),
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
                        title=f"Suspicious outbound traffic spike from {src_ip} → {', '.join(dsts)}",
                        explanation=(
                            f"Internal host {src_ip} transmitted {total_out:,} bytes to external "
                            f"endpoint(s) {', '.join(dsts)} (threshold={config.outbound_bytes_threshold:,} bytes)."
                        ),
                        recommended_steps=[
                            "Inspect proxy/TLS SNI metadata and confirm business justification for destination IP.",
                            "Block unauthorized egress destination at the perimeter firewall.",
                            "Check source host for archiving tools, database dumps, or credential compromise.",
                        ],
                        timestamp=w_end,
                        window_start=w_start,
                        window_end=w_end,
                        severity="critical",
                        confidence=0.90,
                        risk_score=risk_score,
                        risk_breakdown=breakdown,
                        is_weak_indicator=False,
                        correlation_usernames=[],
                        correlation_source_ips=[src_ip],
                        correlation_hostnames=hosts,
                        trigger_event_db_ids=trigger_ids,
                        supporting_event_db_ids=[],
                        evidence_event_ids=[e.event_id for e in outbound_spikes],
                        dedupe_key=build_dedupe_key(
                            self.rule_id, w_start, [], [src_ip], hosts, trigger_ids
                        ),
                    )
                )

            # 3. Unexpected destination connections (C2 ports or external -> internal DB ports)
            unexpected = [
                e
                for e in group
                if (e.destination_port in config.unexpected_ports)
                or (
                    e.source_ip
                    and not is_private_ip(e.source_ip)
                    and e.destination_port in config.internal_only_ports
                    and e.status == "success"
                )
            ]
            if unexpected:
                ports = sorted({e.destination_port for e in unexpected if e.destination_port is not None})
                hosts = sorted({e.hostname for e in unexpected if e.hostname})
                w_start, w_end = unexpected[0].timestamp, unexpected[-1].timestamp
                trigger_ids = [e.db_id for e in unexpected]
                risk_score, breakdown = compute_risk_score(
                    severity="high",
                    confidence=0.83,
                    event_count=len(unexpected),
                    hostnames=hosts,
                    impact_category="lateral_movement",
                    config=config,
                )
                alerts.append(
                    DetectionAlert(
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        mitre_tactic="Command and Control",
                        mitre_technique="T1071",
                        title=f"Unexpected destination port connection from {src_ip} ({ports})",
                        explanation=(
                            f"Observed {len(unexpected)} connection(s) from {src_ip} to unexpected or "
                            f"restricted destination port(s): {ports}."
                        ),
                        recommended_steps=[
                            "Inspect process/socket ownership on the communicating endpoint.",
                            "Confirm firewall rules block external access to internal-only service ports.",
                        ],
                        timestamp=w_end,
                        window_start=w_start,
                        window_end=w_end,
                        severity="high",
                        confidence=0.83,
                        risk_score=risk_score,
                        risk_breakdown=breakdown,
                        is_weak_indicator=False,
                        correlation_usernames=[],
                        correlation_source_ips=[src_ip],
                        correlation_hostnames=hosts,
                        trigger_event_db_ids=trigger_ids,
                        supporting_event_db_ids=[],
                        evidence_event_ids=[e.event_id for e in unexpected],
                        dedupe_key=build_dedupe_key(
                            self.rule_id, w_start, [], [src_ip], hosts, trigger_ids
                        ),
                    )
                )

        return alerts
