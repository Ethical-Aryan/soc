"""Deterministic forensic event correlation and attack sequence reconstruction engine.

Design invariants:
- Pure Python, zero FastAPI/SQLAlchemy imports.
- Never forces events into a predefined kill chain.
- Never invents missing attack stages; explicitly reports missing evidence and
  uncertain correlation links.
- Clearly distinguishes confirmed observations, suspicious indicators, and analyst hypotheses.
"""

import hashlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.engine.detection.contracts import EventRecord, is_private_ip

CANONICAL_STAGE_ORDER = (
    "Reconnaissance",
    "Initial Access",
    "Credential Compromise",
    "Privilege Escalation",
    "Lateral Movement",
    "Collection",
    "Exfiltration Indicators",
)

_STAGE_TO_GAP_HINT = {
    ("Reconnaissance", "Privilege Escalation"): "No Initial Access or Credential Compromise logs captured between Reconnaissance and Privilege Escalation.",
    ("Initial Access", "Lateral Movement"): "No Credential Compromise or Privilege Escalation telemetry observed between Initial Access and Lateral Movement.",
    ("Credential Compromise", "Collection"): "No Privilege Escalation or Lateral Movement logs observed between Credential Compromise and Collection.",
    ("Credential Compromise", "Exfiltration Indicators"): "No intermediate Privilege Escalation, Lateral Movement, or Collection telemetry observed before Exfiltration Indicators.",
    ("Privilege Escalation", "Exfiltration Indicators"): "No Lateral Movement or Collection logs observed between Privilege Escalation and Exfiltration Indicators.",
    ("Lateral Movement", "Exfiltration Indicators"): "No Collection/staging logs observed between Lateral Movement and Exfiltration Indicators.",
}

_SENSITIVE_RESOURCE_MARKERS = (
    "/etc/shadow",
    "/etc/passwd",
    ".env",
    "secrets",
    "payroll",
    "pg_dump",
    "backup",
    "/api/export",
    "/api/v1/export",
    "credentials",
    "vault",
)


@dataclass(frozen=True, slots=True)
class DetectionLinkInput:
    """Active (non-benign, non-false-positive) detection metadata passed to correlation."""

    detection_id: str
    rule_code: str
    rule_name: str
    mitre_tactic: str
    mitre_technique: str
    severity: str
    confidence: float
    is_weak_indicator: bool
    status: str
    event_db_ids: list[str]


@dataclass(slots=True)
class CorrelationConfig:
    correlation_window_seconds: int = 3600
    uncertainty_time_gap_seconds: int = 1800
    generic_usernames: set[str] = field(
        default_factory=lambda: {"", "-", "system", "anonymous", "unknown", "n/a"}
    )


@dataclass(frozen=True, slots=True)
class CorrelationEdge:
    source_event_db_id: str
    target_event_db_id: str
    correlation_type: str  # same_session | shared_detection | same_source_ip | same_username | same_hostname | ip_pivot
    shared_key: str
    confidence: float
    time_delta_seconds: int
    is_uncertain: bool
    explanation: str


@dataclass(frozen=True, slots=True)
class ReconstructedTimelineItem:
    event_db_id: str
    event_id: str
    timestamp: datetime
    sequence_order: int
    classification: str  # confirmed_observation | suspicious_indicator | analyst_hypothesis
    attack_stage: str | None
    detection_rule_code: str | None
    mitre_technique: str | None
    evidence_reference: str
    resource: str | None
    role_in_incident: str  # trigger | supporting | context
    note: str | None


@dataclass(frozen=True, slots=True)
class ReconstructedIncidentCandidate:
    title: str
    summary: str
    severity: str
    confidence_score: float
    primary_src_ip: str | None
    affected_users: list[str]
    affected_hosts: list[str]
    affected_resources: list[str]
    observed_stages: list[str]  # strictly evidence-backed stages only
    mitre_mappings: list[dict[str, Any]]
    missing_evidence: list[str]
    uncertain_links_count: int
    epistemic_summary: dict[str, int]
    first_seen_at: datetime
    last_seen_at: datetime
    dwell_time_seconds: int
    timeline: list[ReconstructedTimelineItem]
    edges: list[CorrelationEdge]
    fingerprint: str


_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _extract_session_id(ev: EventRecord) -> str | None:
    for key in ("session_id", "session", "logon_id", "targetlogonid", "correlation_id"):
        val = ev.attributes.get(key)
        if val not in (None, "", "-", "null"):
            return str(val).strip().lower()
    return None


def _extract_resource(ev: EventRecord) -> str | None:
    if ev.http_path:
        return ev.http_path
    for key in ("resource", "file", "file_path", "taskname", "objectname", "database", "target"):
        val = ev.attributes.get(key)
        if val not in (None, "", "-"):
            return str(val).strip()
    if ev.destination_ip and ev.destination_port is not None:
        return f"{ev.destination_ip}:{ev.destination_port}"
    return None


def _infer_stage_for_event(
    ev: EventRecord,
    linked_detections: list[DetectionLinkInput],
) -> tuple[str | None, str | None, str | None]:
    """Return (attack_stage, detection_rule_code, mitre_technique) ONLY if evidenced."""
    rule_code = linked_detections[0].rule_code if linked_detections else None
    technique = linked_detections[0].mitre_technique if linked_detections else None

    action_l = ev.action.lower()
    raw_l = ev.raw_log.lower()
    path_l = (ev.http_path or "").lower()

    # Detection-backed classification takes precedence when unambiguous
    for det in linked_detections:
        tactic_l = det.mitre_tactic.lower()
        if "exfil" in tactic_l:
            return "Exfiltration Indicators", det.rule_code, det.mitre_technique
        if "privilege" in tactic_l:
            return "Privilege Escalation", det.rule_code, det.mitre_technique
        if "collection" in tactic_l:
            return "Collection", det.rule_code, det.mitre_technique
        if "discovery" in tactic_l or "recon" in tactic_l:
            return "Reconnaissance", det.rule_code, det.mitre_technique

    # Direct event-level forensic evidence mapping
    if ev.event_type == "network_firewall":
        bytes_val = 0
        for bk in ("bytes_out", "bytes", "bytes_sent"):
            v = ev.attributes.get(bk)
            if v not in (None, ""):
                try:
                    bytes_val = max(bytes_val, int(float(str(v))))
                except ValueError:
                    pass
        if (
            is_private_ip(ev.source_ip)
            and ev.destination_ip
            and not is_private_ip(ev.destination_ip)
            and bytes_val >= 100 * 1024 * 1024
        ):
            return "Exfiltration Indicators", rule_code, technique or "T1041"
        if (
            is_private_ip(ev.source_ip)
            and is_private_ip(ev.destination_ip)
            and ev.status == "success"
            and ev.destination_port in {22, 445, 3389, 5432, 3306}
        ):
            return "Lateral Movement", rule_code, technique or "T1021"
        if ev.status == "blocked" and ev.destination_port is not None:
            return "Reconnaissance", rule_code, technique or "T1046"

    if any(tok in action_l for tok in ("4672", "4728", "4732", "role_change", "grant_admin")) or (
        ("sudo" in action_l or (ev.process_name or "").lower() == "sudo")
        and any(m in raw_l for m in ("pty", "/bin/sh", "/bin/bash", "root", "visudo"))
    ):
        return "Privilege Escalation", rule_code, technique or "T1548"

    if ev.event_type in {"authentication", "windows_security"}:
        if ev.status == "failure" and any(t in action_l for t in ("login", "ssh", "4625", "auth")):
            return "Credential Compromise", rule_code, technique or "T1110"
        if ev.status == "success" and rule_code == "DET-AUTH-BRUTE-001":
            return "Credential Compromise", rule_code, technique or "T1078"
        if ev.status == "success" and ev.source_ip and not is_private_ip(ev.source_ip):
            return "Initial Access", rule_code, technique or "T1078"

    if any(kw in f"{path_l} {raw_l}" for kw in _SENSITIVE_RESOURCE_MARKERS):
        if any(m in path_l for m in ("../", "union select", "<script")):
            return "Initial Access", rule_code, technique or "T1190"
        return "Collection", rule_code, technique or "T1005"

    return None, rule_code, technique


def _classify_epistemic_label(
    ev: EventRecord,
    linked_detections: list[DetectionLinkInput],
    has_uncertain_link: bool,
) -> tuple[str, str]:
    """Return (classification, role_in_incident) distinguishing facts vs indicators vs hypotheses."""
    if linked_detections:
        strong = [d for d in linked_detections if not d.is_weak_indicator]
        if any(d.status == "confirmed" for d in strong):
            return "confirmed_observation", "trigger"
        if strong:
            return "suspicious_indicator", "trigger"
        return "analyst_hypothesis", "supporting"

    if has_uncertain_link and ev.severity == "low":
        return "analyst_hypothesis", "context"
    if ev.severity in {"high", "critical"} or ev.status == "blocked":
        return "suspicious_indicator", "supporting"
    return "confirmed_observation", "supporting"


def _build_evidence_reference(ev: EventRecord, line_number_map: dict[str, int]) -> str:
    line_no = line_number_map.get(ev.db_id, 0)
    if line_no > 0:
        return f"{ev.source_file}:line {line_no} ({ev.event_id})"
    return f"{ev.source_file} ({ev.event_id})"


class _UnionFind:
    def __init__(self, items: list[str]) -> None:
        self.parent = {x: x for x in items}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def reconstruct_incidents(
    events: list[EventRecord],
    detections: list[DetectionLinkInput],
    *,
    line_number_map: dict[str, int] | None = None,
    config: CorrelationConfig | None = None,
) -> list[ReconstructedIncidentCandidate]:
    """Correlate normalized events & active detections into honest incident sequences."""
    cfg = config or CorrelationConfig()
    ln_map = line_number_map or {}
    if not events:
        return []

    ordered_events = sorted(events, key=lambda e: (e.timestamp, e.event_id))
    ev_by_id = {e.db_id: e for e in ordered_events}

    # Index active detections per event
    active_detections = [
        d for d in detections if d.status not in {"benign", "false_positive", "suppressed"}
    ]
    dets_by_event: dict[str, list[DetectionLinkInput]] = defaultdict(list)
    for det in active_detections:
        for ev_id in det.event_db_ids:
            if ev_id in ev_by_id:
                dets_by_event[ev_id].append(det)

    # Only include events that are linked to an active detection OR are high/critical/suspicious
    candidate_events = [
        e
        for e in ordered_events
        if dets_by_event.get(e.db_id)
        or e.severity in {"high", "critical"}
        or e.status == "blocked"
    ]
    if not candidate_events:
        return []

    uf = _UnionFind([e.db_id for e in candidate_events])
    edges_map: dict[tuple[str, str, str], CorrelationEdge] = {}

    def add_edge(
        a: EventRecord,
        b: EventRecord,
        corr_type: str,
        shared_key: str,
        confidence: float,
        uncertain: bool,
        explanation: str,
    ) -> None:
        if a.db_id == b.db_id:
            return
        src, dst = (a, b) if a.timestamp <= b.timestamp else (b, a)
        delta = int(abs((dst.timestamp - src.timestamp).total_seconds()))
        if delta > cfg.correlation_window_seconds:
            return
        key = (src.db_id, dst.db_id, corr_type)
        if key not in edges_map:
            edges_map[key] = CorrelationEdge(
                source_event_db_id=src.db_id,
                target_event_db_id=dst.db_id,
                correlation_type=corr_type,
                shared_key=shared_key,
                confidence=round(confidence, 3),
                time_delta_seconds=delta,
                is_uncertain=uncertain,
                explanation=explanation,
            )
        uf.union(src.db_id, dst.db_id)

    # 1. Shared active detection link (strongest deterministic signal)
    for det in active_detections:
        linked = [ev_by_id[eid] for eid in det.event_db_ids if eid in ev_by_id and uf.parent.get(eid) is not None]
        linked.sort(key=lambda e: e.timestamp)
        for i in range(len(linked) - 1):
            add_edge(
                linked[i],
                linked[i + 1],
                "shared_detection",
                det.detection_id,
                confidence=max(0.75, det.confidence),
                uncertain=det.is_weak_indicator,
                explanation=f"Both events support detection {det.rule_code} ({det.detection_id}).",
            )

    # 2. Sliding-window hash-indexed correlation over session_id, IP pivot, source_ip, username, hostname
    # Avoids O(N^2) pairwise scans on dense event bursts while preserving connected components.
    from collections import deque as _deque

    win_sec = cfg.correlation_window_seconds
    by_session: dict[str, _deque[EventRecord]] = defaultdict(_deque)
    by_dst_ip: dict[str, _deque[EventRecord]] = defaultdict(_deque)
    by_src_ip: dict[str, _deque[EventRecord]] = defaultdict(_deque)
    by_user: dict[str, _deque[EventRecord]] = defaultdict(_deque)
    by_host_det: dict[str, _deque[EventRecord]] = defaultdict(_deque)
    _max_bucket_links = 16

    def _prune(dq: _deque[EventRecord], cur_ts: datetime) -> None:
        while dq and (cur_ts - dq[0].timestamp).total_seconds() > win_sec:
            dq.popleft()

    for b in candidate_events:
        sess_b = _extract_session_id(b)
        if sess_b:
            dq = by_session[sess_b]
            _prune(dq, b.timestamp)
            for a in list(dq)[-_max_bucket_links:]:
                add_edge(
                    a,
                    b,
                    "same_session",
                    sess_b,
                    confidence=0.96,
                    uncertain=False,
                    explanation=f"Linked by identical session identifier '{sess_b}'.",
                )
            dq.append(b)

        if b.source_ip:
            dq_piv = by_dst_ip[b.source_ip]
            _prune(dq_piv, b.timestamp)
            for a in list(dq_piv)[-_max_bucket_links:]:
                if a.source_ip != b.source_ip:
                    delta = (b.timestamp - a.timestamp).total_seconds()
                    far_gap = delta > cfg.uncertainty_time_gap_seconds
                    add_edge(
                        a,
                        b,
                        "ip_pivot",
                        b.source_ip,
                        confidence=0.72 if not far_gap else 0.52,
                        uncertain=True,
                        explanation=(
                            f"Pivot hypothesis: {a.event_id} targeted {a.destination_ip}, "
                            f"which initiated {b.event_id} {int(delta)}s later without shared session ID."
                        ),
                    )

            dq_src = by_src_ip[b.source_ip]
            _prune(dq_src, b.timestamp)
            for a in list(dq_src)[-_max_bucket_links:]:
                delta = (b.timestamp - a.timestamp).total_seconds()
                far_gap = delta > cfg.uncertainty_time_gap_seconds
                add_edge(
                    a,
                    b,
                    "same_source_ip",
                    b.source_ip,
                    confidence=0.82 if not far_gap else 0.62,
                    uncertain=far_gap,
                    explanation=f"Shared source IP {b.source_ip} within {int(delta)}s.",
                )
            dq_src.append(b)

        if b.destination_ip:
            dq_dst = by_dst_ip[b.destination_ip]
            _prune(dq_dst, b.timestamp)
            dq_dst.append(b)

        if b.username and b.username not in cfg.generic_usernames:
            dq_u = by_user[b.username]
            _prune(dq_u, b.timestamp)
            for a in list(dq_u)[-_max_bucket_links:]:
                delta = (b.timestamp - a.timestamp).total_seconds()
                far_gap = delta > cfg.uncertainty_time_gap_seconds
                same_host = bool(a.hostname and b.hostname and a.hostname == b.hostname)
                add_edge(
                    a,
                    b,
                    "same_username",
                    b.username,
                    confidence=0.76 if (same_host and not far_gap) else 0.55,
                    uncertain=not same_host or far_gap,
                    explanation=(
                        f"Shared account '{b.username}'"
                        + (" on same host" if same_host else " across different hosts (no shared session ID)")
                        + f" within {int(delta)}s."
                    ),
                )
            dq_u.append(b)

        if b.hostname and dets_by_event.get(b.db_id):
            dq_h = by_host_det[b.hostname]
            _prune(dq_h, b.timestamp)
            for a in list(dq_h)[-_max_bucket_links:]:
                delta = (b.timestamp - a.timestamp).total_seconds()
                add_edge(
                    a,
                    b,
                    "same_hostname",
                    b.hostname,
                    confidence=0.58,
                    uncertain=True,
                    explanation=f"Two detection-backed events occurred on host '{b.hostname}' within {int(delta)}s (no shared IP/user).",
                )
            dq_h.append(b)

    # Group connected components and incident edges in O(V + E)
    clusters: dict[str, list[EventRecord]] = defaultdict(list)
    for ev in candidate_events:
        clusters[uf.find(ev.db_id)].append(ev)

    edges_by_comp: dict[str, list[CorrelationEdge]] = defaultdict(list)
    for edge in edges_map.values():
        edges_by_comp[uf.find(edge.source_event_db_id)].append(edge)

    incidents: list[ReconstructedIncidentCandidate] = []
    for root, comp_events in clusters.items():
        comp_events.sort(key=lambda e: (e.timestamp, e.event_id))
        comp_dets = {
            d.detection_id: d
            for e in comp_events
            for d in dets_by_event.get(e.db_id, [])
        }
        # Never turn a lone low-signal event with zero detections into an incident
        if not comp_dets and len(comp_events) < 2:
            continue

        comp_edges = edges_by_comp.get(root, [])
        uncertain_ev_ids = {
            eid
            for edge in comp_edges
            if edge.is_uncertain
            for eid in (edge.source_event_db_id, edge.target_event_db_id)
        }

        timeline: list[ReconstructedTimelineItem] = []
        observed_stages_set: set[str] = set()
        mitre_map_acc: dict[tuple[str, str], dict[str, Any]] = {}
        resources_set: set[str] = set()
        epistemic_counts = {
            "confirmed_observations": 0,
            "suspicious_indicators": 0,
            "analyst_hypotheses": 0,
        }

        for seq, ev in enumerate(comp_events, start=1):
            linked = dets_by_event.get(ev.db_id, [])
            stage, rule_code, technique = _infer_stage_for_event(ev, linked)
            if stage:
                observed_stages_set.add(stage)
            resource = _extract_resource(ev)
            if resource:
                resources_set.add(resource)

            classification, role = _classify_epistemic_label(
                ev, linked, has_uncertain_link=ev.db_id in uncertain_ev_ids
            )
            if classification == "confirmed_observation":
                epistemic_counts["confirmed_observations"] += 1
            elif classification == "suspicious_indicator":
                epistemic_counts["suspicious_indicators"] += 1
            else:
                epistemic_counts["analyst_hypotheses"] += 1

            note: str | None = None
            if ev.db_id in uncertain_ev_ids:
                note = "Contains uncertain correlation link — verify manually before attributing causality."

            timeline.append(
                ReconstructedTimelineItem(
                    event_db_id=ev.db_id,
                    event_id=ev.event_id,
                    timestamp=ev.timestamp,
                    sequence_order=seq,
                    classification=classification,
                    attack_stage=stage,
                    detection_rule_code=rule_code,
                    mitre_technique=technique,
                    evidence_reference=_build_evidence_reference(ev, ln_map),
                    resource=resource,
                    role_in_incident=role,
                    note=note,
                )
            )

            for d in linked:
                mkey = (d.mitre_tactic, d.mitre_technique)
                entry = mitre_map_acc.setdefault(
                    mkey,
                    {
                        "tactic": d.mitre_tactic,
                        "technique": d.mitre_technique,
                        "rule_codes": set(),
                        "evidence_event_ids": set(),
                    },
                )
                entry["rule_codes"].add(d.rule_code)
                entry["evidence_event_ids"].add(ev.event_id)

        observed_stages = [s for s in CANONICAL_STAGE_ORDER if s in observed_stages_set]

        # Honest missing evidence & uncertain relationship reporting
        missing_evidence: list[str] = []
        if not any(_extract_session_id(e) for e in comp_events):
            missing_evidence.append(
                "No session identifiers present across correlated events — linkage relies on IP/user/time heuristics."
            )
        if any(e.hostname is None for e in comp_events):
            missing_evidence.append("One or more events are missing hostname attribution.")
        if any(e.username is None for e in comp_events):
            missing_evidence.append("One or more events lack an attributed username/account.")
        for idx_a in range(len(observed_stages) - 1):
            gap_key = (observed_stages[idx_a], observed_stages[idx_a + 1])
            if gap_key in _STAGE_TO_GAP_HINT:
                missing_evidence.append(_STAGE_TO_GAP_HINT[gap_key])
        if len(observed_stages) == 1:
            missing_evidence.append(
                f"Only '{observed_stages[0]}' evidence was observed; downstream or upstream stages are NOT assumed."
            )
        if not comp_edges and len(comp_events) == 1:
            missing_evidence.append("Isolated single-event indicator — no correlated events found.")

        users = sorted({e.username for e in comp_events if e.username})
        hosts = sorted({e.hostname for e in comp_events if e.hostname})
        src_ips = sorted({e.source_ip for e in comp_events if e.source_ip})
        primary_ip = src_ips[0] if src_ips else None

        max_sev = max(
            [e.severity for e in comp_events] + [d.severity for d in comp_dets.values()],
            key=lambda s: _SEVERITY_RANK.get(s, 1),
        )
        avg_conf = (
            sum(d.confidence for d in comp_dets.values()) / len(comp_dets)
            if comp_dets
            else 0.60
        )
        uncertain_cnt = sum(1 for edge in comp_edges if edge.is_uncertain)
        if uncertain_cnt > 0:
            avg_conf = max(0.35, avg_conf - min(0.15, uncertain_cnt * 0.04))

        first_seen, last_seen = comp_events[0].timestamp, comp_events[-1].timestamp
        dwell = max(0, int((last_seen - first_seen).total_seconds()))

        mitre_list = [
            {
                "tactic": v["tactic"],
                "technique": v["technique"],
                "rule_codes": sorted(v["rule_codes"]),
                "evidence_event_ids": sorted(v["evidence_event_ids"]),
            }
            for v in sorted(mitre_map_acc.values(), key=lambda x: (x["tactic"], x["technique"]))
        ]

        stage_label = (
            " → ".join(observed_stages) if observed_stages else "Unclassified suspicious activity"
        )
        title = (
            f"Reconstructed sequence: {observed_stages[0]} to {observed_stages[-1]}"
            if len(observed_stages) >= 2
            else (
                f"Correlated {observed_stages[0]} activity ({primary_ip or (hosts[0] if hosts else 'multi-host')})"
                if len(observed_stages) == 1
                else f"Correlated suspicious events ({len(comp_events)} events)"
            )
        )
        summary = (
            f"Deterministically correlated {len(comp_events)} event(s) and {len(comp_dets)} active detection(s) "
            f"between {first_seen.isoformat()} and {last_seen.isoformat()} (dwell {dwell}s). "
            f"Observed stage(s) supported by evidence: {stage_label}. "
            f"Breakdown: {epistemic_counts['confirmed_observations']} confirmed observation(s), "
            f"{epistemic_counts['suspicious_indicators']} suspicious indicator(s), "
            f"{epistemic_counts['analyst_hypotheses']} analyst hypothesis/weak item(s); "
            f"{uncertain_cnt} uncertain correlation link(s)."
        )

        fp = hashlib.sha256(
            "|".join(sorted(e.event_id for e in comp_events)).encode("utf-8")
        ).hexdigest()

        incidents.append(
            ReconstructedIncidentCandidate(
                title=title,
                summary=summary,
                severity=max_sev,
                confidence_score=round(avg_conf, 3),
                primary_src_ip=primary_ip,
                affected_users=users,
                affected_hosts=hosts,
                affected_resources=sorted(resources_set),
                observed_stages=observed_stages,
                mitre_mappings=mitre_list,
                missing_evidence=missing_evidence,
                uncertain_links_count=uncertain_cnt,
                epistemic_summary=epistemic_counts,
                first_seen_at=first_seen,
                last_seen_at=last_seen,
                dwell_time_seconds=dwell,
                timeline=timeline,
                edges=comp_edges,
                fingerprint=fp,
            )
        )

    return sorted(
        incidents,
        key=lambda i: (_SEVERITY_RANK.get(i.severity, 1), i.last_seen_at),
        reverse=True,
    )
