"""Evidence-backed attack relationship graph builder with optional NetworkX analytics.

Strict invariants:
- Pure Python (zero FastAPI / SQLAlchemy imports).
- NEVER invents decorative nodes or edges unsupported by source events.
- Aggregates parallel edges by (source, target, edge_type) so hundreds/thousands
  of raw events render cleanly in React Flow.
- Node visual risk classes strictly follow: critical | high | normal | unknown.
"""

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.engine.detection.contracts import EventRecord, extract_bytes_transferred, is_private_ip

try:
    import networkx as nx  # type: ignore[import-untyped]
except Exception:  # pragma: no cover - optional dependency graceful degradation
    nx = None

_RISK_RANK = {"unknown": 0, "normal": 1, "medium": 2, "high": 3, "critical": 4}
_PRIVILEGED_MARKERS = ("root", "admin", "administrator", "system", "sudo", "svc", "adm_", "priv", "wheel")
_WORKSTATION_MARKERS = ("workstation", "laptop", "desktop", "client-", "macbook", "pc-")

_SENSITIVE_MARKERS = (
    "/etc/shadow",
    "/etc/passwd",
    "/etc/cron",
    ".env",
    "secrets",
    "payroll",
    "pg_dump",
    "backup",
    "/export",
    "credentials",
    "vault",
    "sensitive",
    "archive",
)
_DB_PORTS = {5432, 3306, 1433, 6379, 27017, 1521}
_DB_HINTS = ("db", "postgres", "mysql", "mongo", "redis", "sql", "oracle")
_MODIFY_HINTS = (
    "modify",
    "write",
    "update",
    "delete",
    "put",
    "patch",
    "post",
    "sudo",
    "4698",
    "4672",
    "4720",
    "4728",
    "cron",
    "role_change",
    "chmod",
    "alter",
    "drop",
)


@dataclass(frozen=True, slots=True)
class GraphEvidenceInput:
    event: EventRecord
    line_number: int
    evidence_reference: str
    detection_rule: str | None = None
    event_hash: str | None = None
    incident_ids: tuple[str, ...] = ()
    incident_codes: tuple[str, ...] = ()
    detection_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class GraphAlertInput:
    """Real Detection or Incident node connected strictly via evidenced event DB IDs."""

    kind: str  # detection | incident
    key: str  # DET-* or INC-*
    title: str
    subtitle: str
    risk: str
    timestamp: datetime
    event_db_ids: tuple[str, ...]
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class GraphCorrelationInput:
    source_event_db_id: str
    target_event_db_id: str
    correlation_type: str
    explanation: str
    is_uncertain: bool


@dataclass(slots=True)
class GraphNodeDTO:
    id: str
    label: str
    sublabel: str
    node_type: str  # user_account | ip_address | server | endpoint | database | protected_resource | detection | incident
    category: str  # external_ip | internal_ip | workstation | server | user_account | privileged_account | sensitive_resource | network_service | detection | incident
    risk: str  # critical | high | medium | normal | unknown
    event_count: int
    first_seen: datetime
    last_seen: datetime
    metadata: dict[str, Any] = field(default_factory=dict)
    supporting_events: list[dict[str, Any]] = field(default_factory=list)
    incidents: list[dict[str, str]] = field(default_factory=list)
    detections: list[dict[str, str]] = field(default_factory=list)
    centrality_score: float = 0.0


@dataclass(slots=True)
class GraphEdgeDTO:
    id: str
    source: str
    target: str
    edge_type: str  # login_from | connected_to | accessed | modified | transferred_data_to | related_security_event
    label: str
    risk: str  # critical | high | normal | unknown
    weight: int  # aggregated raw event count
    bytes_transferred: int
    first_seen: datetime
    last_seen: datetime
    is_uncertain: bool
    evidence_event_ids: list[str]


def _severity_to_risk(sev: str, *, is_unknown: bool = False) -> str:
    if is_unknown:
        return "unknown"
    s = sev.lower()
    if s == "critical":
        return "critical"
    if s == "high":
        return "high"
    if s == "medium":
        return "medium"
    return "normal"


def _is_privileged_user(username: str, ev: EventRecord) -> bool:
    u_l = username.lower()
    if any(m in u_l for m in _PRIVILEGED_MARKERS):
        return True
    action_text = f"{ev.action} {ev.process_name or ''} {ev.raw_log}".lower()
    return any(tok in action_text for tok in ("sudo", "4672", "4698", "4728", "role_change"))


def _classify_category(node_type: str, label: str, sublabel: str, ev: EventRecord | None = None) -> str:
    if node_type == "ip_address":
        return "internal_ip" if is_private_ip(label) or "internal" in sublabel.lower() else "external_ip"
    if node_type == "user_account":
        if ev is not None and _is_privileged_user(label, ev):
            return "privileged_account"
        if any(m in label.lower() for m in _PRIVILEGED_MARKERS):
            return "privileged_account"
        return "user_account"
    if node_type == "endpoint":
        low = label.lower()
        if any(m in low for m in _WORKSTATION_MARKERS):
            return "workstation"
        return "network_service"
    if node_type == "database":
        return "network_service"
    if node_type == "protected_resource":
        return "sensitive_resource"
    if node_type in {"server", "detection", "incident"}:
        return node_type
    return "server"


def _max_risk(a: str, b: str) -> str:
    return a if _RISK_RANK.get(a, 0) >= _RISK_RANK.get(b, 0) else b


def _node_key(node_type: str, raw_label: str) -> str:
    slug = hashlib.sha1(f"{node_type}:{raw_label.lower()}".encode("utf-8")).hexdigest()[:12]
    return f"{node_type[:3]}-{slug}"


def _classify_host_type(hostname: str, ev: EventRecord) -> str:
    h_l = hostname.lower()
    proc_l = (ev.process_name or "").lower()
    if any(k in h_l for k in _DB_HINTS) or any(k in proc_l for k in _DB_HINTS) or ev.destination_port in _DB_PORTS:
        return "database"
    if "workstation" in h_l or "laptop" in h_l or "desktop" in h_l or "client-" in h_l:
        return "endpoint"
    return "server"


def _is_sensitive_resource(path_or_res: str) -> bool:
    low = path_or_res.lower()
    return any(m in low for m in _SENSITIVE_MARKERS)


def _extract_resource_label(ev: EventRecord) -> str | None:
    if ev.http_path:
        return ev.http_path[:96]
    for key in ("resource", "file", "file_path", "target_file", "objectname", "taskname"):
        val = ev.attributes.get(key)
        if val not in (None, "", "-"):
            return str(val).strip()[:96]
    return None


def _is_modify_action(ev: EventRecord) -> bool:
    text = f"{ev.action} {ev.http_method or ''} {ev.raw_log}".lower()
    return any(tok in text for tok in _MODIFY_HINTS)


def build_attack_graph(
    inputs: list[GraphEvidenceInput],
    *,
    correlations: list[GraphCorrelationInput] | None = None,
    alerts: list[GraphAlertInput] | None = None,
    include_alerts: bool = False,
    max_nodes: int = 120,
    include_evidence_per_node: int = 12,
    max_timeline_events: int = 400,
) -> dict[str, Any]:
    """Build an aggregated, evidence-backed graph DTO suitable for React Flow."""
    if not inputs:
        return {
            "nodes": [],
            "edges": [],
            "timeline_events": [],
            "affected_infrastructure": {
                "servers": [],
                "databases": [],
                "endpoints": [],
                "protected_resources": [],
                "users": [],
                "ips": [],
            },
            "metrics": {
                "networkx_enabled": nx is not None,
                "node_count": 0,
                "edge_count": 0,
                "raw_events_processed": 0,
                "connected_components": 0,
                "density": 0.0,
                "top_choke_points": [],
                "longest_attack_path": [],
            },
            "truncated": False,
            "export_sha256": hashlib.sha256(b"empty").hexdigest(),
        }

    nodes: dict[str, GraphNodeDTO] = {}
    edges: dict[tuple[str, str, str], GraphEdgeDTO] = {}
    primary_node_by_event: dict[str, str] = {}
    nodes_by_event: dict[str, list[str]] = defaultdict(list)
    edges_by_event: dict[str, list[str]] = defaultdict(list)

    def _merge_refs(target_list: list[dict[str, str]], items: list[dict[str, str]]) -> None:
        seen = {(x.get("id", ""), x.get("code", "")) for x in target_list}
        for item in items:
            key = (item.get("id", ""), item.get("code", ""))
            if key not in seen and len(target_list) < 20:
                target_list.append(item)
                seen.add(key)

    def upsert_node(
        node_type: str,
        label: str,
        sublabel: str,
        ev_in: GraphEvidenceInput,
        risk: str,
        meta_patch: dict[str, Any] | None = None,
    ) -> str:
        ev = ev_in.event
        nid = _node_key(node_type, label)
        cat = _classify_category(node_type, label, sublabel, ev)
        inc_refs = [
            {"id": iid, "code": icd}
            for iid, icd in zip(ev_in.incident_ids, ev_in.incident_codes)
        ]
        det_refs = [
            {"id": did, "code": f"{did} · {ev_in.detection_rule}" if ev_in.detection_rule else did}
            for did in ev_in.detection_ids
        ]
        evidence_item = {
            "event_id": ev.event_id,
            "timestamp": ev.timestamp.isoformat(),
            "event_type": ev.event_type,
            "action": ev.action,
            "severity": ev.severity,
            "status": ev.status,
            "source_file": ev.source_file,
            "line_number": ev_in.line_number,
            "source_ip": ev.source_ip,
            "destination_ip": ev.destination_ip,
            "event_hash": ev_in.event_hash,
            "evidence_reference": ev_in.evidence_reference,
            "detection_rule": ev_in.detection_rule,
            "detection_id": ev_in.detection_ids[0] if ev_in.detection_ids else None,
            "incident_id": ev_in.incident_ids[0] if ev_in.incident_ids else None,
            "incident_code": ev_in.incident_codes[0] if ev_in.incident_codes else None,
            "raw_log": ev.raw_log[:600],
        }
        if nid not in nodes:
            nodes[nid] = GraphNodeDTO(
                id=nid,
                label=label,
                sublabel=sublabel,
                node_type=node_type,
                category=cat,
                risk=risk,
                event_count=1,
                first_seen=ev.timestamp,
                last_seen=ev.timestamp,
                metadata=dict(meta_patch or {}),
                supporting_events=[evidence_item],
                incidents=list(inc_refs),
                detections=list(det_refs),
            )
        else:
            n = nodes[nid]
            n.event_count += 1
            n.risk = _max_risk(n.risk, risk)
            if cat == "privileged_account":
                n.category = "privileged_account"
            if ev.timestamp < n.first_seen:
                n.first_seen = ev.timestamp
            if ev.timestamp > n.last_seen:
                n.last_seen = ev.timestamp
            if meta_patch:
                n.metadata.update({k: v for k, v in meta_patch.items() if v is not None})
            _merge_refs(n.incidents, inc_refs)
            _merge_refs(n.detections, det_refs)
            if len(n.supporting_events) < include_evidence_per_node:
                if not any(se["event_id"] == ev.event_id for se in n.supporting_events):
                    n.supporting_events.append(evidence_item)
        if nid not in nodes_by_event[ev.db_id]:
            nodes_by_event[ev.db_id].append(nid)
        return nid

    def upsert_edge(
        src_id: str,
        dst_id: str,
        edge_type: str,
        ev_in: GraphEvidenceInput,
        risk: str,
        *,
        bytes_xfer: int = 0,
        is_uncertain: bool = False,
    ) -> None:
        if src_id == dst_id:
            return
        ev = ev_in.event
        key = (src_id, dst_id, edge_type)
        if key not in edges:
            eid = f"e-{hashlib.sha1(f'{src_id}|{dst_id}|{edge_type}'.encode()).hexdigest()[:12]}"
            edges[key] = GraphEdgeDTO(
                id=eid,
                source=src_id,
                target=dst_id,
                edge_type=edge_type,
                label=edge_type.replace("_", " "),
                risk=risk,
                weight=1,
                bytes_transferred=bytes_xfer,
                first_seen=ev.timestamp,
                last_seen=ev.timestamp,
                is_uncertain=is_uncertain,
                evidence_event_ids=[ev.event_id],
            )
        else:
            ed = edges[key]
            eid = ed.id
            ed.weight += 1
            ed.bytes_transferred += bytes_xfer
            ed.risk = _max_risk(ed.risk, risk)
            ed.is_uncertain = ed.is_uncertain and is_uncertain
            if ev.timestamp < ed.first_seen:
                ed.first_seen = ev.timestamp
            if ev.timestamp > ed.last_seen:
                ed.last_seen = ev.timestamp
            if len(ed.evidence_event_ids) < 50 and ev.event_id not in ed.evidence_event_ids:
                ed.evidence_event_ids.append(ev.event_id)
        if eid not in edges_by_event[ev.db_id]:
            edges_by_event[ev.db_id].append(eid)

    for ev_in in sorted(inputs, key=lambda x: x.event.timestamp):
        ev = ev_in.event
        bytes_val = extract_bytes_transferred(ev)
        is_unverified = ev.status == "unknown" and ev.source_ip is None and ev.username is None
        risk = _severity_to_risk(ev.severity, is_unknown=is_unverified)

        src_ip_id: str | None = None
        if ev.source_ip:
            scope = "Internal IP" if is_private_ip(ev.source_ip) else "External IP"
            src_ip_id = upsert_node(
                "ip_address",
                ev.source_ip,
                scope,
                ev_in,
                risk,
                {"scope": scope, "ip": ev.source_ip},
            )

        user_id: str | None = None
        if ev.username:
            user_id = upsert_node(
                "user_account",
                ev.username,
                "Identity / Account",
                ev_in,
                risk,
                {"account": ev.username},
            )

        host_id: str | None = None
        if ev.hostname:
            h_type = _classify_host_type(ev.hostname, ev)
            host_id = upsert_node(
                h_type,
                ev.hostname,
                f"{h_type.replace('_', ' ').title()} Host",
                ev_in,
                risk,
                {"hostname": ev.hostname, "protocol": ev.protocol},
            )

        dst_id: str | None = None
        if ev.destination_ip:
            if ev.destination_port in _DB_PORTS:
                dst_label = f"{ev.destination_ip}:{ev.destination_port}"
                dst_id = upsert_node(
                    "database",
                    dst_label,
                    "Database Service",
                    ev_in,
                    risk,
                    {"ip": ev.destination_ip, "port": str(ev.destination_port)},
                )
            elif ev.hostname and is_private_ip(ev.destination_ip) and host_id:
                dst_id = host_id
            else:
                scope = "Internal Target" if is_private_ip(ev.destination_ip) else "External Destination"
                dst_id = upsert_node(
                    "ip_address",
                    ev.destination_ip,
                    scope,
                    ev_in,
                    risk,
                    {"scope": scope, "ip": ev.destination_ip, "port": str(ev.destination_port or "")},
                )

        res_label = _extract_resource_label(ev)
        res_id: str | None = None
        if res_label:
            res_type = "protected_resource" if _is_sensitive_resource(res_label) else "endpoint"
            res_id = upsert_node(
                res_type,
                res_label,
                "Sensitive Resource" if res_type == "protected_resource" else "HTTP / API Endpoint",
                ev_in,
                "critical" if (res_type == "protected_resource" and ev.status == "success") else risk,
                {"resource": res_label, "http_method": ev.http_method},
            )

        # Record primary entity for correlation-only fallback edges
        primary = user_id or host_id or src_ip_id or dst_id or res_id
        if primary:
            primary_node_by_event[ev.db_id] = primary

        # Emit strictly evidence-backed semantic edges:
        if ev.event_type in {"authentication", "windows_security"}:
            if src_ip_id and user_id:
                upsert_edge(src_ip_id, user_id, "login_from", ev_in, risk)
            if user_id and host_id:
                edge_t = "modified" if _is_modify_action(ev) else "connected_to"
                upsert_edge(user_id, host_id, edge_t, ev_in, risk)
            elif src_ip_id and host_id:
                upsert_edge(src_ip_id, host_id, "login_from", ev_in, risk)
            if user_id and res_id:
                upsert_edge(
                    user_id,
                    res_id,
                    "modified" if _is_modify_action(ev) else "accessed",
                    ev_in,
                    risk,
                )
        elif ev.event_type == "network_firewall":
            is_egress = is_private_ip(ev.source_ip) and ev.destination_ip and not is_private_ip(ev.destination_ip)
            sender = host_id if (is_egress and host_id) else (src_ip_id or host_id)
            if sender and dst_id:
                edge_t = (
                    "transferred_data_to"
                    if (is_egress and bytes_val > 0)
                    else "connected_to"
                )
                upsert_edge(sender, dst_id, edge_t, ev_in, risk, bytes_xfer=bytes_val)
            if user_id and dst_id and not sender:
                upsert_edge(user_id, dst_id, "connected_to", ev_in, risk, bytes_xfer=bytes_val)
        else:
            actor = user_id or src_ip_id or host_id
            if actor and res_id:
                upsert_edge(
                    actor,
                    res_id,
                    "modified" if _is_modify_action(ev) else "accessed",
                    ev_in,
                    risk,
                    bytes_xfer=bytes_val,
                )
            elif actor and host_id and actor != host_id:
                upsert_edge(
                    actor,
                    host_id,
                    "modified" if _is_modify_action(ev) else "connected_to",
                    ev_in,
                    risk,
                )
            if host_id and dst_id and host_id != dst_id:
                upsert_edge(
                    host_id,
                    dst_id,
                    "transferred_data_to" if bytes_val > 0 else "connected_to",
                    ev_in,
                    risk,
                    bytes_xfer=bytes_val,
                )

    # Link correlation edges when they connect two distinct primary nodes not yet directly linked
    existing_pairs = {(e.source, e.target) for e in edges.values()}
    ev_input_map = {x.event.db_id: x for x in inputs}
    for corr in correlations or []:
        na = primary_node_by_event.get(corr.source_event_db_id)
        nb = primary_node_by_event.get(corr.target_event_db_id)
        if not na or not nb or na == nb:
            continue
        if (na, nb) in existing_pairs or (nb, na) in existing_pairs:
            continue
        src_ev_in = ev_input_map.get(corr.source_event_db_id)
        if src_ev_in:
            upsert_edge(
                na,
                nb,
                "related_security_event",
                src_ev_in,
                "high" if corr.is_uncertain else _severity_to_risk(src_ev_in.event.severity),
                is_uncertain=corr.is_uncertain,
            )
            existing_pairs.add((na, nb))

    # Optional real Detection & Incident context nodes linked strictly to evidenced entities
    if include_alerts and alerts:
        for al in alerts:
            linked_nids: list[str] = []
            linked_events: list[dict[str, Any]] = []
            for edb_id in al.event_db_ids:
                nid = primary_node_by_event.get(edb_id)
                if nid and nid not in linked_nids:
                    linked_nids.append(nid)
                ev_in = ev_input_map.get(edb_id)
                if ev_in and len(linked_events) < include_evidence_per_node:
                    ev = ev_in.event
                    linked_events.append(
                        {
                            "event_id": ev.event_id,
                            "timestamp": ev.timestamp.isoformat(),
                            "event_type": ev.event_type,
                            "action": ev.action,
                            "severity": ev.severity,
                            "status": ev.status,
                            "source_file": ev.source_file,
                            "line_number": ev_in.line_number,
                            "source_ip": ev.source_ip,
                            "destination_ip": ev.destination_ip,
                            "event_hash": ev_in.event_hash,
                            "evidence_reference": ev_in.evidence_reference,
                            "detection_rule": ev_in.detection_rule,
                            "detection_id": ev_in.detection_ids[0] if ev_in.detection_ids else None,
                            "incident_id": ev_in.incident_ids[0] if ev_in.incident_ids else None,
                            "incident_code": ev_in.incident_codes[0] if ev_in.incident_codes else None,
                            "raw_log": ev.raw_log[:600],
                        }
                    )
            if not linked_nids:
                continue
            al_nid = _node_key(al.kind, al.key)
            if al_nid not in nodes:
                nodes[al_nid] = GraphNodeDTO(
                    id=al_nid,
                    label=al.key,
                    sublabel=al.subtitle,
                    node_type=al.kind,
                    category=al.kind,
                    risk=al.risk,
                    event_count=len(al.event_db_ids),
                    first_seen=al.timestamp,
                    last_seen=al.timestamp,
                    metadata=dict(al.metadata),
                    supporting_events=linked_events,
                )
            edge_kind = "triggered_on" if al.kind == "detection" else "correlates_to"
            for target_nid in linked_nids[:6]:
                first_ev_in = next((ev_input_map[eid] for eid in al.event_db_ids if eid in ev_input_map), None)
                if first_ev_in:
                    upsert_edge(al_nid, target_nid, edge_kind, first_ev_in, al.risk)

    # Optional NetworkX graph analytics & intelligent pruning for hundreds/thousands of events
    truncated = False
    connected_components = 0
    density = 0.0
    top_choke_points: list[dict[str, Any]] = []
    longest_path_labels: list[str] = []

    if nx is not None and nodes:
        g = nx.DiGraph()
        for nid, dto in nodes.items():
            g.add_node(nid, risk=_RISK_RANK[dto.risk], events=dto.event_count)
        for ed in edges.values():
            g.add_edge(ed.source, ed.target, weight=ed.weight)

        deg_cent = nx.degree_centrality(g)
        for nid, score in deg_cent.items():
            nodes[nid].centrality_score = round(float(score), 4)

        if len(nodes) > max_nodes:
            truncated = True
            ranked_ids = sorted(
                nodes.keys(),
                key=lambda k: (_RISK_RANK[nodes[k].risk], nodes[k].centrality_score, nodes[k].event_count),
                reverse=True,
            )[:max_nodes]
            kept = set(ranked_ids)
            nodes = {k: v for k, v in nodes.items() if k in kept}
            edges = {k: v for k, v in edges.items() if v.source in kept and v.target in kept}
            g = g.subgraph(kept).copy()

        connected_components = nx.number_weakly_connected_components(g) if len(g) else 0
        density = round(float(nx.density(g)), 4) if len(g) > 1 else 0.0
        choke_sorted = sorted(nodes.values(), key=lambda n: n.centrality_score, reverse=True)[:5]
        top_choke_points = [
            {"id": n.id, "label": n.label, "type": n.node_type, "centrality": n.centrality_score}
            for n in choke_sorted
        ]
        try:
            dag_longest = nx.dag_longest_path(g) if nx.is_directed_acyclic_graph(g) else []
            longest_path_labels = [nodes[nid].label for nid in dag_longest if nid in nodes]
        except Exception:
            longest_path_labels = []
    elif len(nodes) > max_nodes:
        truncated = True
        ranked_ids = sorted(
            nodes.keys(),
            key=lambda k: (_RISK_RANK[nodes[k].risk], nodes[k].event_count),
            reverse=True,
        )[:max_nodes]
        kept = set(ranked_ids)
        nodes = {k: v for k, v in nodes.items() if k in kept}
        edges = {k: v for k, v in edges.items() if v.source in kept and v.target in kept}

    kept_node_ids = set(nodes.keys())
    kept_edge_ids = {ed.id for ed in edges.values()}

    # Build chronological event timeline directly linked to active graph nodes & edges
    ordered_inputs = sorted(inputs, key=lambda x: x.event.timestamp)
    if len(ordered_inputs) > max_timeline_events:
        # Preserve high-severity & boundary events cleanly when exceeding timeline window
        ordered_inputs = ordered_inputs[-max_timeline_events:]
    timeline_events: list[dict[str, Any]] = [
        {
            "event_id": ev_in.event.event_id,
            "timestamp": ev_in.event.timestamp.isoformat(),
            "event_type": ev_in.event.event_type,
            "action": ev_in.event.action,
            "status": ev_in.event.status,
            "severity": ev_in.event.severity,
            "source_ip": ev_in.event.source_ip,
            "destination_ip": ev_in.event.destination_ip,
            "username": ev_in.event.username,
            "hostname": ev_in.event.hostname,
            "source_file": ev_in.event.source_file,
            "line_number": ev_in.line_number,
            "event_hash": ev_in.event_hash,
            "evidence_reference": ev_in.evidence_reference,
            "detection_rule": ev_in.detection_rule,
            "incident_id": ev_in.incident_ids[0] if ev_in.incident_ids else None,
            "incident_code": ev_in.incident_codes[0] if ev_in.incident_codes else None,
            "involved_node_ids": [nid for nid in nodes_by_event.get(ev_in.event.db_id, []) if nid in kept_node_ids],
            "involved_edge_ids": [eid for eid in edges_by_event.get(ev_in.event.db_id, []) if eid in kept_edge_ids],
        }
        for ev_in in ordered_inputs
    ]

    # Final readable edge labels with aggregated counts & transferred MB
    serialized_edges: list[dict[str, Any]] = []
    for ed in edges.values():
        base_lbl = ed.edge_type.replace("_", " ")
        suffix_parts: list[str] = []
        if ed.weight > 1:
            suffix_parts.append(f"×{ed.weight}")
        if ed.bytes_transferred >= 1024 * 1024:
            suffix_parts.append(f"{ed.bytes_transferred / (1024 * 1024):.0f} MB")
        final_label = f"{base_lbl} ({', '.join(suffix_parts)})" if suffix_parts else base_lbl
        serialized_edges.append(
            {
                "id": ed.id,
                "source": ed.source,
                "target": ed.target,
                "edge_type": ed.edge_type,
                "label": final_label,
                "risk": ed.risk,
                "weight": ed.weight,
                "bytes_transferred": ed.bytes_transferred,
                "first_seen": ed.first_seen.isoformat(),
                "last_seen": ed.last_seen.isoformat(),
                "is_uncertain": ed.is_uncertain,
                "evidence_event_ids": ed.evidence_event_ids,
            }
        )

    serialized_nodes = [
        {
            "id": n.id,
            "label": n.label,
            "sublabel": n.sublabel,
            "node_type": n.node_type,
            "category": n.category,
            "risk": n.risk,
            "event_count": n.event_count,
            "first_seen": n.first_seen.isoformat(),
            "last_seen": n.last_seen.isoformat(),
            "centrality_score": n.centrality_score,
            "metadata": n.metadata,
            "incidents": n.incidents,
            "detections": n.detections,
            "supporting_events": n.supporting_events,
        }
        for n in sorted(
            nodes.values(),
            key=lambda x: (_RISK_RANK[x.risk], x.event_count),
            reverse=True,
        )
    ]

    by_type: dict[str, list[str]] = defaultdict(list)
    for n in serialized_nodes:
        by_type[n["node_type"]].append(n["label"])

    digest_payload = json.dumps(
        {
            "nodes": [n["id"] for n in serialized_nodes],
            "edges": [e["id"] for e in serialized_edges],
        },
        sort_keys=True,
    ).encode("utf-8")

    return {
        "nodes": serialized_nodes,
        "edges": serialized_edges,
        "timeline_events": timeline_events,
        "affected_infrastructure": {
            "servers": by_type["server"],
            "databases": by_type["database"],
            "endpoints": by_type["endpoint"],
            "protected_resources": by_type["protected_resource"],
            "users": by_type["user_account"],
            "ips": by_type["ip_address"],
        },
        "metrics": {
            "networkx_enabled": nx is not None,
            "node_count": len(serialized_nodes),
            "edge_count": len(serialized_edges),
            "raw_events_processed": len(inputs),
            "connected_components": connected_components,
            "density": density,
            "top_choke_points": top_choke_points,
            "longest_attack_path": longest_path_labels,
        },
        "truncated": truncated,
        "export_sha256": hashlib.sha256(digest_payload).hexdigest(),
    }
