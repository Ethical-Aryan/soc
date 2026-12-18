"""FastAPI routes for evidence-backed Attack Graph generation & export."""

import json
from collections import defaultdict
from datetime import datetime
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import or_, select
from sqlalchemy.orm import Session, joinedload

from app.api.dependencies import get_current_user
from app.core.exceptions import NotFoundError
from app.db.session import get_db
from app.engine.correlation.graph_builder import (
    GraphAlertInput,
    GraphCorrelationInput,
    GraphEvidenceInput,
    build_attack_graph,
)
from app.models.entities import (
    Detection,
    DetectionEvent,
    Incident,
    IncidentEvent,
    SecurityEvent,
    User,
)
from app.services.detection_service import _to_event_record

router = APIRouter(tags=["Attack Graph"])


def _attach_links_and_alerts(
    db: Session,
    *,
    workspace_id: str,
    rows: list[SecurityEvent],
    include_alerts: bool,
) -> tuple[
    dict[UUID, tuple[list[str], list[str]]],
    dict[UUID, tuple[list[str], str | None]],
    list[GraphAlertInput],
]:
    if not rows:
        return {}, {}, []
    ev_ids = [ev.id for ev in rows]

    inc_by_ev: dict[UUID, tuple[list[str], list[str]]] = defaultdict(lambda: ([], []))
    inc_rows = db.execute(
        select(IncidentEvent.event_id, Incident)
        .join(Incident, Incident.id == IncidentEvent.incident_id)
        .where(
            Incident.workspace_id == workspace_id,
            IncidentEvent.event_id.in_(ev_ids),
        )
    ).all()
    seen_incidents: dict[UUID, tuple[Incident, list[str]]] = {}
    for ev_id, inc in inc_rows:
        ids_l, codes_l = inc_by_ev[ev_id]
        if str(inc.id) not in ids_l:
            ids_l.append(str(inc.id))
            codes_l.append(inc.incident_code)
        if inc.id not in seen_incidents:
            seen_incidents[inc.id] = (inc, [])
        seen_incidents[inc.id][1].append(str(ev_id))

    det_by_ev: dict[UUID, tuple[list[str], str | None]] = defaultdict(lambda: ([], None))
    det_rows = db.execute(
        select(DetectionEvent.security_event_id, Detection)
        .join(Detection, Detection.id == DetectionEvent.detection_id)
        .where(
            Detection.workspace_id == workspace_id,
            DetectionEvent.security_event_id.in_(ev_ids),
        )
    ).all()
    seen_detections: dict[UUID, tuple[Detection, list[str]]] = {}
    for ev_id, det in det_rows:
        d_ids, first_rule = det_by_ev[ev_id]
        if det.detection_id not in d_ids:
            d_ids.append(det.detection_id)
        if first_rule is None:
            det_by_ev[ev_id] = (d_ids, det.rule_code)
        if det.id not in seen_detections:
            seen_detections[det.id] = (det, [])
        seen_detections[det.id][1].append(str(ev_id))

    alerts: list[GraphAlertInput] = []
    if include_alerts:
        for det, det_ev_ids in seen_detections.values():
            alerts.append(
                GraphAlertInput(
                    kind="detection",
                    key=det.detection_id,
                    title=det.title,
                    subtitle=f"{det.rule_code} · {det.mitre_technique}",
                    risk="critical" if det.severity == "critical" else ("high" if det.severity in {"high", "medium"} else "normal"),
                    timestamp=det.detected_at,
                    event_db_ids=tuple(det_ev_ids),
                    metadata={
                        "rule_code": det.rule_code,
                        "mitre_tactic": det.mitre_tactic,
                        "mitre_technique": det.mitre_technique,
                        "detection_source": det.detection_source,
                        "status": det.status,
                    },
                )
            )
        for inc, inc_ev_ids in seen_incidents.values():
            alerts.append(
                GraphAlertInput(
                    kind="incident",
                    key=inc.incident_code,
                    title=inc.title,
                    subtitle=inc.title[:48],
                    risk="critical" if inc.severity == "critical" else ("high" if inc.severity in {"high", "medium"} else "normal"),
                    timestamp=inc.first_seen_at,
                    event_db_ids=tuple(inc_ev_ids),
                    metadata={
                        "incident_id": str(inc.id),
                        "incident_code": inc.incident_code,
                        "status": inc.status,
                    },
                )
            )
    return inc_by_ev, det_by_ev, alerts


def _load_graph_payload(
    db: Session,
    *,
    workspace_id: str = "default",
    incident_id: UUID | None = None,
    severity: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    max_nodes: int = 120,
    include_alerts: bool = False,
) -> dict[str, Any]:
    correlations: list[GraphCorrelationInput] = []
    evidence_inputs: list[GraphEvidenceInput] = []
    alerts: list[GraphAlertInput] = []

    if incident_id is not None:
        inc = db.scalar(
            select(Incident)
            .options(
                joinedload(Incident.incident_events).joinedload(IncidentEvent.event),
                joinedload(Incident.correlations),
            )
            .where(Incident.id == incident_id, Incident.workspace_id == workspace_id)
        )
        if inc is None:
            raise NotFoundError(f"Incident '{incident_id}' not found.")

        filtered_links = []
        for link in inc.incident_events:
            ev = link.event
            if severity and ev.severity != severity:
                continue
            if date_from and ev.event_timestamp < date_from:
                continue
            if date_to and ev.event_timestamp > date_to:
                continue
            filtered_links.append(link)

        _, det_by_ev, alerts = _attach_links_and_alerts(
            db,
            workspace_id=workspace_id,
            rows=[lk.event for lk in filtered_links],
            include_alerts=include_alerts,
        )

        for link in filtered_links:
            ev = link.event
            d_ids, first_rule = det_by_ev.get(ev.id, ([], None))
            evidence_inputs.append(
                GraphEvidenceInput(
                    event=_to_event_record(ev),
                    line_number=ev.line_number,
                    evidence_reference=link.evidence_reference or f"{ev.source_file}:line {ev.line_number} ({ev.event_id})",
                    detection_rule=link.detection_rule_code or first_rule,
                    event_hash=ev.event_hash,
                    incident_ids=(str(inc.id),),
                    incident_codes=(inc.incident_code,),
                    detection_ids=tuple(d_ids),
                )
            )
        for corr in inc.correlations:
            correlations.append(
                GraphCorrelationInput(
                    source_event_db_id=str(corr.source_event_id),
                    target_event_db_id=str(corr.target_event_id),
                    correlation_type=corr.correlation_type,
                    explanation=corr.explanation,
                    is_uncertain=corr.is_uncertain,
                )
            )
    else:
        stmt = select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id)
        if severity:
            stmt = stmt.where(SecurityEvent.severity == severity)
        if date_from:
            stmt = stmt.where(SecurityEvent.event_timestamp >= date_from)
        if date_to:
            stmt = stmt.where(SecurityEvent.event_timestamp <= date_to)
        rows = list(db.scalars(stmt.order_by(SecurityEvent.event_timestamp.asc()).limit(5000)).all())
        inc_by_ev, det_by_ev, alerts = _attach_links_and_alerts(
            db, workspace_id=workspace_id, rows=rows, include_alerts=include_alerts
        )
        for ev in rows:
            i_ids, i_codes = inc_by_ev.get(ev.id, ([], []))
            d_ids, first_rule = det_by_ev.get(ev.id, ([], None))
            evidence_inputs.append(
                GraphEvidenceInput(
                    event=_to_event_record(ev),
                    line_number=ev.line_number,
                    evidence_reference=f"{ev.source_file}:line {ev.line_number} ({ev.event_id})",
                    detection_rule=first_rule,
                    event_hash=ev.event_hash,
                    incident_ids=tuple(i_ids),
                    incident_codes=tuple(i_codes),
                    detection_ids=tuple(d_ids),
                )
            )

    graph = build_attack_graph(
        evidence_inputs,
        correlations=correlations,
        alerts=alerts,
        include_alerts=include_alerts,
        max_nodes=max_nodes,
    )
    graph["filters_applied"] = {
        "incident_id": str(incident_id) if incident_id else None,
        "severity": severity,
        "date_from": date_from.isoformat() if date_from else None,
        "date_to": date_to.isoformat() if date_to else None,
        "max_nodes": max_nodes,
        "include_alerts": include_alerts,
    }
    return graph


@router.get(
    "/graph",
    summary="Build aggregated attack & infrastructure graph from stored events",
)
def get_global_graph(
    incident_id: UUID | None = Query(default=None),
    severity: str | None = Query(default=None, description="low | medium | high | critical"),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    max_nodes: int = Query(default=120, ge=10, le=300),
    include_alerts: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return _load_graph_payload(
        db,
        workspace_id=current_user.workspace_id,
        incident_id=incident_id,
        severity=severity,
        date_from=date_from,
        date_to=date_to,
        max_nodes=max_nodes,
        include_alerts=include_alerts,
    )


@router.get(
    "/graph/neighbors",
    summary="Expand immediate 1-hop evidence neighborhood for an entity",
)
def get_node_neighbors(
    label: str = Query(min_length=1, max_length=255),
    node_type: str | None = Query(default=None),
    include_alerts: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    ws_id = current_user.workspace_id
    rows: list[SecurityEvent] = []

    if node_type == "incident":
        inc = db.scalar(
            select(Incident)
            .options(joinedload(Incident.incident_events).joinedload(IncidentEvent.event))
            .where(Incident.workspace_id == ws_id, Incident.incident_code == label)
        )
        if inc:
            rows = [lk.event for lk in inc.incident_events]
    elif node_type == "detection":
        det = db.scalar(
            select(Detection)
            .options(joinedload(Detection.event_links).joinedload(DetectionEvent.event))
            .where(Detection.workspace_id == ws_id, Detection.detection_id == label)
        )
        if det:
            rows = [lk.event for lk in det.event_links]
    else:
        clean_ip = label.split(":")[0] if (node_type == "database" and ":" in label) else label
        rows = list(
            db.scalars(
                select(SecurityEvent)
                .where(
                    SecurityEvent.workspace_id == ws_id,
                    or_(
                        SecurityEvent.src_ip == clean_ip,
                        SecurityEvent.dst_ip == clean_ip,
                        SecurityEvent.username == label,
                        SecurityEvent.host == label,
                        SecurityEvent.http_path == label,
                        SecurityEvent.raw_message.contains(label),
                    ),
                )
                .order_by(SecurityEvent.event_timestamp.asc())
                .limit(500)
            ).all()
        )

    inc_by_ev, det_by_ev, alerts = _attach_links_and_alerts(
        db, workspace_id=ws_id, rows=rows, include_alerts=include_alerts
    )
    evidence_inputs = [
        GraphEvidenceInput(
            event=_to_event_record(ev),
            line_number=ev.line_number,
            evidence_reference=f"{ev.source_file}:line {ev.line_number} ({ev.event_id})",
            detection_rule=det_by_ev.get(ev.id, ([], None))[1],
            event_hash=ev.event_hash,
            incident_ids=tuple(inc_by_ev.get(ev.id, ([], []))[0]),
            incident_codes=tuple(inc_by_ev.get(ev.id, ([], []))[1]),
            detection_ids=tuple(det_by_ev.get(ev.id, ([], None))[0]),
        )
        for ev in rows
    ]
    return build_attack_graph(
        evidence_inputs,
        alerts=alerts,
        include_alerts=include_alerts,
        max_nodes=80,
    )


@router.get(
    "/incidents/{incident_id}/graph",
    summary="Isolate evidence-backed attack graph for a single correlated incident",
)
def get_incident_graph(
    incident_id: UUID,
    severity: str | None = Query(default=None),
    max_nodes: int = Query(default=120, ge=10, le=300),
    include_alerts: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return _load_graph_payload(
        db,
        workspace_id=current_user.workspace_id,
        incident_id=incident_id,
        severity=severity,
        max_nodes=max_nodes,
        include_alerts=include_alerts,
    )


@router.get(
    "/graph/export",
    summary="Export investigation graph data as integrity-hashed JSON",
)
def export_graph(
    incident_id: UUID | None = Query(default=None),
    severity: str | None = Query(default=None),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    payload = _load_graph_payload(
        db,
        workspace_id=current_user.workspace_id,
        incident_id=incident_id,
        severity=severity,
        date_from=date_from,
        date_to=date_to,
        max_nodes=300,
    )
    filename = (
        f"vaultguard_graph_{str(incident_id)[:8]}.json"
        if incident_id
        else "vaultguard_graph_export.json"
    )
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
