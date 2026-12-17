"""FastAPI routes for evidence-backed Attack Graph generation & export."""

import json
from datetime import datetime
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.dependencies import get_current_user
from app.core.exceptions import NotFoundError
from app.db.session import get_db
from app.engine.correlation.graph_builder import (
    GraphCorrelationInput,
    GraphEvidenceInput,
    build_attack_graph,
)
from app.models.entities import Incident, IncidentEvent, SecurityEvent, User
from app.services.detection_service import _to_event_record

router = APIRouter(tags=["Attack Graph"])


def _load_graph_payload(
    db: Session,
    *,
    workspace_id: str = "default",
    incident_id: UUID | None = None,
    severity: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    max_nodes: int = 120,
) -> dict[str, Any]:
    correlations: list[GraphCorrelationInput] = []
    evidence_inputs: list[GraphEvidenceInput] = []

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

        for link in inc.incident_events:
            ev = link.event
            if severity and ev.severity != severity:
                continue
            if date_from and ev.event_timestamp < date_from:
                continue
            if date_to and ev.event_timestamp > date_to:
                continue
            evidence_inputs.append(
                GraphEvidenceInput(
                    event=_to_event_record(ev),
                    line_number=ev.line_number,
                    evidence_reference=link.evidence_reference or f"{ev.source_file}:line {ev.line_number} ({ev.event_id})",
                    detection_rule=link.detection_rule_code,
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
        for ev in rows:
            evidence_inputs.append(
                GraphEvidenceInput(
                    event=_to_event_record(ev),
                    line_number=ev.line_number,
                    evidence_reference=f"{ev.source_file}:line {ev.line_number} ({ev.event_id})",
                )
            )

    graph = build_attack_graph(evidence_inputs, correlations=correlations, max_nodes=max_nodes)
    graph["filters_applied"] = {
        "incident_id": str(incident_id) if incident_id else None,
        "severity": severity,
        "date_from": date_from.isoformat() if date_from else None,
        "date_to": date_to.isoformat() if date_to else None,
        "max_nodes": max_nodes,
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
    )


@router.get(
    "/incidents/{incident_id}/graph",
    summary="Isolate evidence-backed attack graph for a single correlated incident",
)
def get_incident_graph(
    incident_id: UUID,
    severity: str | None = Query(default=None),
    max_nodes: int = Query(default=120, ge=10, le=300),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return _load_graph_payload(
        db,
        workspace_id=current_user.workspace_id,
        incident_id=incident_id,
        severity=severity,
        max_nodes=max_nodes,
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
