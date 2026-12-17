"""Service layer persisting deterministic attack reconstructions and timelines."""

from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import get_settings
from app.core.exceptions import NotFoundError
from app.engine.correlation.reconstructor import (
    CorrelationConfig,
    DetectionLinkInput,
    reconstruct_incidents,
)
from app.models.entities import (
    Detection,
    EventCorrelation,
    Incident,
    IncidentEvent,
    SecurityEvent,
    User,
)
from app.models.enums import DetectionStatus, EvidenceAction, IncidentStatus
from app.schemas.reconstruction_schemas import (
    CorrelationEdgeRead,
    IncidentTimelineResponse,
    ReconstructedIncidentBrief,
    RunReconstructionRequest,
    TimelineItemRead,
)
from app.services.audit_service import write_audit_log, write_evidence_record
from app.services.detection_service import _to_event_record


def run_attack_reconstruction(
    db: Session,
    *,
    payload: RunReconstructionRequest,
    actor: User,
    request_id: str,
    ip_address: str | None = None,
) -> tuple[int, int, int, int, list[ReconstructedIncidentBrief]]:
    """Correlate stored events and non-benign detections into workspace-scoped incidents."""
    settings = get_settings()
    ev_stmt = select(SecurityEvent).where(SecurityEvent.workspace_id == actor.workspace_id)
    if payload.date_from:
        ev_stmt = ev_stmt.where(SecurityEvent.event_timestamp >= payload.date_from)
    if payload.date_to:
        ev_stmt = ev_stmt.where(SecurityEvent.event_timestamp <= payload.date_to)
    orm_events = list(
        db.scalars(
            ev_stmt.order_by(SecurityEvent.event_timestamp.asc()).limit(
                settings.max_analysis_events_per_run
            )
        ).all()
    )
    if not orm_events:
        return 0, 0, 0, 0, []

    event_records = [_to_event_record(ev) for ev in orm_events]
    line_map = {str(ev.id): ev.line_number for ev in orm_events}

    active_dets = list(
        db.scalars(
            select(Detection)
            .options(joinedload(Detection.event_links))
            .where(
                Detection.workspace_id == actor.workspace_id,
                Detection.status.notin_(
                    [
                        DetectionStatus.BENIGN.value,
                        DetectionStatus.FALSE_POSITIVE.value,
                        DetectionStatus.SUPPRESSED.value,
                    ]
                ),
            )
        ).unique().all()
    )
    det_inputs = [
        DetectionLinkInput(
            detection_id=d.detection_id,
            rule_code=d.rule_code,
            rule_name=d.rule_name,
            mitre_tactic=d.mitre_tactic,
            mitre_technique=d.mitre_technique,
            severity=d.severity,
            confidence=float(d.confidence),
            is_weak_indicator=d.is_weak_indicator,
            status=d.status,
            event_db_ids=[str(link.security_event_id) for link in d.event_links],
        )
        for d in active_dets
    ]

    cfg = CorrelationConfig(
        correlation_window_seconds=payload.correlation_window_seconds,
        uncertainty_time_gap_seconds=payload.uncertainty_time_gap_seconds,
    )
    candidates = reconstruct_incidents(
        event_records, det_inputs, line_number_map=line_map, config=cfg
    )

    existing_fps = (
        set(
            db.scalars(
                select(Incident.reconstruction_fingerprint).where(
                    Incident.workspace_id == actor.workspace_id,
                    Incident.reconstruction_fingerprint.in_([c.fingerprint for c in candidates]),
                )
            ).all()
        )
        if candidates
        else set()
    )

    year = datetime.now(UTC).year
    created_briefs: list[ReconstructedIncidentBrief] = []
    skipped = 0

    for cand in candidates:
        if cand.fingerprint in existing_fps:
            skipped += 1
            continue
        code = f"INC-{year}-{uuid4().hex[:6].upper()}"
        inc = Incident(
            workspace_id=actor.workspace_id,
            incident_code=code,
            title=cand.title,
            summary=cand.summary,
            severity=cand.severity,
            status=IncidentStatus.OPEN.value,
            confidence_score=Decimal(f"{cand.confidence_score:.3f}"),
            mitre_tactics=sorted({m["tactic"] for m in cand.mitre_mappings}),
            mitre_mappings=cand.mitre_mappings,
            observed_stages=cand.observed_stages,
            primary_src_ip=cand.primary_src_ip,
            affected_hosts=cand.affected_hosts,
            affected_users=cand.affected_users,
            affected_resources=cand.affected_resources,
            missing_evidence=cand.missing_evidence,
            uncertain_links_count=cand.uncertain_links_count,
            epistemic_summary=cand.epistemic_summary,
            reconstruction_fingerprint=cand.fingerprint,
            first_seen_at=cand.first_seen_at,
            last_seen_at=cand.last_seen_at,
            dwell_time_seconds=cand.dwell_time_seconds,
            created_by_id=actor.id,
        )
        db.add(inc)
        db.flush()

        for item in cand.timeline:
            db.add(
                IncidentEvent(
                    incident_id=inc.id,
                    event_id=UUID(item.event_db_id),
                    role_in_incident=item.role_in_incident,
                    classification=item.classification,
                    attack_stage=item.attack_stage,
                    detection_rule_code=item.detection_rule_code,
                    mitre_technique=item.mitre_technique,
                    evidence_reference=item.evidence_reference[:255],
                    resource=(item.resource or "")[:512] or None,
                    notes=item.note,
                    sequence_order=item.sequence_order,
                )
            )

        for edge in cand.edges:
            db.add(
                EventCorrelation(
                    incident_id=inc.id,
                    source_event_id=UUID(edge.source_event_db_id),
                    target_event_id=UUID(edge.target_event_db_id),
                    correlation_type=edge.correlation_type,
                    shared_key=edge.shared_key[:255],
                    confidence=Decimal(f"{edge.confidence:.3f}"),
                    time_delta_seconds=edge.time_delta_seconds,
                    is_uncertain=edge.is_uncertain,
                    explanation=edge.explanation,
                )
            )

        digest = sha256(f"{code}:{cand.fingerprint}".encode("utf-8")).hexdigest()
        write_evidence_record(
            db,
            action=EvidenceAction.ANALYZED,
            integrity_hash=digest,
            workspace_id=actor.workspace_id,
            incident_id=inc.id,
            actor_id=actor.id,
            ip_address=ip_address,
            details={
                "incident_code": code,
                "observed_stages": cand.observed_stages,
                "event_count": len(cand.timeline),
                "correlation_count": len(cand.edges),
                "uncertain_links": cand.uncertain_links_count,
            },
        )
        created_briefs.append(
            ReconstructedIncidentBrief(
                id=inc.id,
                incident_code=code,
                title=inc.title,
                severity=inc.severity,  # type: ignore[arg-type]
                confidence_score=inc.confidence_score,
                observed_stages=cand.observed_stages,
                affected_users=cand.affected_users,
                affected_hosts=cand.affected_hosts,
                uncertain_links_count=cand.uncertain_links_count,
                event_count=len(cand.timeline),
                correlation_count=len(cand.edges),
            )
        )

    write_audit_log(
        db,
        action="RECONSTRUCTION_RUN",
        resource_type="attack_reconstruction",
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        request_id=request_id,
        method="POST",
        path="/api/reconstruction/run",
        status_code=200,
        ip_address=ip_address,
        details={
            "events_evaluated": len(event_records),
            "active_detections_used": len(det_inputs),
            "new_incidents": len(created_briefs),
            "skipped_duplicates": skipped,
        },
    )
    db.commit()
    return len(event_records), len(det_inputs), len(created_briefs), skipped, created_briefs


def get_incident_timeline(
    db: Session,
    incident_id: UUID,
    *,
    workspace_id: str = "default",
    event_type: str | None = None,
    severity: str | None = None,
    classification: str | None = None,
    stage: str | None = None,
) -> IncidentTimelineResponse:
    """Return filtered chronological incident timeline plus persisted correlation edges."""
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

    adjacency: dict[UUID, set[UUID]] = {}
    for edge in inc.correlations:
        adjacency.setdefault(edge.source_event_id, set()).add(edge.target_event_id)
        adjacency.setdefault(edge.target_event_id, set()).add(edge.source_event_id)

    items: list[TimelineItemRead] = []
    for link in inc.incident_events:
        ev = link.event
        if event_type and ev.event_type != event_type:
            continue
        if severity and ev.severity != severity:
            continue
        if classification and link.classification != classification:
            continue
        if stage and link.attack_stage != stage:
            continue
        items.append(
            TimelineItemRead(
                id=link.id,
                security_event_id=ev.id,
                event_id=ev.event_id,
                sequence_order=link.sequence_order,
                timestamp=ev.event_timestamp,
                event_type=ev.event_type,
                source_ip=str(ev.src_ip) if ev.src_ip else None,
                destination_ip=str(ev.dst_ip) if ev.dst_ip else None,
                username=ev.username,
                hostname=ev.host,
                resource=link.resource,
                detection_rule=link.detection_rule_code,
                mitre_technique=link.mitre_technique,
                severity=ev.severity,  # type: ignore[arg-type]
                status=ev.status,
                evidence_reference=link.evidence_reference or f"{ev.source_file} ({ev.event_id})",
                raw_log=ev.raw_message,
                classification=link.classification,
                attack_stage=link.attack_stage,
                role_in_incident=link.role_in_incident,
                note=link.notes,
                missing_fields=ev.missing_fields or [],
                related_event_ids=sorted(adjacency.get(ev.id, set()), key=str),
            )
        )

    corr_reads = [CorrelationEdgeRead.model_validate(c) for c in inc.correlations]
    return IncidentTimelineResponse(
        incident_id=inc.id,
        incident_code=inc.incident_code,
        title=inc.title,
        summary=inc.summary,
        severity=inc.severity,  # type: ignore[arg-type]
        confidence_score=inc.confidence_score,
        first_seen_at=inc.first_seen_at,
        last_seen_at=inc.last_seen_at,
        dwell_time_seconds=inc.dwell_time_seconds,
        observed_stages=inc.observed_stages or [],
        mitre_mappings=inc.mitre_mappings or [],
        affected_users=inc.affected_users or [],
        affected_hosts=inc.affected_hosts or [],
        affected_resources=inc.affected_resources or [],
        missing_evidence=inc.missing_evidence or [],
        uncertain_links_count=inc.uncertain_links_count,
        epistemic_summary=inc.epistemic_summary or {},
        items=items,
        correlations=corr_reads,
    )


def get_incident_correlations(
    db: Session, incident_id: UUID, *, workspace_id: str = "default"
) -> list[CorrelationEdgeRead]:
    inc = db.scalar(
        select(Incident)
        .options(joinedload(Incident.correlations))
        .where(Incident.id == incident_id, Incident.workspace_id == workspace_id)
    )
    if inc is None:
        raise NotFoundError(f"Incident '{incident_id}' not found.")
    return [CorrelationEdgeRead.model_validate(c) for c in inc.correlations]
