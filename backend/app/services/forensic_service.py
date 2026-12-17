"""Query, dashboard aggregation, incident detail, and report services."""

import hashlib
import json
import math
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.core.exceptions import NotFoundError
from app.models.entities import (
    Detection,
    Incident,
    IncidentEvent,
    IngestionError,
    InvestigationReport,
    LogFile,
    SecurityEvent,
    User,
)
from app.models.enums import DetectionStatus, EvidenceAction, IncidentStatus, Severity
from app.schemas.api_schemas import (
    CreateReportRequest,
    DashboardStatsResponse,
    IncidentDetailRead,
    IncidentEventDetail,
    SecurityEventRead,
    SeverityBucket,
    SourceIpBucket,
)
from app.services.audit_service import write_audit_log, write_evidence_record


def paginate_meta(total: int, page: int, page_size: int) -> int:
    return max(1, math.ceil(total / page_size)) if total else 1


def get_dashboard_stats(db: Session) -> DashboardStatsResponse:
    """Compute live dashboard KPIs and breakdowns directly from database rows."""
    total_events = int(db.scalar(select(func.count(SecurityEvent.id))) or 0)
    total_logs = int(db.scalar(select(func.count(LogFile.id))) or 0)
    active_incidents = int(
        db.scalar(
            select(func.count(Incident.id)).where(Incident.status != IncidentStatus.RESOLVED.value)
        )
        or 0
    )
    critical_incidents = int(
        db.scalar(
            select(func.count(Incident.id)).where(
                Incident.severity == Severity.CRITICAL.value,
                Incident.status != IncidentStatus.RESOLVED.value,
            )
        )
        or 0
    )
    critical_detections = int(
        db.scalar(
            select(func.count(Detection.id)).where(
                Detection.severity == Severity.CRITICAL.value,
                Detection.status.notin_(
                    [
                        DetectionStatus.BENIGN.value,
                        DetectionStatus.FALSE_POSITIVE.value,
                        DetectionStatus.SUPPRESSED.value,
                    ]
                ),
            )
        )
        or 0
    )
    critical_alerts = critical_incidents + critical_detections

    high_risk_incidents = db.scalars(
        select(Incident).where(Incident.severity.in_([Severity.CRITICAL.value, Severity.HIGH.value]))
    ).all()
    entity_set: set[str] = set()
    for inc in high_risk_incidents:
        if inc.primary_src_ip:
            entity_set.add(str(inc.primary_src_ip))
        for h in inc.affected_hosts or []:
            entity_set.add(h)
        for u in inc.affected_users or []:
            entity_set.add(u)

    sev_rows = db.execute(
        select(SecurityEvent.severity, func.count(SecurityEvent.id)).group_by(SecurityEvent.severity)
    ).all()
    sev_counts = {str(r[0]): int(r[1]) for r in sev_rows}
    severity_distribution = [
        SeverityBucket(severity=s, count=sev_counts.get(s, 0))
        for s in ("critical", "high", "medium", "low")
    ]

    src_rows = db.execute(
        select(SecurityEvent.source_type, func.count(SecurityEvent.id)).group_by(
            SecurityEvent.source_type
        )
    ).all()
    source_type_distribution = {str(r[0]): int(r[1]) for r in src_rows}

    top_ip_rows = db.execute(
        select(SecurityEvent.src_ip, func.count(SecurityEvent.id).label("cnt"))
        .where(SecurityEvent.src_ip.is_not(None))
        .group_by(SecurityEvent.src_ip)
        .order_by(desc("cnt"))
        .limit(8)
    ).all()
    top_source_ips = [
        SourceIpBucket(src_ip=str(row[0]), count=int(row[1])) for row in top_ip_rows
    ]

    recent_events = db.scalars(
        select(SecurityEvent).order_by(desc(SecurityEvent.event_timestamp)).limit(10)
    ).all()

    return DashboardStatsResponse(
        total_events_analyzed=total_events,
        total_log_files=total_logs,
        active_incidents=active_incidents,
        critical_alerts=critical_alerts,
        high_risk_entities=len(entity_set),
        severity_distribution=severity_distribution,
        source_type_distribution=source_type_distribution,
        top_source_ips=top_source_ips,
        recent_events=[SecurityEventRead.from_orm_event(ev) for ev in recent_events],
    )


def list_log_files(
    db: Session,
    *,
    page: int,
    page_size: int,
    source_type: str | None = None,
    status: str | None = None,
    search: str | None = None,
) -> tuple[list[LogFile], int]:
    stmt = select(LogFile)
    if source_type:
        stmt = stmt.where(LogFile.source_type == source_type)
    if status:
        stmt = stmt.where(LogFile.status == status)
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                LogFile.original_filename.ilike(pattern),
                LogFile.sha256_hash.ilike(pattern),
                LogFile.format_detected.ilike(pattern),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    items = list(
        db.scalars(
            stmt.order_by(desc(LogFile.uploaded_at)).offset((page - 1) * page_size).limit(page_size)
        ).all()
    )
    return items, total


def get_log_file_by_id(db: Session, log_file_id: UUID) -> LogFile:
    log_file = db.get(LogFile, log_file_id)
    if log_file is None:
        raise NotFoundError(f"Log file '{log_file_id}' not found.")
    return log_file


def list_ingestion_errors(
    db: Session,
    *,
    log_file_id: UUID,
    page: int,
    page_size: int,
) -> tuple[list[IngestionError], int]:
    get_log_file_by_id(db, log_file_id)
    stmt = select(IngestionError).where(IngestionError.log_file_id == log_file_id)
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    items = list(
        db.scalars(
            stmt.order_by(IngestionError.record_number.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return items, total


def list_security_events(
    db: Session,
    *,
    page: int,
    page_size: int,
    log_file_id: UUID | None = None,
    source_type: str | None = None,
    event_type: str | None = None,
    severity: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    username: str | None = None,
    host: str | None = None,
    status: str | None = None,
    outcome: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    search: str | None = None,
) -> tuple[list[SecurityEvent], int]:
    stmt = select(SecurityEvent)
    if log_file_id:
        stmt = stmt.where(SecurityEvent.log_file_id == log_file_id)
    if source_type:
        stmt = stmt.where(SecurityEvent.source_type == source_type)
    if event_type:
        stmt = stmt.where(SecurityEvent.event_type == event_type)
    if severity:
        stmt = stmt.where(SecurityEvent.severity == severity)
    if src_ip:
        stmt = stmt.where(SecurityEvent.src_ip == src_ip)
    if dst_ip:
        stmt = stmt.where(SecurityEvent.dst_ip == dst_ip)
    if username:
        stmt = stmt.where(SecurityEvent.username == username.lower())
    if host:
        stmt = stmt.where(SecurityEvent.host == host.lower())
    if status:
        stmt = stmt.where(SecurityEvent.status == status)
    if outcome:
        stmt = stmt.where(SecurityEvent.outcome == outcome)
    if date_from:
        stmt = stmt.where(SecurityEvent.event_timestamp >= date_from)
    if date_to:
        stmt = stmt.where(SecurityEvent.event_timestamp <= date_to)
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                SecurityEvent.raw_message.ilike(pattern),
                SecurityEvent.action.ilike(pattern),
                SecurityEvent.category.ilike(pattern),
                SecurityEvent.host.ilike(pattern),
                SecurityEvent.username.ilike(pattern),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    items = list(
        db.scalars(
            stmt.order_by(desc(SecurityEvent.event_timestamp))
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return items, total


def list_incidents(
    db: Session,
    *,
    page: int,
    page_size: int,
    severity: str | None = None,
    status: str | None = None,
    search: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
) -> tuple[list[Incident], int]:
    stmt = select(Incident)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if status:
        stmt = stmt.where(Incident.status == status)
    if date_from:
        stmt = stmt.where(Incident.first_seen_at >= date_from)
    if date_to:
        stmt = stmt.where(Incident.last_seen_at <= date_to)
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                Incident.incident_code.ilike(pattern),
                Incident.title.ilike(pattern),
                Incident.summary.ilike(pattern),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    items = list(
        db.scalars(
            stmt.order_by(desc(Incident.first_seen_at))
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return items, total


def get_incident_detail(db: Session, incident_id: UUID) -> IncidentDetailRead:
    incident = db.scalar(
        select(Incident)
        .options(
            joinedload(Incident.rule),
            joinedload(Incident.incident_events).joinedload(IncidentEvent.event),
            joinedload(Incident.evidence_records),
        )
        .where(Incident.id == incident_id)
    )
    if incident is None:
        raise NotFoundError(f"Incident '{incident_id}' not found.")

    linked = [
        IncidentEventDetail(
            id=link.id,
            role_in_incident=link.role_in_incident,
            sequence_order=link.sequence_order,
            event=SecurityEventRead.from_orm_event(link.event),
        )
        for link in incident.incident_events
    ]
    base = IncidentDetailRead.model_validate(incident)
    base.linked_events = linked
    return base


def list_reports(
    db: Session,
    *,
    page: int,
    page_size: int,
    incident_id: UUID | None = None,
    status: str | None = None,
    report_format: str | None = None,
) -> tuple[list[InvestigationReport], int]:
    stmt = select(InvestigationReport)
    if incident_id:
        stmt = stmt.where(InvestigationReport.incident_id == incident_id)
    if status:
        stmt = stmt.where(InvestigationReport.status == status)
    if report_format:
        stmt = stmt.where(InvestigationReport.report_format == report_format)
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    items = list(
        db.scalars(
            stmt.order_by(desc(InvestigationReport.created_at))
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return items, total


def create_report_snapshot(
    db: Session,
    *,
    payload: CreateReportRequest,
    actor: User,
    request_id: str,
    ip_address: str | None = None,
) -> InvestigationReport:
    """Create a real SHA-256 fingerprinted forensic report from persisted DB data."""
    incident: Incident | None = None
    linked_event_ids: list[str] = []
    if payload.incident_id is not None:
        incident = db.scalar(
            select(Incident)
            .options(joinedload(Incident.incident_events))
            .where(Incident.id == payload.incident_id)
        )
        if incident is None:
            raise NotFoundError(f"Incident '{payload.incident_id}' not found.")
        linked_event_ids = [str(ie.event_id) for ie in incident.incident_events]

    count = int(db.scalar(select(func.count(InvestigationReport.id))) or 0)
    code = f"RPT-VG-{datetime.now(UTC).year}-{count + 1:04d}"
    snapshot = {
        "report_code": code,
        "title": payload.title,
        "incident_code": incident.incident_code if incident else None,
        "severity": incident.severity if incident else None,
        "linked_event_count": len(linked_event_ids),
        "linked_event_ids": linked_event_ids,
        "generated_by": actor.username,
        "generated_at": datetime.now(UTC).isoformat(),
    }
    digest = hashlib.sha256(
        json.dumps(snapshot, sort_keys=True).encode("utf-8")
    ).hexdigest()

    report = InvestigationReport(
        report_code=code,
        incident_id=incident.id if incident else None,
        generated_by_id=actor.id,
        title=payload.title.strip(),
        report_format=payload.report_format.value,
        executive_summary=payload.executive_summary.strip(),
        content_snapshot=snapshot,
        sha256_hash=digest,
    )
    db.add(report)
    db.flush()

    write_evidence_record(
        db,
        action=EvidenceAction.REPORT_GENERATED,
        integrity_hash=digest,
        incident_id=incident.id if incident else None,
        actor_id=actor.id,
        ip_address=ip_address,
        details={"report_code": code, "format": payload.report_format.value},
    )
    write_audit_log(
        db,
        action="REPORT_CREATED",
        resource_type="investigation_report",
        resource_id=str(report.id),
        actor_id=actor.id,
        request_id=request_id,
        method="POST",
        path="/api/reports",
        status_code=201,
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(report)
    return report
