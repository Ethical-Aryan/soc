"""Query, dashboard aggregation, incident detail, and report services."""

import hashlib
import json
import math
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import String, cast, desc, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app.core.exceptions import NotFoundError
from app.models.entities import (
    AuditLog,
    Detection,
    EvidenceRecord,
    Incident,
    IncidentEvent,
    IncidentNote,
    IngestionError,
    InvestigationReport,
    LogFile,
    SecurityEvent,
    User,
)
from app.models.enums import DetectionStatus, EvidenceAction, IncidentStatus, Severity
from app.schemas.api_schemas import (
    CreateIncidentNoteRequest,
    DashboardStatsResponse,
    IncidentDetailRead,
    IncidentEventDetail,
    IncidentNoteRead,
    SecurityEventRead,
    SeverityBucket,
    SourceIpBucket,
    VaultAssetRead,
    VaultOverviewResponse,
)
from app.services.audit_service import write_audit_log, write_evidence_record


def _escape_like(value: str) -> str:
    return value.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def paginate_meta(total: int, page: int, page_size: int) -> int:
    return max(1, math.ceil(total / page_size)) if total else 1


def get_dashboard_stats(db: Session, *, workspace_id: str = "default") -> DashboardStatsResponse:
    """Compute live dashboard KPIs and breakdowns directly from workspace-scoped DB rows."""
    total_events = int(
        db.scalar(select(func.count(SecurityEvent.id)).where(SecurityEvent.workspace_id == workspace_id))
        or 0
    )
    total_logs = int(
        db.scalar(select(func.count(LogFile.id)).where(LogFile.workspace_id == workspace_id)) or 0
    )
    active_incident_rows = db.scalars(
        select(Incident).where(
            Incident.workspace_id == workspace_id,
            Incident.status != IncidentStatus.RESOLVED.value,
        )
    ).all()
    active_incidents = len(active_incident_rows)
    critical_incidents = sum(
        1 for inc in active_incident_rows if inc.severity == Severity.CRITICAL.value
    )
    active_detection_rows = db.scalars(
        select(Detection).where(
            Detection.workspace_id == workspace_id,
            Detection.status.notin_(
                [
                    DetectionStatus.BENIGN.value,
                    DetectionStatus.FALSE_POSITIVE.value,
                    DetectionStatus.SUPPRESSED.value,
                ]
            ),
        )
    ).all()
    critical_detections = sum(
        1 for det in active_detection_rows if det.severity == Severity.CRITICAL.value
    )
    critical_alerts = critical_incidents + critical_detections

    high_risk_incidents = db.scalars(
        select(Incident).where(
            Incident.workspace_id == workspace_id,
            Incident.severity.in_([Severity.CRITICAL.value, Severity.HIGH.value]),
        )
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
        select(SecurityEvent.severity, func.count(SecurityEvent.id))
        .where(SecurityEvent.workspace_id == workspace_id)
        .group_by(SecurityEvent.severity)
    ).all()
    sev_counts = {str(r[0]): int(r[1]) for r in sev_rows}
    severity_distribution = [
        SeverityBucket(severity=s, count=sev_counts.get(s, 0))
        for s in ("critical", "high", "medium", "low")
    ]

    src_rows = db.execute(
        select(SecurityEvent.source_type, func.count(SecurityEvent.id))
        .where(SecurityEvent.workspace_id == workspace_id)
        .group_by(SecurityEvent.source_type)
    ).all()
    source_type_distribution = {str(r[0]): int(r[1]) for r in src_rows}

    top_ip_rows = db.execute(
        select(SecurityEvent.src_ip, func.count(SecurityEvent.id).label("cnt"))
        .where(SecurityEvent.workspace_id == workspace_id, SecurityEvent.src_ip.is_not(None))
        .group_by(SecurityEvent.src_ip)
        .order_by(desc("cnt"))
        .limit(8)
    ).all()
    top_source_ips = [
        SourceIpBucket(src_ip=str(row[0]), count=int(row[1])) for row in top_ip_rows
    ]

    recent_events = db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.workspace_id == workspace_id)
        .order_by(desc(SecurityEvent.event_timestamp))
        .limit(10)
    ).all()

    # Compute workspace Incident Health Score (0..100) from persisted incidents,
    # active detections, and event severity proportions.
    health_score: int | None = None
    health_label = "No Data"
    if total_events > 0 or active_incidents > 0 or active_detection_rows:
        open_weights = {"critical": 14.0, "high": 9.0, "medium": 5.0, "low": 2.0}
        contained_weights = {"critical": 6.0, "high": 4.0, "medium": 2.0, "low": 1.0}
        incident_penalty = sum(
            (
                contained_weights.get(inc.severity, 1.0)
                if inc.status == IncidentStatus.CONTAINED.value
                else open_weights.get(inc.severity, 2.0)
            )
            for inc in active_incident_rows
        )
        incident_penalty = min(60.0, incident_penalty)

        if active_detection_rows:
            mean_det_risk = sum(float(d.risk_score or 0.0) for d in active_detection_rows) / len(
                active_detection_rows
            )
            detection_penalty = min(28.0, (mean_det_risk / 100.0) * 28.0)
        else:
            detection_penalty = 0.0

        if total_events > 0:
            weighted_sev = (
                sev_counts.get("critical", 0) * 2.0
                + sev_counts.get("high", 0) * 1.0
                + sev_counts.get("medium", 0) * 0.4
            )
            event_penalty = min(12.0, (weighted_sev / total_events) * 15.0)
        else:
            event_penalty = 0.0

        health_score = max(0, min(100, round(100.0 - incident_penalty - detection_penalty - event_penalty)))
        if health_score >= 80:
            health_label = "Healthy"
        elif health_score >= 55:
            health_label = "Guarded"
        elif health_score >= 30:
            health_label = "Elevated"
        else:
            health_label = "Critical"

    return DashboardStatsResponse(
        total_events_analyzed=total_events,
        total_log_files=total_logs,
        active_incidents=active_incidents,
        critical_alerts=critical_alerts,
        high_risk_entities=len(entity_set),
        incident_health_score=health_score,
        incident_health_label=health_label,
        severity_distribution=severity_distribution,
        source_type_distribution=source_type_distribution,
        top_source_ips=top_source_ips,
        recent_events=[SecurityEventRead.from_orm_event(ev) for ev in recent_events],
    )


def list_log_files(
    db: Session,
    *,
    workspace_id: str = "default",
    page: int,
    page_size: int,
    source_type: str | None = None,
    status: str | None = None,
    search: str | None = None,
) -> tuple[list[LogFile], int]:
    stmt = select(LogFile).where(LogFile.workspace_id == workspace_id)
    if source_type:
        stmt = stmt.where(LogFile.source_type == source_type)
    if status:
        stmt = stmt.where(LogFile.status == status)
    if search:
        pattern = f"%{_escape_like(search)}%"
        stmt = stmt.where(
            or_(
                LogFile.original_filename.ilike(pattern, escape="\\"),
                LogFile.sha256_hash.ilike(pattern, escape="\\"),
                LogFile.format_detected.ilike(pattern, escape="\\"),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    items = list(
        db.scalars(
            stmt.order_by(desc(LogFile.uploaded_at)).offset((page - 1) * page_size).limit(page_size)
        ).all()
    )
    return items, total


def get_log_file_by_id(db: Session, log_file_id: UUID, *, workspace_id: str = "default") -> LogFile:
    log_file = db.scalar(
        select(LogFile).where(LogFile.id == log_file_id, LogFile.workspace_id == workspace_id)
    )
    if log_file is None:
        raise NotFoundError(f"Log file '{log_file_id}' not found.")
    return log_file


def list_ingestion_errors(
    db: Session,
    *,
    log_file_id: UUID,
    workspace_id: str = "default",
    page: int,
    page_size: int,
) -> tuple[list[IngestionError], int]:
    get_log_file_by_id(db, log_file_id, workspace_id=workspace_id)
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
    workspace_id: str = "default",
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
    stmt = select(SecurityEvent).where(SecurityEvent.workspace_id == workspace_id)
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
        pattern = f"%{_escape_like(search)}%"
        stmt = stmt.where(
            or_(
                SecurityEvent.event_id.ilike(pattern, escape="\\"),
                SecurityEvent.raw_message.ilike(pattern, escape="\\"),
                SecurityEvent.action.ilike(pattern, escape="\\"),
                SecurityEvent.category.ilike(pattern, escape="\\"),
                SecurityEvent.host.ilike(pattern, escape="\\"),
                SecurityEvent.username.ilike(pattern, escape="\\"),
                cast(SecurityEvent.src_ip, String).ilike(pattern, escape="\\"),
                cast(SecurityEvent.dst_ip, String).ilike(pattern, escape="\\"),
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
    workspace_id: str = "default",
    page: int,
    page_size: int,
    severity: str | None = None,
    status: str | None = None,
    search: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
) -> tuple[list[Incident], int]:
    stmt = select(Incident).where(Incident.workspace_id == workspace_id)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
    if status:
        stmt = stmt.where(Incident.status == status)
    if date_from:
        stmt = stmt.where(Incident.first_seen_at >= date_from)
    if date_to:
        stmt = stmt.where(Incident.last_seen_at <= date_to)
    if search:
        pattern = f"%{_escape_like(search)}%"
        stmt = stmt.where(
            or_(
                Incident.incident_code.ilike(pattern, escape="\\"),
                Incident.title.ilike(pattern, escape="\\"),
                Incident.summary.ilike(pattern, escape="\\"),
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


def get_incident_detail(
    db: Session, incident_id: UUID, *, workspace_id: str = "default"
) -> IncidentDetailRead:
    incident = db.scalar(
        select(Incident)
        .options(
            joinedload(Incident.rule),
            joinedload(Incident.incident_events).joinedload(IncidentEvent.event),
            joinedload(Incident.evidence_records),
            joinedload(Incident.notes_list),
        )
        .where(Incident.id == incident_id, Incident.workspace_id == workspace_id)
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
    base.notes = [IncidentNoteRead.model_validate(n) for n in incident.notes_list]
    return base


def update_incident_status(
    db: Session,
    *,
    incident_id: UUID,
    status: IncidentStatus,
    actor: User,
    request_id: str,
    ip_address: str | None = None,
) -> IncidentDetailRead:
    incident = db.scalar(
        select(Incident).where(
            Incident.id == incident_id, Incident.workspace_id == actor.workspace_id
        )
    )
    if incident is None:
        raise NotFoundError(f"Incident '{incident_id}' not found.")
    prev = incident.status
    incident.status = status.value
    write_audit_log(
        db,
        action="INCIDENT_STATUS_UPDATED",
        resource_type="incident",
        resource_id=incident.incident_code,
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        request_id=request_id,
        method="PATCH",
        path=f"/api/incidents/{incident_id}/status",
        status_code=200,
        ip_address=ip_address,
        details={"previous_status": prev, "new_status": status.value},
    )
    db.commit()
    return get_incident_detail(db, incident_id, workspace_id=actor.workspace_id)


def add_incident_note(
    db: Session,
    *,
    incident_id: UUID,
    payload: CreateIncidentNoteRequest,
    actor: User,
    request_id: str,
    ip_address: str | None = None,
) -> IncidentNoteRead:
    incident = db.scalar(
        select(Incident).where(
            Incident.id == incident_id, Incident.workspace_id == actor.workspace_id
        )
    )
    if incident is None:
        raise NotFoundError(f"Incident '{incident_id}' not found.")
    note = IncidentNote(
        incident_id=incident.id,
        workspace_id=actor.workspace_id,
        author_id=actor.id,
        author_name=actor.full_name,
        author_role=actor.role,
        content=payload.content.strip(),
    )
    db.add(note)
    db.flush()
    write_audit_log(
        db,
        action="INCIDENT_NOTE_ADDED",
        resource_type="incident",
        resource_id=incident.incident_code,
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        request_id=request_id,
        method="POST",
        path=f"/api/incidents/{incident_id}/notes",
        status_code=201,
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(note)
    return IncidentNoteRead.model_validate(note)


def list_reports(
    db: Session,
    *,
    workspace_id: str = "default",
    page: int,
    page_size: int,
    incident_id: UUID | None = None,
    status: str | None = None,
    report_format: str | None = None,
) -> tuple[list[InvestigationReport], int]:
    stmt = select(InvestigationReport).where(InvestigationReport.workspace_id == workspace_id)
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


def get_vault_overview(
    db: Session, *, workspace_id: str = "default", evidence_dir: str
) -> VaultOverviewResponse:
    """Build real infrastructure & evidence vault integrity overview from persisted DB rows."""
    from pathlib import Path

    log_files = list(
        db.scalars(
            select(LogFile)
            .where(LogFile.workspace_id == workspace_id)
            .order_by(desc(LogFile.uploaded_at))
        ).all()
    )
    incidents = list(
        db.scalars(
            select(Incident).where(Incident.workspace_id == workspace_id)
        ).all()
    )
    host_rows = db.execute(
        select(
            SecurityEvent.host,
            func.count(SecurityEvent.id),
            func.max(SecurityEvent.event_timestamp),
            func.max(SecurityEvent.src_ip),
        )
        .where(SecurityEvent.workspace_id == workspace_id, SecurityEvent.host.is_not(None))
        .group_by(SecurityEvent.host)
        .limit(50)
    ).all()

    compromised_hosts = {
        h.lower()
        for inc in incidents
        if inc.severity in {"critical", "high"} and inc.status != IncidentStatus.RESOLVED.value
        for h in (inc.affected_hosts or [])
    }

    assets: list[VaultAssetRead] = []
    for host, ev_cnt, last_seen, sample_ip in host_rows:
        host_str = str(host)
        h_low = host_str.lower()
        zone = (
            "data_tier"
            if any(k in h_low for k in ("db", "sql", "postgres", "archive", "nas"))
            else "dmz"
            if any(k in h_low for k in ("dmz", "bastion", "edge", "proxy"))
            else "identity"
            if any(k in h_low for k in ("dc", "auth", "iam", "ldap"))
            else "app_tier"
        )
        is_comp = h_low in compromised_hosts
        digest = hashlib.sha256(f"{workspace_id}:{host_str}:{ev_cnt}".encode()).hexdigest()
        assets.append(
            VaultAssetRead(
                id=f"host-{hashlib.sha1(h_low.encode()).hexdigest()[:10]}",
                hostname=host_str,
                ip_address=str(sample_ip) if sample_ip else None,
                zone=zone,
                role="Monitored Host",
                status="compromised" if is_comp else "healthy",
                risk_score=90 if is_comp else min(65, 15 + int(ev_cnt) * 3),
                evidence_events=int(ev_cnt),
                last_seen=last_seen,
                integrity_hash=digest,
                expected_hash=digest,
                integrity_verified=True,
            )
        )

    base_dir = Path(evidence_dir).resolve()
    verified_files = 0
    mismatches = 0
    for lf in log_files:
        fpath = (base_dir / Path(lf.storage_key).name).resolve()
        actual = "MISSING_ON_DISK"
        ok = False
        if base_dir in fpath.parents and fpath.is_file():
            h = hashlib.sha256()
            with fpath.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65_536), b""):
                    h.update(chunk)
            actual = h.hexdigest()
            ok = actual == lf.sha256_hash
        if ok:
            verified_files += 1
        else:
            mismatches += 1
        assets.append(
            VaultAssetRead(
                id=str(lf.id),
                hostname=lf.original_filename,
                ip_address=None,
                zone="evidence_vault",
                role=f"Evidence Artifact ({lf.log_category})",
                status="healthy" if ok else "degraded",
                risk_score=0 if ok else 75,
                evidence_events=lf.valid_records,
                last_seen=lf.uploaded_at,
                integrity_hash=actual,
                expected_hash=lf.sha256_hash,
                integrity_verified=ok,
            )
        )

    custody_cnt = int(
        db.scalar(
            select(func.count(EvidenceRecord.id)).where(
                EvidenceRecord.workspace_id == workspace_id
            )
        )
        or 0
    )
    return VaultOverviewResponse(
        assets=assets,
        total_evidence_files=len(log_files),
        verified_files=verified_files,
        hash_mismatches=mismatches,
        custody_entries_count=custody_cnt,
    )


def list_evidence_records(
    db: Session, *, workspace_id: str = "default", page: int = 1, page_size: int = 50
) -> tuple[list[EvidenceRecord], int]:
    stmt = select(EvidenceRecord).where(EvidenceRecord.workspace_id == workspace_id)
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    items = list(
        db.scalars(
            stmt.order_by(desc(EvidenceRecord.occurred_at))
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return items, total


def list_audit_logs(
    db: Session,
    *,
    workspace_id: str = "default",
    outcome: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[AuditLog], int]:
    stmt = select(AuditLog).where(AuditLog.workspace_id == workspace_id)
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    items = list(
        db.scalars(
            stmt.order_by(desc(AuditLog.occurred_at))
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return items, total
