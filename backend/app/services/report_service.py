"""Forensic report assembly, PDF persistence, evidence access auditing, and finalization."""

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.core.config import Settings
from app.core.exceptions import AuthorizationError, NotFoundError
from app.engine.reporting.pdf_generator import HASH_LIMITATION_NOTICE, render_forensic_pdf
from app.models.entities import (
    Detection,
    DetectionEvent,
    Incident,
    IncidentEvent,
    InvestigationReport,
    LogFile,
    SecurityEvent,
    User,
)
from app.models.enums import EvidenceAction, ReportStatus
from app.schemas.api_schemas import CreateReportRequest
from app.services.audit_service import write_audit_log, write_evidence_record


def _collect_report_data(
    db: Session,
    *,
    payload: CreateReportRequest,
    actor: User,
    report_code: str,
) -> tuple[dict, Incident | None]:
    incident: Incident | None = None
    events: list[SecurityEvent] = []
    timeline_items: list[dict] = []
    ev_refs: list[str] = []
    log_file_ids: set[UUID] = set()
    analyst_obs: list[str] = []
    remediation_steps: list[str] = []
    limitations: list[str] = []

    if payload.incident_id is not None:
        incident = db.scalar(
            select(Incident)
            .options(
                joinedload(Incident.incident_events).joinedload(IncidentEvent.event),
            )
            .where(Incident.id == payload.incident_id, Incident.workspace_id == actor.workspace_id)
        )
        if incident is None:
            raise NotFoundError(f"Incident '{payload.incident_id}' not found.")

        for link in incident.incident_events:
            ev = link.event
            events.append(ev)
            log_file_ids.add(ev.log_file_id)
            ref = link.evidence_reference or f"{ev.source_file}:line {ev.line_number} ({ev.event_id})"
            ev_refs.append(ref)
            timeline_items.append(
                {
                    "event_id": ev.event_id,
                    "timestamp": ev.event_timestamp.isoformat(),
                    "action": ev.action,
                    "severity": ev.severity,
                    "username": ev.username,
                    "hostname": ev.host,
                    "attack_stage": link.attack_stage,
                    "classification": link.classification,
                    "evidence_reference": ref,
                }
            )
            if link.notes:
                analyst_obs.append(f"[{ev.event_id}] {link.notes}")

        limitations.extend(list(incident.missing_evidence or []))
        if incident.uncertain_links_count > 0:
            limitations.append(
                f"{incident.uncertain_links_count} correlation link(s) are marked uncertain and require manual corroboration."
            )
    else:
        events = list(
            db.scalars(
                select(SecurityEvent)
                .where(SecurityEvent.workspace_id == actor.workspace_id)
                .order_by(desc(SecurityEvent.event_timestamp))
                .limit(50)
            ).all()
        )
        for ev in events:
            log_file_ids.add(ev.log_file_id)
            ev_refs.append(f"{ev.source_file}:line {ev.line_number} ({ev.event_id})")
        limitations.append("Report is not scoped to a single correlated incident.")

    event_uuids = [e.id for e in events]
    if payload.incident_id is not None:
        if event_uuids:
            det_id_subq = (
                select(DetectionEvent.detection_id)
                .where(DetectionEvent.security_event_id.in_(event_uuids))
                .distinct()
            )
            all_dets = list(
                db.scalars(
                    select(Detection)
                    .options(joinedload(Detection.decisions))
                    .where(
                        Detection.workspace_id == actor.workspace_id,
                        Detection.id.in_(det_id_subq),
                    )
                    .order_by(desc(Detection.risk_score))
                ).unique().all()
            )
        else:
            all_dets = []
    else:
        all_dets = list(
            db.scalars(
                select(Detection)
                .options(joinedload(Detection.decisions))
                .where(Detection.workspace_id == actor.workspace_id)
                .order_by(desc(Detection.risk_score))
                .limit(50)
            ).unique().all()
        )
    matched_dets: list[dict] = []
    for det in all_dets:
        matched_dets.append(
            {
                "detection_id": det.detection_id,
                "rule_code": det.rule_code,
                "rule_name": det.rule_name,
                "severity": det.severity,
                "confidence": float(det.confidence),
                "status": det.status,
                "explanation": det.explanation,
            }
        )
        for step in det.recommended_steps or []:
            if step not in remediation_steps:
                remediation_steps.append(step)
        for dec in det.decisions:
            analyst_obs.append(
                f"Detection {det.rule_code} ({det.detection_id}): {dec.previous_status} -> {dec.new_status} ({dec.rationale})"
            )

    if not remediation_steps:
        remediation_steps = [
            "Validate raw evidence records against upstream system logs before containment.",
            "Enforce least-privilege credentials and MFA on all exposed administrative endpoints.",
        ]

    log_files: list[dict] = []
    if log_file_ids:
        for lf in db.scalars(select(LogFile).where(LogFile.id.in_(log_file_ids))).all():
            log_files.append(
                {
                    "id": str(lf.id),
                    "filename": lf.original_filename,
                    "log_category": lf.log_category,
                    "size_bytes": lf.size_bytes,
                    "sha256_hash": lf.sha256_hash,
                }
            )

    if not events:
        limitations.append("No security events were linked to this report scope at generation time.")

    data = {
        "report_code": report_code,
        "title": payload.title.strip(),
        "generated_at": datetime.now(UTC).isoformat(),
        "generated_by": f"{actor.full_name} ({actor.username})",
        "status": ReportStatus.DRAFT.value,
        "incident_id": str(incident.id) if incident else None,
        "incident_code": incident.incident_code if incident else None,
        "incident_summary": incident.summary if incident else None,
        "executive_summary": payload.executive_summary.strip()
        or (incident.summary if incident else "Summary compiled from stored VAULTGUARD evidence."),
        "severity": incident.severity if incident else None,
        "confidence": float(incident.confidence_score) if incident else None,
        "affected_users": list(incident.affected_users or []) if incident else sorted({e.username for e in events if e.username}),
        "affected_hosts": list(incident.affected_hosts or []) if incident else sorted({e.host for e in events if e.host}),
        "affected_resources": list(incident.affected_resources or []) if incident else [],
        "observed_stages": list(incident.observed_stages or []) if incident else [],
        "mitre_mappings": list(incident.mitre_mappings or []) if incident else [],
        "timeline": timeline_items,
        "detected_events": [
            {
                "event_id": e.event_id,
                "timestamp": e.event_timestamp.isoformat(),
                "event_type": e.event_type,
                "severity": e.severity,
                "raw_log": e.raw_message[:500],
            }
            for e in events[:50]
        ],
        "evidence_files": log_files,
        "evidence_references": ev_refs,
        "detections": matched_dets,
        "analyst_observations": analyst_obs,
        "remediation_steps": remediation_steps,
        "investigation_limitations": limitations,
        "integrity_limitation_notice": HASH_LIMITATION_NOTICE,
    }
    return data, incident


def generate_forensic_report(
    db: Session,
    *,
    payload: CreateReportRequest,
    actor: User,
    settings: Settings,
    request_id: str,
    ip_address: str | None = None,
) -> InvestigationReport:
    """Create a real SHA-256 hashed PDF report artifact and store metadata transaction-safely."""
    report_code = f"RPT-VG-{datetime.now(UTC).year}-{uuid4().hex[:6].upper()}"
    report_data, incident = _collect_report_data(
        db, payload=payload, actor=actor, report_code=report_code
    )

    # Always render a real PDF artifact stored safely under UUID filename
    pdf_bytes = render_forensic_pdf(report_data)
    pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
    report_data["report_sha256"] = pdf_sha256

    reports_dir = Path(settings.reports_storage_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    storage_key = f"{uuid4()}.pdf"
    target_file = reports_dir / storage_key

    report = InvestigationReport(
        workspace_id=actor.workspace_id,
        report_code=report_code,
        incident_id=incident.id if incident else None,
        generated_by_id=actor.id,
        title=payload.title.strip(),
        report_format=payload.report_format.value,
        executive_summary=report_data["executive_summary"],
        content_snapshot=report_data,
        storage_key=storage_key,
        sha256_hash=pdf_sha256,
    )
    db.add(report)
    db.flush()

    write_evidence_record(
        db,
        action=EvidenceAction.REPORT_GENERATED,
        integrity_hash=pdf_sha256,
        workspace_id=actor.workspace_id,
        incident_id=incident.id if incident else None,
        actor_id=actor.id,
        ip_address=ip_address,
        details={
            "report_code": report_code,
            "storage_key": storage_key,
            "pdf_size_bytes": len(pdf_bytes),
            "integrity_note": "SHA-256 detects post-generation tampering only.",
        },
    )
    write_audit_log(
        db,
        action="REPORT_GENERATED",
        resource_type="investigation_report",
        resource_id=report_code,
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        request_id=request_id,
        method="POST",
        path="/api/reports/generate",
        status_code=201,
        ip_address=ip_address,
    )
    target_file.write_bytes(pdf_bytes)
    try:
        db.commit()
    except Exception:
        target_file.unlink(missing_ok=True)
        raise
    db.refresh(report)
    return report


def get_report_or_404(
    db: Session, report_id: UUID, *, workspace_id: str = "default"
) -> InvestigationReport:
    report = db.scalar(
        select(InvestigationReport).where(
            InvestigationReport.id == report_id,
            InvestigationReport.workspace_id == workspace_id,
        )
    )
    if report is None:
        raise NotFoundError(f"Report '{report_id}' not found.")
    return report


def read_report_pdf_bytes(
    db: Session,
    *,
    report_id: UUID,
    actor: User,
    settings: Settings,
    request_id: str,
    ip_address: str | None = None,
) -> tuple[InvestigationReport, bytes]:
    """Safely load report PDF strictly inside REPORTS_STORAGE_DIR and audit access."""
    report = get_report_or_404(db, report_id, workspace_id=actor.workspace_id)
    if not report.storage_key:
        raise NotFoundError("No PDF artifact is stored for this report.")

    base_dir = Path(settings.reports_storage_dir).resolve()
    target_path = (base_dir / Path(report.storage_key).name).resolve()
    if base_dir not in target_path.parents:
        raise AuthorizationError("Report file path failed security containment check.")
    if not target_path.is_file():
        raise NotFoundError("Report PDF file is missing from storage.")

    pdf_bytes = target_path.read_bytes()
    actual_hash = hashlib.sha256(pdf_bytes).hexdigest()

    write_evidence_record(
        db,
        action=EvidenceAction.DOWNLOADED,
        integrity_hash=actual_hash,
        workspace_id=actor.workspace_id,
        incident_id=report.incident_id,
        actor_id=actor.id,
        ip_address=ip_address,
        details={
            "report_code": report.report_code,
            "hash_matches_baseline": actual_hash == report.sha256_hash,
        },
    )
    write_audit_log(
        db,
        action="REPORT_DOWNLOADED",
        resource_type="investigation_report",
        resource_id=report.report_code,
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        request_id=request_id,
        method="GET",
        path=f"/api/reports/{report_id}/download",
        status_code=200,
        ip_address=ip_address,
    )
    db.commit()
    return report, pdf_bytes


def finalize_forensic_report(
    db: Session,
    *,
    report_id: UUID,
    actor: User,
    request_id: str,
    ip_address: str | None = None,
) -> InvestigationReport:
    report = get_report_or_404(db, report_id, workspace_id=actor.workspace_id)
    report.status = ReportStatus.FINALIZED.value
    report.finalized_at = datetime.now(UTC)
    write_audit_log(
        db,
        action="REPORT_FINALIZED",
        resource_type="investigation_report",
        resource_id=report.report_code,
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        request_id=request_id,
        method="POST",
        path=f"/api/reports/{report_id}/finalize",
        status_code=200,
        ip_address=ip_address,
    )
    db.commit()
    db.refresh(report)
    return report
