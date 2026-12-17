"""Service layer executing pure-Python detections, persistence, and analyst triage."""

from datetime import UTC, datetime
from decimal import Decimal
from hashlib import sha256
from uuid import UUID, uuid4

from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session, joinedload

from pathlib import Path

from app.core.config import get_settings
from app.core.exceptions import NotFoundError
from app.engine.detection.contracts import DetectionConfig, EventRecord
from app.engine.detection.registry import evaluate_all_rules, get_all_rules
from app.engine.ml.anomaly_detector import evaluate_isolation_forest
from app.engine.ml.baseline_trainer import load_or_train_model
from app.engine.ml.features import extract_entity_window_features
from app.models.entities import (
    Detection,
    DetectionDecision,
    DetectionEvent,
    DetectionRule,
    SecurityEvent,
    User,
)
from app.models.enums import EvidenceAction
from app.schemas.api_schemas import SecurityEventRead
from app.schemas.detection_schemas import (
    DetectionDetailRead,
    DetectionEvidenceEvent,
    DetectionRuleInfo,
    RunDetectionRequest,
    UpdateDetectionStatusRequest,
)
from app.services.audit_service import write_audit_log, write_evidence_record


def _sync_rule_catalog(db: Session) -> dict[str, DetectionRule]:
    """Ensure all 6 modular rules exist in detection_rules table for FK linking."""
    existing = {r.rule_code: r for r in db.scalars(select(DetectionRule)).all()}
    added = False
    for rule in get_all_rules():
        if rule.rule_id not in existing:
            row = DetectionRule(
                rule_code=rule.rule_id,
                name=rule.name,
                description=rule.description,
                source_types=[],
                mitre_tactic=rule.mitre_tactic,
                mitre_technique=rule.mitre_technique,
                default_severity=rule.default_severity,
                threshold_count=1,
                window_seconds=300,
                is_enabled=True,
                version=1,
            )
            db.add(row)
            existing[rule.rule_id] = row
            added = True
    if added:
        db.flush()
    return existing


def _build_config(payload: RunDetectionRequest) -> DetectionConfig:
    cfg = DetectionConfig()
    if payload.rule_ids:
        cfg.enabled_rule_ids = set(payload.rule_ids)
    if payload.thresholds:
        data = payload.thresholds.model_dump(exclude_none=True)
        for key, value in data.items():
            if key == "trusted_source_ips":
                cfg.trusted_source_ips = set(value)
            else:
                setattr(cfg, key, value)
    return cfg


def _to_event_record(ev: SecurityEvent) -> EventRecord:
    ts = ev.event_timestamp
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return EventRecord(
        db_id=str(ev.id),
        event_id=ev.event_id,
        timestamp=ts.astimezone(UTC),
        source_ip=str(ev.src_ip) if ev.src_ip else None,
        destination_ip=str(ev.dst_ip) if ev.dst_ip else None,
        destination_port=ev.dst_port,
        protocol=ev.protocol,
        username=ev.username,
        hostname=ev.host,
        event_type=ev.event_type,
        action=ev.action,
        status=ev.status,
        severity=ev.severity,
        process_name=ev.process_name,
        http_method=ev.http_method,
        http_path=ev.http_path,
        http_status=ev.http_status,
        raw_log=ev.raw_message,
        source_file=ev.source_file,
        attributes=ev.parsed_attributes or {},
    )


def list_detection_rule_infos() -> list[DetectionRuleInfo]:
    return [
        DetectionRuleInfo(
            rule_id=r.rule_id,
            name=r.name,
            description=r.description,
            mitre_tactic=r.mitre_tactic,
            mitre_technique=r.mitre_technique,
            default_severity=r.default_severity,  # type: ignore[arg-type]
        )
        for r in get_all_rules()
    ]


def run_detection_analysis(
    db: Session,
    *,
    payload: RunDetectionRequest,
    actor: User,
    request_id: str,
    ip_address: str | None = None,
) -> tuple[int, int, int, list[Detection]]:
    """Run all enabled pure-Python detection rules over stored workspace-scoped events."""
    settings = get_settings()
    stmt = select(SecurityEvent).where(SecurityEvent.workspace_id == actor.workspace_id)
    if payload.log_file_id:
        stmt = stmt.where(SecurityEvent.log_file_id == payload.log_file_id)
    if payload.date_from:
        stmt = stmt.where(SecurityEvent.event_timestamp >= payload.date_from)
    if payload.date_to:
        stmt = stmt.where(SecurityEvent.event_timestamp <= payload.date_to)

    orm_events = list(
        db.scalars(
            stmt.order_by(SecurityEvent.event_timestamp.asc()).limit(
                settings.max_analysis_events_per_run
            )
        ).all()
    )
    if not orm_events:
        return 0, 0, 0, []

    event_records = [_to_event_record(ev) for ev in orm_events]
    cfg = _build_config(payload)
    alerts = evaluate_all_rules(event_records, cfg)

    rules_map = _sync_rule_catalog(db)
    existing_keys = set(
        db.scalars(
            select(Detection.dedupe_key).where(
                Detection.workspace_id == actor.workspace_id,
                Detection.dedupe_key.in_([a.dedupe_key for a in alerts]),
            )
        ).all()
    ) if alerts else set()

    created: list[Detection] = []
    skipped = 0
    for alert in alerts:
        if alert.dedupe_key in existing_keys:
            skipped += 1
            continue
        det_code = f"VG-DET-{uuid4().hex[:12].upper()}"
        rule_row = rules_map.get(alert.rule_id)
        det = Detection(
            workspace_id=actor.workspace_id,
            detection_id=det_code,
            detection_source="deterministic",
            anomaly_score=None,
            rule_id=rule_row.id if rule_row else None,
            rule_code=alert.rule_id,
            rule_name=alert.rule_name,
            mitre_tactic=alert.mitre_tactic,
            mitre_technique=alert.mitre_technique,
            title=alert.title,
            explanation=alert.explanation,
            recommended_steps=alert.recommended_steps,
            detected_at=alert.timestamp,
            window_start=alert.window_start,
            window_end=alert.window_end,
            severity=alert.severity,
            confidence=Decimal(f"{alert.confidence:.3f}"),
            risk_score=Decimal(f"{alert.risk_score:.2f}"),
            risk_breakdown=alert.risk_breakdown,
            is_weak_indicator=alert.is_weak_indicator,
            correlation_usernames=alert.correlation_usernames,
            correlation_source_ips=alert.correlation_source_ips,
            correlation_hostnames=alert.correlation_hostnames,
            event_count=len(alert.evidence_event_ids),
            evidence_event_ids=alert.evidence_event_ids,
            dedupe_key=alert.dedupe_key,
        )
        db.add(det)
        db.flush()

        linked_ids: set[str] = set()
        for ev_db_id in alert.trigger_event_db_ids:
            if ev_db_id not in linked_ids:
                db.add(
                    DetectionEvent(
                        detection_id=det.id,
                        security_event_id=UUID(ev_db_id),
                        role="trigger",
                    )
                )
                linked_ids.add(ev_db_id)
        for ev_db_id in alert.supporting_event_db_ids:
            if ev_db_id not in linked_ids:
                db.add(
                    DetectionEvent(
                        detection_id=det.id,
                        security_event_id=UUID(ev_db_id),
                        role="supporting",
                    )
                )
                linked_ids.add(ev_db_id)

        integrity_digest = sha256(
            f"{det_code}:{alert.dedupe_key}:{','.join(alert.evidence_event_ids)}".encode("utf-8")
        ).hexdigest()
        write_evidence_record(
            db,
            action=EvidenceAction.ANALYZED,
            integrity_hash=integrity_digest,
            workspace_id=actor.workspace_id,
            log_file_id=payload.log_file_id,
            actor_id=actor.id,
            ip_address=ip_address,
            details={
                "detection_id": det_code,
                "rule_code": alert.rule_id,
                "severity": alert.severity,
                "confidence": alert.confidence,
                "risk_score": alert.risk_score,
            },
        )
        created.append(det)

    write_audit_log(
        db,
        action="DETECTION_RUN_EXECUTED",
        resource_type="detection_engine",
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        request_id=request_id,
        method="POST",
        path="/api/detections/run",
        status_code=200,
        ip_address=ip_address,
        details={
            "events_scanned": len(event_records),
            "new_detections": len(created),
            "skipped_duplicates": skipped,
        },
    )
    db.commit()
    for d in created:
        db.refresh(d)
    return len(event_records), len(created), skipped, created


def list_detections(
    db: Session,
    *,
    workspace_id: str = "default",
    page: int,
    page_size: int,
    severity: str | None = None,
    status: str | None = None,
    rule_code: str | None = None,
    detection_source: str | None = None,
    min_confidence: float | None = None,
    min_risk_score: float | None = None,
    search: str | None = None,
) -> tuple[list[Detection], int]:
    stmt = select(Detection).where(Detection.workspace_id == workspace_id)
    if severity:
        stmt = stmt.where(Detection.severity == severity)
    if status:
        stmt = stmt.where(Detection.status == status)
    if rule_code:
        stmt = stmt.where(Detection.rule_code == rule_code)
    if detection_source:
        stmt = stmt.where(Detection.detection_source == detection_source)
    if min_confidence is not None:
        stmt = stmt.where(Detection.confidence >= Decimal(str(min_confidence)))
    if min_risk_score is not None:
        stmt = stmt.where(Detection.risk_score >= Decimal(str(min_risk_score)))
    if search:
        esc = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{esc}%"
        stmt = stmt.where(
            or_(
                Detection.detection_id.ilike(pattern, escape="\\"),
                Detection.title.ilike(pattern, escape="\\"),
                Detection.explanation.ilike(pattern, escape="\\"),
                Detection.rule_code.ilike(pattern, escape="\\"),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    items = list(
        db.scalars(
            stmt.order_by(desc(Detection.risk_score), desc(Detection.detected_at))
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return items, total


def _resolve_detection(db: Session, identifier: str, *, workspace_id: str = "default") -> Detection:
    """Resolve a detection by UUID primary key or human-readable VG-DET-* code."""
    stmt = (
        select(Detection)
        .options(
            joinedload(Detection.event_links).joinedload(DetectionEvent.event),
            joinedload(Detection.decisions),
        )
        .where(Detection.workspace_id == workspace_id)
    )
    try:
        uid = UUID(identifier)
        stmt = stmt.where(Detection.id == uid)
    except ValueError:
        stmt = stmt.where(Detection.detection_id == identifier)

    det = db.scalar(stmt)
    if det is None:
        raise NotFoundError(f"Detection '{identifier}' not found.")
    return det


def get_detection_detail(
    db: Session, identifier: str, *, workspace_id: str = "default"
) -> DetectionDetailRead:
    det = _resolve_detection(db, identifier, workspace_id=workspace_id)
    detail = DetectionDetailRead.model_validate(det)
    detail.evidence_events = [
        DetectionEvidenceEvent(role=link.role, event=SecurityEventRead.from_orm_event(link.event))
        for link in det.event_links
    ]
    return detail


def update_detection_status(
    db: Session,
    *,
    identifier: str,
    payload: UpdateDetectionStatusRequest,
    actor: User,
    request_id: str,
    ip_address: str | None = None,
) -> DetectionDetailRead:
    """Record an analyst false-positive/triage decision with full audit history."""
    det = _resolve_detection(db, identifier, workspace_id=actor.workspace_id)
    prev_status = det.status
    det.status = payload.status.value
    det.analyst_note = payload.rationale.strip()
    det.triaged_by_id = actor.id
    det.triaged_at = datetime.now(UTC)

    decision = DetectionDecision(
        detection_id=det.id,
        analyst_id=actor.id,
        previous_status=prev_status,
        new_status=payload.status.value,
        rationale=payload.rationale.strip(),
    )
    db.add(decision)
    write_audit_log(
        db,
        action="DETECTION_STATUS_UPDATED",
        resource_type="detection",
        resource_id=det.detection_id,
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        request_id=request_id,
        method="PATCH",
        path=f"/api/detections/{identifier}/status",
        status_code=200,
        ip_address=ip_address,
        details={
            "previous_status": prev_status,
            "new_status": payload.status.value,
            "is_weak_indicator": det.is_weak_indicator,
        },
    )
    db.commit()
    return get_detection_detail(db, str(det.id), workspace_id=actor.workspace_id)


def get_ml_model_info() -> dict:
    settings = get_settings()
    _, meta = load_or_train_model(
        Path(settings.ml_model_dir),
        contamination=settings.ml_anomaly_contamination,
    )
    return {
        "model_version": meta["model_version"],
        "algorithm": meta["algorithm"],
        "training_policy": meta["training_policy"],
        "training_samples": meta["training_samples"],
        "contamination": meta["contamination"],
        "feature_names": meta["feature_names"],
        "trained_at": meta["trained_at"],
    }


def run_ml_anomaly_analysis(
    db: Session,
    *,
    actor: User,
    request_id: str,
    log_file_id: UUID | None = None,
    window_seconds: int = 900,
    anomaly_threshold: float = 0.52,
    ip_address: str | None = None,
) -> tuple[int, int, int, int, str, list[Detection]]:
    """Run Isolation Forest anomaly detection over workspace-scoped events.

    Emits distinct detection_source='ml_isolation_forest' findings and NEVER
    overwrites deterministic rule detections.
    """
    settings = get_settings()
    stmt = select(SecurityEvent).where(SecurityEvent.workspace_id == actor.workspace_id)
    if log_file_id:
        stmt = stmt.where(SecurityEvent.log_file_id == log_file_id)

    orm_events = list(
        db.scalars(
            stmt.order_by(SecurityEvent.event_timestamp.asc()).limit(
                settings.max_analysis_events_per_run
            )
        ).all()
    )
    if not orm_events:
        meta = get_ml_model_info()
        return 0, 0, 0, 0, str(meta["model_version"]), []

    event_records = [_to_event_record(ev) for ev in orm_events]
    windows_count = len(extract_entity_window_features(event_records, window_seconds=window_seconds))

    # Collect existing deterministic evidence_event_ids for transparent corroboration checks
    det_ev_ids: set[str] = set()
    existing_det_rows = list(
        db.scalars(
            select(Detection).where(
                Detection.workspace_id == actor.workspace_id,
                Detection.detection_source == "deterministic",
            )
        ).all()
    )
    for d in existing_det_rows:
        det_ev_ids.update(d.evidence_event_ids or [])

    candidates, meta = evaluate_isolation_forest(
        event_records,
        artifact_dir=Path(settings.ml_model_dir),
        contamination=settings.ml_anomaly_contamination,
        window_seconds=window_seconds,
        anomaly_threshold=anomaly_threshold,
        deterministic_event_ids=det_ev_ids,
    )

    existing_keys = (
        set(
            db.scalars(
                select(Detection.dedupe_key).where(
                    Detection.workspace_id == actor.workspace_id,
                    Detection.dedupe_key.in_([c.dedupe_key for c in candidates]),
                )
            ).all()
        )
        if candidates
        else set()
    )

    created: list[Detection] = []
    skipped = 0
    for cand in candidates:
        if cand.dedupe_key in existing_keys:
            skipped += 1
            continue
        det_code = f"VG-ML-{uuid4().hex[:12].upper()}"
        det = Detection(
            workspace_id=actor.workspace_id,
            detection_id=det_code,
            detection_source="ml_isolation_forest",
            anomaly_score=Decimal(f"{cand.anomaly_score:.4f}"),
            rule_id=None,
            rule_code=cand.rule_id,
            rule_name=cand.rule_name,
            mitre_tactic="Behavioural Anomaly",
            mitre_technique="ML-IF",
            title=cand.title,
            explanation=cand.explanation,
            recommended_steps=cand.recommended_steps,
            detected_at=cand.window_end,
            window_start=cand.window_start,
            window_end=cand.window_end,
            severity=cand.severity,
            confidence=Decimal(f"{cand.confidence:.3f}"),
            risk_score=Decimal(f"{cand.risk_score:.2f}"),
            risk_breakdown=cand.risk_breakdown,
            is_weak_indicator=True,
            correlation_usernames=cand.correlation_usernames,
            correlation_source_ips=cand.correlation_source_ips,
            correlation_hostnames=cand.correlation_hostnames,
            event_count=len(cand.evidence_event_ids),
            evidence_event_ids=cand.evidence_event_ids,
            dedupe_key=cand.dedupe_key,
        )
        db.add(det)
        db.flush()

        for ev_db_id in dict.fromkeys(cand.trigger_event_db_ids):
            db.add(
                DetectionEvent(
                    detection_id=det.id,
                    security_event_id=UUID(ev_db_id),
                    role="supporting",
                )
            )

        integrity_digest = sha256(
            f"{det_code}:{cand.dedupe_key}:{','.join(cand.evidence_event_ids)}".encode("utf-8")
        ).hexdigest()
        write_evidence_record(
            db,
            action=EvidenceAction.ANALYZED,
            integrity_hash=integrity_digest,
            workspace_id=actor.workspace_id,
            log_file_id=log_file_id,
            actor_id=actor.id,
            ip_address=ip_address,
            details={
                "detection_id": det_code,
                "detection_source": "ml_isolation_forest",
                "model_version": cand.model_version,
                "anomaly_score": cand.anomaly_score,
                "risk_score": cand.risk_score,
            },
        )
        created.append(det)

    write_audit_log(
        db,
        action="ML_ANOMALY_RUN_EXECUTED",
        resource_type="ml_engine",
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        request_id=request_id,
        method="POST",
        path="/api/ml/anomalies/run",
        status_code=200,
        ip_address=ip_address,
        details={
            "events_scanned": len(event_records),
            "windows_evaluated": windows_count,
            "new_anomalies": len(created),
            "skipped_duplicates": skipped,
            "model_version": meta["model_version"],
        },
    )
    db.commit()
    for d in created:
        db.refresh(d)
    return len(event_records), windows_count, len(created), skipped, str(meta["model_version"]), created
