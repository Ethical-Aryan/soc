"""Append-only audit trail and forensic evidence record helpers."""

from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.models.entities import AuditLog, EvidenceRecord
from app.models.enums import AuditOutcome, EvidenceAction


def write_audit_log(
    db: Session,
    *,
    action: str,
    resource_type: str,
    request_id: str,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
    actor_id: UUID | None = None,
    workspace_id: str = "default",
    resource_id: str | None = None,
    method: str | None = None,
    path: str | None = None,
    status_code: int | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Persist an append-only security audit record."""
    entry = AuditLog(
        workspace_id=workspace_id,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome.value,
        request_id=request_id,
        method=method,
        path=path,
        status_code=status_code,
        ip_address=ip_address,
        user_agent=(user_agent or "")[:255] or None,
        details=details or {},
    )
    db.add(entry)
    return entry


def write_evidence_record(
    db: Session,
    *,
    action: EvidenceAction,
    integrity_hash: str,
    workspace_id: str = "default",
    log_file_id: UUID | None = None,
    incident_id: UUID | None = None,
    actor_id: UUID | None = None,
    ip_address: str | None = None,
    details: dict[str, Any] | None = None,
) -> EvidenceRecord:
    """Persist an append-only forensic chain-of-custody entry."""
    record = EvidenceRecord(
        workspace_id=workspace_id,
        log_file_id=log_file_id,
        incident_id=incident_id,
        actor_id=actor_id,
        action=action.value,
        integrity_hash=integrity_hash,
        ip_address=ip_address,
        details=details or {},
    )
    db.add(record)
    return record
