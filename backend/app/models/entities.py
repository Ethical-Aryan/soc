"""SQLAlchemy 2.0 ORM models for VAULTGUARD."""

from datetime import datetime
from decimal import Decimal
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import INET_COMPAT, JSONB_COMPAT, Base, TimestampMixin, utc_now
from app.models.enums import (
    AuditOutcome,
    DetectionStatus,
    EventOutcome,
    EvidenceAction,
    IncidentEventRole,
    IncidentStatus,
    LogFileStatus,
    ReportFormat,
    ReportStatus,
    Severity,
    SourceType,
    UserRole,
)


def _str_enum(enum_cls: type, name: str) -> Enum:
    return Enum(
        enum_cls,
        name=name,
        values_callable=lambda e: [member.value for member in e],
        native_enum=False,
        validate_strings=True,
    )


class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(
        _str_enum(UserRole, "user_role"),
        default=UserRole.ANALYST.value,
        nullable=False,
    )
    workspace_id: Mapped[str] = mapped_column(String(64), default="default", index=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    log_files: Mapped[list["LogFile"]] = relationship(back_populates="uploaded_by")
    incidents_created: Mapped[list["Incident"]] = relationship(back_populates="created_by")
    reports_generated: Mapped[list["InvestigationReport"]] = relationship(
        back_populates="generated_by"
    )
    evidence_records: Mapped[list["EvidenceRecord"]] = relationship(back_populates="actor")
    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="actor")


class LogFile(Base):
    __tablename__ = "log_files"
    __table_args__ = (
        Index("ix_log_files_status_uploaded", "status", "uploaded_at"),
        UniqueConstraint("workspace_id", "sha256_hash", name="uq_log_files_ws_sha256"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[str] = mapped_column(String(64), default="default", index=True, nullable=False)
    uploaded_by_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    source_type: Mapped[str] = mapped_column(
        _str_enum(SourceType, "source_type"), default=SourceType.AUTO.value, nullable=False
    )
    log_category: Mapped[str] = mapped_column(String(32), default="auto", nullable=False)
    format_detected: Mapped[str] = mapped_column(String(128), default="unknown", nullable=False)
    mime_type: Mapped[str] = mapped_column(String(128), default="text/plain", nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    status: Mapped[str] = mapped_column(
        _str_enum(LogFileStatus, "log_file_status"),
        default=LogFileStatus.UPLOADED.value,
        nullable=False,
    )
    total_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    valid_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    invalid_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duplicate_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    csv_injection_warnings: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    parsed_event_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_line_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    time_range_start: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    time_range_end: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    uploaded_by: Mapped[User | None] = relationship(back_populates="log_files")
    events: Mapped[list["SecurityEvent"]] = relationship(
        back_populates="log_file", cascade="all, delete-orphan"
    )
    ingestion_errors: Mapped[list["IngestionError"]] = relationship(
        back_populates="log_file", cascade="all, delete-orphan"
    )
    evidence_records: Mapped[list["EvidenceRecord"]] = relationship(back_populates="log_file")


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_security_events_ts_sev", "event_timestamp", "severity"),
        Index("ix_security_events_src_ip_ts", "src_ip", "event_timestamp"),
        Index("ix_security_events_username_ts", "username", "event_timestamp"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[str] = mapped_column(String(64), default="default", index=True, nullable=False)
    event_id: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    log_file_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("log_files.id", ondelete="CASCADE"), nullable=False
    )
    line_number: Mapped[int] = mapped_column(Integer, nullable=False)
    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )
    source_type: Mapped[str] = mapped_column(
        _str_enum(SourceType, "event_source_type"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(48), default="linux_system", index=True, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(16), default="unknown", nullable=False, index=True)
    outcome: Mapped[str] = mapped_column(
        _str_enum(EventOutcome, "event_outcome"),
        default=EventOutcome.UNKNOWN.value,
        nullable=False,
    )
    severity: Mapped[str] = mapped_column(
        _str_enum(Severity, "event_severity"),
        default=Severity.LOW.value,
        nullable=False,
        index=True,
    )
    src_ip: Mapped[str | None] = mapped_column(INET_COMPAT, nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(INET_COMPAT, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    host: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    process_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    http_method: Mapped[str | None] = mapped_column(String(16), nullable=True)
    http_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    raw_message: Mapped[str] = mapped_column(Text, nullable=False)
    source_file: Mapped[str] = mapped_column(String(255), default="unknown", nullable=False)
    missing_fields: Mapped[list[str]] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    parsed_attributes: Mapped[dict[str, Any]] = mapped_column(
        JSONB_COMPAT, default=dict, nullable=False
    )
    event_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    log_file: Mapped[LogFile] = relationship(back_populates="events")
    incident_links: Mapped[list["IncidentEvent"]] = relationship(
        back_populates="event", cascade="all, delete-orphan"
    )


class IngestionError(Base):
    """Preserved record-level schema validation or parsing failure."""

    __tablename__ = "ingestion_errors"
    __table_args__ = (
        Index("ix_ingestion_errors_log_record", "log_file_id", "record_number"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    log_file_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("log_files.id", ondelete="CASCADE"), nullable=False
    )
    record_number: Mapped[int] = mapped_column(Integer, nullable=False)
    error_code: Mapped[str] = mapped_column(String(64), nullable=False)
    error_message: Mapped[str] = mapped_column(Text, nullable=False)
    raw_record: Mapped[str] = mapped_column(Text, nullable=False)
    missing_fields: Mapped[list[str]] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    log_file: Mapped[LogFile] = relationship(back_populates="ingestion_errors")


class DetectionRule(Base, TimestampMixin):
    __tablename__ = "detection_rules"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    rule_code: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    source_types: Mapped[list[str]] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    mitre_tactic: Mapped[str] = mapped_column(String(64), nullable=False)
    mitre_technique: Mapped[str] = mapped_column(String(32), nullable=False)
    default_severity: Mapped[str] = mapped_column(
        _str_enum(Severity, "rule_severity"), default=Severity.MEDIUM.value, nullable=False
    )
    threshold_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    window_seconds: Mapped[int] = mapped_column(Integer, default=900, nullable=False)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSONB_COMPAT, default=dict, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    incidents: Mapped[list["Incident"]] = relationship(back_populates="rule")
    detections: Mapped[list["Detection"]] = relationship(back_populates="rule")


class Detection(Base, TimestampMixin):
    """Explainable detection alert emitted by the pure-Python rule engine or ML anomaly detector."""

    __tablename__ = "detections"
    __table_args__ = (
        Index("ix_detections_status_severity", "status", "severity"),
        Index("ix_detections_risk_detected", "risk_score", "detected_at"),
        UniqueConstraint("workspace_id", "dedupe_key", name="uq_detections_ws_dedupe"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[str] = mapped_column(String(64), default="default", index=True, nullable=False)
    detection_id: Mapped[str] = mapped_column(String(40), unique=True, index=True, nullable=False)
    detection_source: Mapped[str] = mapped_column(
        String(32), default="deterministic", index=True, nullable=False
    )
    anomaly_score: Mapped[Decimal | None] = mapped_column(Numeric(6, 4), nullable=True)
    rule_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True
    )
    rule_code: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    rule_name: Mapped[str] = mapped_column(String(160), nullable=False)
    mitre_tactic: Mapped[str] = mapped_column(String(64), nullable=False)
    mitre_technique: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_steps: Mapped[list[str]] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    severity: Mapped[str] = mapped_column(
        _str_enum(Severity, "detection_severity"), nullable=False, index=True
    )
    confidence: Mapped[Decimal] = mapped_column(Numeric(4, 3), nullable=False)
    risk_score: Mapped[Decimal] = mapped_column(Numeric(5, 2), nullable=False)
    risk_breakdown: Mapped[dict[str, Any]] = mapped_column(
        JSONB_COMPAT, default=dict, nullable=False
    )
    status: Mapped[str] = mapped_column(
        _str_enum(DetectionStatus, "detection_status"),
        default=DetectionStatus.NEW.value,
        nullable=False,
        index=True,
    )
    is_weak_indicator: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    correlation_usernames: Mapped[list[str]] = mapped_column(
        JSONB_COMPAT, default=list, nullable=False
    )
    correlation_source_ips: Mapped[list[str]] = mapped_column(
        JSONB_COMPAT, default=list, nullable=False
    )
    correlation_hostnames: Mapped[list[str]] = mapped_column(
        JSONB_COMPAT, default=list, nullable=False
    )
    event_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    evidence_event_ids: Mapped[list[str]] = mapped_column(
        JSONB_COMPAT, default=list, nullable=False
    )
    dedupe_key: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    analyst_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    triaged_by_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    triaged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    rule: Mapped[DetectionRule | None] = relationship(back_populates="detections")
    triaged_by: Mapped[User | None] = relationship()
    event_links: Mapped[list["DetectionEvent"]] = relationship(
        back_populates="detection", cascade="all, delete-orphan"
    )
    decisions: Mapped[list["DetectionDecision"]] = relationship(
        back_populates="detection",
        cascade="all, delete-orphan",
        order_by="DetectionDecision.decided_at.desc()",
    )


class DetectionEvent(Base):
    """Exact evidence linkage between a detection alert and normalized security events."""

    __tablename__ = "detection_events"
    __table_args__ = (
        UniqueConstraint("detection_id", "security_event_id", name="uq_detection_event"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    detection_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("detections.id", ondelete="CASCADE"), nullable=False, index=True
    )
    security_event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("security_events.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role: Mapped[str] = mapped_column(String(24), default="supporting", nullable=False)

    detection: Mapped[Detection] = relationship(back_populates="event_links")
    event: Mapped[SecurityEvent] = relationship()


class DetectionDecision(Base):
    """Append-only analyst false-positive / triage decision audit history."""

    __tablename__ = "detection_decisions"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    detection_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("detections.id", ondelete="CASCADE"), nullable=False, index=True
    )
    analyst_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    previous_status: Mapped[str] = mapped_column(String(32), nullable=False)
    new_status: Mapped[str] = mapped_column(String(32), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    detection: Mapped[Detection] = relationship(back_populates="decisions")
    analyst: Mapped[User | None] = relationship()


class Incident(Base, TimestampMixin):
    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_status_severity", "status", "severity"),
        UniqueConstraint("workspace_id", "reconstruction_fingerprint", name="uq_incidents_ws_fingerprint"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[str] = mapped_column(String(64), default="default", index=True, nullable=False)
    incident_code: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(
        _str_enum(Severity, "incident_severity"),
        default=Severity.MEDIUM.value,
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(
        _str_enum(IncidentStatus, "incident_status"),
        default=IncidentStatus.OPEN.value,
        nullable=False,
        index=True,
    )
    confidence_score: Mapped[Decimal] = mapped_column(
        Numeric(4, 3), default=Decimal("0.500"), nullable=False
    )
    rule_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True
    )
    mitre_tactics: Mapped[list[str]] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    primary_src_ip: Mapped[str | None] = mapped_column(INET_COMPAT, nullable=True)
    affected_hosts: Mapped[list[str]] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    affected_users: Mapped[list[str]] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    affected_resources: Mapped[list[str]] = mapped_column(
        JSONB_COMPAT, default=list, nullable=False
    )
    observed_stages: Mapped[list[str]] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    mitre_mappings: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB_COMPAT, default=list, nullable=False
    )
    missing_evidence: Mapped[list[str]] = mapped_column(JSONB_COMPAT, default=list, nullable=False)
    uncertain_links_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    epistemic_summary: Mapped[dict[str, int]] = mapped_column(
        JSONB_COMPAT, default=dict, nullable=False
    )
    reconstruction_fingerprint: Mapped[str | None] = mapped_column(
        String(64), index=True, nullable=True
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True, nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    dwell_time_seconds: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_by_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    rule: Mapped[DetectionRule | None] = relationship(back_populates="incidents")
    created_by: Mapped[User | None] = relationship(back_populates="incidents_created")
    incident_events: Mapped[list["IncidentEvent"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentEvent.sequence_order",
    )
    correlations: Mapped[list["EventCorrelation"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    reports: Mapped[list["InvestigationReport"]] = relationship(back_populates="incident")
    evidence_records: Mapped[list["EvidenceRecord"]] = relationship(back_populates="incident")
    notes_list: Mapped[list["IncidentNote"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentNote.created_at.desc()",
    )


class IncidentNote(Base):
    """Persisted analyst investigation notes linked to a reconstructed incident."""

    __tablename__ = "incident_notes"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    workspace_id: Mapped[str] = mapped_column(String(64), default="default", index=True, nullable=False)
    author_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    author_name: Mapped[str] = mapped_column(String(128), nullable=False)
    author_role: Mapped[str] = mapped_column(String(32), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    incident: Mapped[Incident] = relationship(back_populates="notes_list")


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    __table_args__ = (
        UniqueConstraint("incident_id", "event_id", name="uq_incident_event"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("security_events.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role_in_incident: Mapped[str] = mapped_column(
        _str_enum(IncidentEventRole, "incident_event_role"),
        default=IncidentEventRole.SUPPORTING.value,
        nullable=False,
    )
    classification: Mapped[str] = mapped_column(
        String(32), default="confirmed_observation", nullable=False
    )
    attack_stage: Mapped[str | None] = mapped_column(String(48), nullable=True)
    detection_rule_code: Mapped[str | None] = mapped_column(String(48), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    evidence_reference: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    resource: Mapped[str | None] = mapped_column(String(512), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    sequence_order: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    incident: Mapped[Incident] = relationship(back_populates="incident_events")
    event: Mapped[SecurityEvent] = relationship(back_populates="incident_links")


class EventCorrelation(Base):
    """Persisted deterministic relationship edge between two correlated security events."""

    __tablename__ = "event_correlations"
    __table_args__ = (
        UniqueConstraint(
            "incident_id",
            "source_event_id",
            "target_event_id",
            "correlation_type",
            name="uq_event_correlation_edge",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False
    )
    target_event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False
    )
    correlation_type: Mapped[str] = mapped_column(String(32), nullable=False)
    shared_key: Mapped[str] = mapped_column(String(255), nullable=False)
    confidence: Mapped[Decimal] = mapped_column(Numeric(4, 3), nullable=False)
    time_delta_seconds: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_uncertain: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    incident: Mapped[Incident] = relationship(back_populates="correlations")
    source_event: Mapped[SecurityEvent] = relationship(foreign_keys=[source_event_id])
    target_event: Mapped[SecurityEvent] = relationship(foreign_keys=[target_event_id])


class InvestigationReport(Base):
    __tablename__ = "investigation_reports"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[str] = mapped_column(String(64), default="default", index=True, nullable=False)
    report_code: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    incident_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    generated_by_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    report_format: Mapped[str] = mapped_column(
        _str_enum(ReportFormat, "report_format"), default=ReportFormat.JSON.value, nullable=False
    )
    status: Mapped[str] = mapped_column(
        _str_enum(ReportStatus, "report_status"), default=ReportStatus.DRAFT.value, nullable=False
    )
    executive_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    content_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSONB_COMPAT, default=dict, nullable=False
    )
    storage_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    finalized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    incident: Mapped[Incident | None] = relationship(back_populates="reports")
    generated_by: Mapped[User | None] = relationship(back_populates="reports_generated")


class EvidenceRecord(Base):
    """Append-only chain-of-custody record linking actors, artifacts, and SHA-256 hashes."""

    __tablename__ = "evidence_records"
    __table_args__ = (
        Index("ix_evidence_records_occurred_at", "occurred_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[str] = mapped_column(String(64), default="default", index=True, nullable=False)
    log_file_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("log_files.id", ondelete="SET NULL"), nullable=True
    )
    incident_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    actor_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(
        _str_enum(EvidenceAction, "evidence_action"), nullable=False
    )
    integrity_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB_COMPAT, default=dict, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(INET_COMPAT, nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    log_file: Mapped[LogFile | None] = relationship(back_populates="evidence_records")
    incident: Mapped[Incident | None] = relationship(back_populates="evidence_records")
    actor: Mapped[User | None] = relationship(back_populates="evidence_records")


class AuditLog(Base):
    """Append-only API and security audit trail."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_occurred_at", "occurred_at"),
        Index("ix_audit_logs_action_outcome", "action", "outcome"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    workspace_id: Mapped[str] = mapped_column(String(64), default="default", index=True, nullable=False)
    actor_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    outcome: Mapped[str] = mapped_column(
        _str_enum(AuditOutcome, "audit_outcome"), default=AuditOutcome.SUCCESS.value, nullable=False
    )
    request_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    method: Mapped[str | None] = mapped_column(String(10), nullable=True)
    path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(INET_COMPAT, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB_COMPAT, default=dict, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    actor: Mapped[User | None] = relationship(back_populates="audit_logs")


class RevokedToken(Base):
    """Persisted JWT jti revocation denylist for explicit logout."""

    __tablename__ = "revoked_tokens"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    jti: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
