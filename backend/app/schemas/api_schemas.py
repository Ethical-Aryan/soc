"""Pydantic v2 request and response schemas (zero secrets exposed)."""

from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Generic, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models.enums import (
    IncidentStatus,
    LogCategory,
    LogFileStatus,
    NormalizedStatus,
    ReportFormat,
    ReportStatus,
    Severity,
    SourceType,
    UserRole,
)

T = TypeVar("T")


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class PaginatedResponse(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int
    total_pages: int


# ----------------------------- Health -----------------------------
class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    database: str
    timestamp: datetime
    components: dict[str, Any] = Field(default_factory=dict)


# ----------------------------- Auth -----------------------------
class RegisterRequest(BaseModel):
    """Public registration intentionally forbids specifying privileged roles."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    full_name: str = Field(..., min_length=2, max_length=128)
    password: str = Field(..., min_length=8, max_length=128)
    workspace_id: str | None = Field(default=None, min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class UserRead(ORMModel):
    id: UUID
    email: EmailStr
    username: str
    full_name: str
    role: UserRole
    workspace_id: str = "default"
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserRead


# ----------------------------- Log Files & Ingestion -----------------------------
class IngestionErrorRead(ORMModel):
    id: UUID
    log_file_id: UUID
    record_number: int
    error_code: str
    error_message: str
    raw_record: str
    missing_fields: list[str]
    created_at: datetime


class LogFileRead(ORMModel):
    id: UUID
    uploaded_by_id: UUID | None
    original_filename: str
    storage_key: str
    source_type: SourceType
    log_category: str
    format_detected: str
    mime_type: str
    size_bytes: int
    sha256_hash: str
    status: LogFileStatus
    total_records: int
    valid_records: int
    invalid_records: int
    duplicate_records: int
    csv_injection_warnings: int
    parsed_event_count: int
    failed_line_count: int
    error_detail: str | None
    time_range_start: datetime | None
    time_range_end: datetime | None
    uploaded_at: datetime
    processed_at: datetime | None


class LogUploadResponse(BaseModel):
    log_file: LogFileRead
    total_records: int
    valid_records: int
    invalid_records: int
    duplicate_records: int
    csv_injection_warnings: int
    parsing_errors: list[IngestionErrorRead]


# ----------------------------- Standard Security Event Schema -----------------------------
class SecurityEventRead(BaseModel):
    """Canonical normalized security event schema exposed by VAULTGUARD."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    event_id: str
    log_file_id: UUID
    line_number: int
    timestamp: datetime
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    hostname: str | None
    event_type: str
    action: str
    status: str
    severity: Severity
    raw_log: str
    source_file: str
    source_type: SourceType
    missing_fields: list[str]
    event_hash: str
    protocol: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    process_name: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_status: int | None = None

    @classmethod
    def from_orm_event(cls, ev: Any) -> "SecurityEventRead":
        ts = ev.event_timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        return cls(
            id=ev.id,
            event_id=ev.event_id,
            log_file_id=ev.log_file_id,
            line_number=ev.line_number,
            timestamp=ts,
            source_ip=str(ev.src_ip) if ev.src_ip else None,
            destination_ip=str(ev.dst_ip) if ev.dst_ip else None,
            username=ev.username,
            hostname=ev.host,
            event_type=ev.event_type,
            action=ev.action,
            status=ev.status,
            severity=ev.severity,
            raw_log=ev.raw_message,
            source_file=ev.source_file,
            source_type=ev.source_type,
            missing_fields=ev.missing_fields or [],
            event_hash=ev.event_hash,
            protocol=ev.protocol,
            source_port=ev.src_port,
            destination_port=ev.dst_port,
            process_name=ev.process_name,
            http_method=ev.http_method,
            http_path=ev.http_path,
            http_status=ev.http_status,
        )


# ----------------------------- Rules & Incidents -----------------------------
class DetectionRuleRead(ORMModel):
    id: UUID
    rule_code: str
    name: str
    mitre_tactic: str
    mitre_technique: str
    default_severity: Severity
    threshold_count: int
    window_seconds: int
    is_enabled: bool
    version: int


class EvidenceRecordRead(ORMModel):
    id: UUID
    log_file_id: UUID | None
    incident_id: UUID | None
    actor_id: UUID | None
    action: str
    integrity_hash: str
    details: dict[str, Any]
    ip_address: str | None
    occurred_at: datetime


class IncidentEventDetail(BaseModel):
    id: UUID
    role_in_incident: str
    sequence_order: int
    event: SecurityEventRead


class IncidentSummaryRead(ORMModel):
    id: UUID
    incident_code: str
    title: str
    summary: str
    severity: Severity
    status: IncidentStatus
    confidence_score: Decimal
    mitre_tactics: list[str]
    mitre_mappings: list[dict[str, Any]] = Field(default_factory=list)
    observed_stages: list[str] = Field(default_factory=list)
    primary_src_ip: str | None
    affected_hosts: list[str]
    affected_users: list[str]
    affected_resources: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    uncertain_links_count: int = 0
    epistemic_summary: dict[str, int] = Field(default_factory=dict)
    first_seen_at: datetime
    last_seen_at: datetime
    dwell_time_seconds: int
    created_at: datetime


class IncidentNoteRead(ORMModel):
    id: UUID
    incident_id: UUID
    author_id: UUID | None
    author_name: str
    author_role: str
    content: str
    created_at: datetime


class CreateIncidentNoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    content: str = Field(..., min_length=2, max_length=4000)


class UpdateIncidentStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: IncidentStatus


class IncidentDetailRead(IncidentSummaryRead):
    rule: DetectionRuleRead | None = None
    linked_events: list[IncidentEventDetail] = Field(default_factory=list)
    evidence_records: list[EvidenceRecordRead] = Field(default_factory=list)
    notes: list[IncidentNoteRead] = Field(default_factory=list)


# ----------------------------- Reports -----------------------------
class CreateReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: UUID | None = None
    title: str = Field(..., min_length=4, max_length=255)
    report_format: ReportFormat = ReportFormat.JSON
    executive_summary: str = Field(default="", max_length=5000)


class ReportRead(ORMModel):
    id: UUID
    report_code: str
    incident_id: UUID | None
    generated_by_id: UUID | None
    title: str
    report_format: ReportFormat
    status: ReportStatus
    executive_summary: str
    content_snapshot: dict[str, Any]
    sha256_hash: str
    created_at: datetime
    finalized_at: datetime | None


# ----------------------------- Dashboard -----------------------------
class SeverityBucket(BaseModel):
    severity: str
    count: int


class SourceIpBucket(BaseModel):
    src_ip: str
    count: int


class DashboardStatsResponse(BaseModel):
    total_events_analyzed: int
    total_log_files: int
    active_incidents: int
    critical_alerts: int
    high_risk_entities: int
    incident_health_score: int | None = None
    incident_health_label: str = "No Data"
    severity_distribution: list[SeverityBucket]
    source_type_distribution: dict[str, int]
    top_source_ips: list[SourceIpBucket]
    recent_events: list[SecurityEventRead]


# ----------------------------- Admin, Audit & Vault -----------------------------
class AdminCreateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    full_name: str = Field(..., min_length=2, max_length=128)
    password: str = Field(..., min_length=8, max_length=128)
    role: UserRole = UserRole.ANALYST
    workspace_id: str | None = Field(default=None, min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")


class AdminUpdateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: UserRole | None = None
    is_active: bool | None = None


class AuditLogRead(ORMModel):
    id: UUID
    actor_id: UUID | None
    action: str
    resource_type: str
    resource_id: str | None
    outcome: str
    request_id: str
    method: str | None
    path: str | None
    status_code: int | None
    ip_address: str | None
    details: dict[str, Any]
    occurred_at: datetime


class VaultAssetRead(BaseModel):
    id: str
    hostname: str
    ip_address: str | None
    zone: str
    role: str
    status: str
    risk_score: int
    evidence_events: int
    last_seen: datetime | None
    integrity_hash: str
    expected_hash: str
    integrity_verified: bool


class VaultOverviewResponse(BaseModel):
    assets: list[VaultAssetRead]
    total_evidence_files: int
    verified_files: int
    hash_mismatches: int
    custody_entries_count: int


# Re-export enum aliases used by routers
__all__ = [
    "CreateReportRequest",
    "DashboardStatsResponse",
    "DetectionRuleRead",
    "EvidenceRecordRead",
    "HealthResponse",
    "IncidentDetailRead",
    "IncidentEventDetail",
    "IncidentSummaryRead",
    "IngestionErrorRead",
    "LogCategory",
    "LogFileRead",
    "LogUploadResponse",
    "LoginRequest",
    "NormalizedStatus",
    "PaginatedResponse",
    "RegisterRequest",
    "ReportRead",
    "SecurityEventRead",
    "SeverityBucket",
    "SourceIpBucket",
    "TokenResponse",
    "UserRead",
]
