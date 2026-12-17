"""Pydantic v2 schemas for the Threat Detection Engine API."""

from datetime import datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import DetectionStatus, Severity
from app.schemas.api_schemas import SecurityEventRead


class DetectionThresholdsOverride(BaseModel):
    """Optional runtime overrides for configurable detection thresholds."""

    model_config = ConfigDict(extra="forbid")

    brute_force_failure_threshold: int | None = Field(default=None, ge=2, le=500)
    brute_force_window_seconds: int | None = Field(default=None, ge=30, le=86400)
    suspicious_login_freq_threshold: int | None = Field(default=None, ge=2, le=500)
    suspicious_login_window_seconds: int | None = Field(default=None, ge=60, le=86400)
    compromise_min_failures: int | None = Field(default=None, ge=1, le=100)
    compromise_window_seconds: int | None = Field(default=None, ge=60, le=86400)
    data_access_volume_threshold: int | None = Field(default=None, ge=2, le=10000)
    data_download_bytes_threshold: int | None = Field(default=None, ge=1024)
    net_connection_freq_threshold: int | None = Field(default=None, ge=2, le=10000)
    net_unique_ports_threshold: int | None = Field(default=None, ge=2, le=1000)
    outbound_bytes_threshold: int | None = Field(default=None, ge=1024)
    trusted_source_ips: list[str] | None = None
    asset_criticality_map: dict[str, float] | None = None


class RunDetectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    log_file_id: UUID | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None
    rule_ids: list[str] | None = None
    thresholds: DetectionThresholdsOverride | None = None


class DetectionRuleInfo(BaseModel):
    rule_id: str
    name: str
    description: str
    mitre_tactic: str
    mitre_technique: str
    default_severity: Severity


class DetectionDecisionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analyst_id: UUID | None
    previous_status: str
    new_status: str
    rationale: str
    decided_at: datetime


class DetectionSummaryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    detection_id: str
    detection_source: str = "deterministic"
    anomaly_score: Decimal | None = None
    rule_code: str
    rule_name: str
    mitre_tactic: str
    mitre_technique: str
    title: str
    explanation: str
    recommended_steps: list[str]
    detected_at: datetime
    window_start: datetime
    window_end: datetime
    severity: Severity
    confidence: Decimal
    risk_score: Decimal
    risk_breakdown: dict[str, Any]
    status: DetectionStatus
    is_weak_indicator: bool
    correlation_usernames: list[str]
    correlation_source_ips: list[str]
    correlation_hostnames: list[str]
    event_count: int
    evidence_event_ids: list[str]
    analyst_note: str | None
    triaged_by_id: UUID | None
    triaged_at: datetime | None
    created_at: datetime


class DetectionEvidenceEvent(BaseModel):
    role: str
    event: SecurityEventRead


class DetectionDetailRead(DetectionSummaryRead):
    evidence_events: list[DetectionEvidenceEvent] = Field(default_factory=list)
    decisions: list[DetectionDecisionRead] = Field(default_factory=list)


class RunDetectionResponse(BaseModel):
    events_scanned: int
    new_detections: int
    skipped_duplicates: int
    detections: list[DetectionSummaryRead]


class UpdateDetectionStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: DetectionStatus
    rationale: str = Field(..., min_length=3, max_length=2000)


class RunMlAnomalyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    log_file_id: UUID | None = None
    window_seconds: int = Field(default=900, ge=60, le=86400)
    anomaly_threshold: float = Field(default=0.52, ge=0.1, le=0.95)


class RunMlAnomalyResponse(BaseModel):
    events_scanned: int
    windows_evaluated: int
    new_anomalies: int
    skipped_duplicates: int
    model_version: str
    anomalies: list[DetectionSummaryRead]


class MlModelInfoResponse(BaseModel):
    model_version: str
    algorithm: str
    training_policy: str
    training_samples: int
    contamination: float
    feature_names: list[str]
    trained_at: str
