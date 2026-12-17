"""Pydantic v2 schemas for deterministic Attack Reconstruction & Timeline API."""

from datetime import datetime
from decimal import Decimal
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import Severity


class RunReconstructionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    correlation_window_seconds: int = Field(default=3600, ge=60, le=86400)
    uncertainty_time_gap_seconds: int = Field(default=1800, ge=60, le=86400)
    date_from: datetime | None = None
    date_to: datetime | None = None


class CorrelationEdgeRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    source_event_id: UUID
    target_event_id: UUID
    correlation_type: str
    shared_key: str
    confidence: Decimal
    time_delta_seconds: int
    is_uncertain: bool
    explanation: str


class TimelineItemRead(BaseModel):
    id: UUID
    security_event_id: UUID
    event_id: str
    sequence_order: int
    timestamp: datetime
    event_type: str
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    hostname: str | None
    resource: str | None
    detection_rule: str | None
    mitre_technique: str | None
    severity: Severity
    status: str
    evidence_reference: str
    raw_log: str
    classification: str  # confirmed_observation | suspicious_indicator | analyst_hypothesis
    attack_stage: str | None
    role_in_incident: str
    note: str | None
    missing_fields: list[str]
    related_event_ids: list[UUID]


class IncidentTimelineResponse(BaseModel):
    incident_id: UUID
    incident_code: str
    title: str
    summary: str
    severity: Severity
    confidence_score: Decimal
    first_seen_at: datetime
    last_seen_at: datetime
    dwell_time_seconds: int
    observed_stages: list[str]
    mitre_mappings: list[dict[str, Any]]
    affected_users: list[str]
    affected_hosts: list[str]
    affected_resources: list[str]
    missing_evidence: list[str]
    uncertain_links_count: int
    epistemic_summary: dict[str, int]
    items: list[TimelineItemRead]
    correlations: list[CorrelationEdgeRead]


class ReconstructedIncidentBrief(BaseModel):
    id: UUID
    incident_code: str
    title: str
    severity: Severity
    confidence_score: Decimal
    observed_stages: list[str]
    affected_users: list[str]
    affected_hosts: list[str]
    uncertain_links_count: int
    event_count: int
    correlation_count: int


class RunReconstructionResponse(BaseModel):
    events_evaluated: int
    active_detections_used: int
    new_incidents: int
    skipped_duplicates: int
    incidents: list[ReconstructedIncidentBrief]
