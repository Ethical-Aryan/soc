"""Framework-agnostic dataclasses shared across parsers and detectors."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    line_number: int
    event_timestamp: datetime
    source_type: str  # "server" | "auth" | "network"
    category: str
    action: str
    outcome: str  # "success" | "failure" | "unknown"
    severity: str  # "low" | "medium" | "high" | "critical"
    raw_message: str
    event_hash: str
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None
    username: str | None = None
    host: str | None = None
    process_name: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    http_status: int | None = None
    parsed_attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ParseResult:
    format_detected: str
    source_type: str
    events: list[NormalizedEvent]
    failed_line_count: int
    errors: list[str]


@dataclass(frozen=True, slots=True)
class DetectedIncidentCandidate:
    rule_code: str
    rule_name: str
    title: str
    summary: str
    severity: str
    confidence_score: float
    mitre_tactic: str
    mitre_technique: str
    primary_src_ip: str | None
    affected_hosts: list[str]
    affected_users: list[str]
    trigger_line_numbers: list[int]
    supporting_line_numbers: list[int]
    first_seen_at: datetime
    last_seen_at: datetime
    dwell_time_seconds: int
