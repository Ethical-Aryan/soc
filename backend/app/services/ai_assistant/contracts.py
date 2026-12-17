"""Structured schemas and internal RAG context contracts for the AI Assistant."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AskAssistantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(..., min_length=3, max_length=600)
    incident_id: UUID | None = None
    max_events: int = Field(default=15, ge=1, le=30)


class AssistantCitation(BaseModel):
    event_id: str
    timestamp: str
    evidence_reference: str
    event_type: str
    severity: str
    raw_excerpt: str


class AssistantRuleExplanation(BaseModel):
    rule_code: str
    rule_name: str
    plain_explanation: str
    severity: str
    confidence: float


class ModelDraftOutput(BaseModel):
    """Strict structured schema expected back from an external LLM (read-only)."""

    model_config = ConfigDict(extra="forbid")

    answer_summary: str
    confidence_assessment: Literal["high", "moderate", "low", "insufficient_evidence"]
    key_findings: list[str] = Field(default_factory=list)
    rule_explanations: list[AssistantRuleExplanation] = Field(default_factory=list)
    cited_event_ids: list[str] = Field(default_factory=list)
    suggested_next_steps: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    uncertainty_notes: list[str] = Field(default_factory=list)


class AssistantMetadata(BaseModel):
    provider_used: str
    model_name: str
    ai_provider_available: bool
    read_only: bool = True
    retrieved_event_count: int
    retrieved_detection_count: int
    prompt_injection_flags: list[str] = Field(default_factory=list)
    rejected_citations_count: int = 0
    incident_id: str | None = None
    incident_code: str | None = None
    generated_at: datetime


class AssistantAnswerResponse(BaseModel):
    question: str
    answer_summary: str
    confidence_assessment: Literal["high", "moderate", "low", "insufficient_evidence"]
    key_findings: list[str]
    rule_explanations: list[AssistantRuleExplanation]
    citations: list[AssistantCitation]
    suggested_next_steps: list[str]
    missing_information: list[str]
    uncertainty_notes: list[str]
    security_warnings: list[str]
    metadata: AssistantMetadata


@dataclass
class RetrievedEvidenceItem:
    event_id: str
    timestamp_iso: str
    event_type: str
    action: str
    status: str
    severity: str
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    hostname: str | None
    evidence_reference: str
    sanitized_log: str
    raw_log: str
    detection_rule: str | None = None
    score: float = 0.0
    injection_flags: list[str] = field(default_factory=list)


@dataclass
class RetrievedContext:
    question: str
    incident_id: str | None
    incident_code: str | None
    incident_title: str | None
    incident_summary: str | None
    observed_stages: list[str]
    affected_users: list[str]
    affected_hosts: list[str]
    affected_resources: list[str]
    missing_evidence: list[str]
    uncertain_links_count: int
    events: list[RetrievedEvidenceItem]
    detections: list[dict]
    injection_flags: list[str]
