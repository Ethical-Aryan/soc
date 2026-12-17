"""Read-only orchestration service for the VAULTGUARD AI Investigation Assistant."""

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.entities import User
from app.services.ai_assistant.contracts import (
    AskAssistantRequest,
    AssistantAnswerResponse,
    AssistantMetadata,
)
from app.services.ai_assistant.provider import call_llm_provider, call_llm_provider_async
from app.services.ai_assistant.retriever import retrieve_evidence_context
from app.services.ai_assistant.validator import validate_and_ground_draft
from app.services.audit_service import write_audit_log

_ORIGINAL_SYNC_PROVIDER = call_llm_provider


def _finalize_assistant_response(
    db: Session,
    *,
    ctx,
    draft,
    provider_used: str,
    model_name: str,
    provider_ok: bool,
    payload: AskAssistantRequest,
    actor: User,
    request_id: str,
    ip_address: str | None,
) -> AssistantAnswerResponse:
    grounded, verified_citations, rejected_cnt, sec_warnings = validate_and_ground_draft(draft, ctx)

    write_audit_log(
        db,
        action="AI_ASSISTANT_QUERY",
        resource_type="incident" if payload.incident_id else "security_events",
        resource_id=str(payload.incident_id) if payload.incident_id else "global",
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        request_id=request_id,
        method="POST",
        path="/api/assistant/ask",
        status_code=200,
        ip_address=ip_address,
        details={
            "provider_used": provider_used,
            "retrieved_events": len(ctx.events),
            "verified_citations": len(verified_citations),
            "rejected_citations": rejected_cnt,
            "injection_flags": ctx.injection_flags,
        },
    )
    db.commit()

    return AssistantAnswerResponse(
        question=payload.question,
        answer_summary=grounded.answer_summary,
        confidence_assessment=grounded.confidence_assessment,
        key_findings=grounded.key_findings,
        rule_explanations=grounded.rule_explanations,
        citations=verified_citations,
        suggested_next_steps=grounded.suggested_next_steps,
        missing_information=grounded.missing_information,
        uncertainty_notes=grounded.uncertainty_notes,
        security_warnings=sec_warnings,
        metadata=AssistantMetadata(
            provider_used=provider_used,
            model_name=model_name,
            ai_provider_available=provider_ok,
            retrieved_event_count=len(ctx.events),
            retrieved_detection_count=len(ctx.detections),
            prompt_injection_flags=ctx.injection_flags,
            rejected_citations_count=rejected_cnt,
            incident_id=ctx.incident_id,
            incident_code=ctx.incident_code,
            generated_at=datetime.now(UTC),
        ),
    )


def answer_analyst_question(
    db: Session,
    *,
    payload: AskAssistantRequest,
    actor: User,
    settings: Settings,
    request_id: str,
    ip_address: str | None = None,
) -> AssistantAnswerResponse:
    """Synchronous entrypoint for forensic question answering."""
    ctx = retrieve_evidence_context(
        db,
        workspace_id=actor.workspace_id,
        question=payload.question,
        incident_id=payload.incident_id,
        max_events=payload.max_events,
    )
    draft, provider_used, model_name, provider_ok = call_llm_provider(ctx, settings)
    return _finalize_assistant_response(
        db,
        ctx=ctx,
        draft=draft,
        provider_used=provider_used,
        model_name=model_name,
        provider_ok=provider_ok,
        payload=payload,
        actor=actor,
        request_id=request_id,
        ip_address=ip_address,
    )


async def answer_analyst_question_async(
    db: Session,
    *,
    payload: AskAssistantRequest,
    actor: User,
    settings: Settings,
    request_id: str,
    ip_address: str | None = None,
) -> AssistantAnswerResponse:
    """Non-blocking async entrypoint for FastAPI /api/assistant/ask."""
    ctx = retrieve_evidence_context(
        db,
        workspace_id=actor.workspace_id,
        question=payload.question,
        incident_id=payload.incident_id,
        max_events=payload.max_events,
    )
    if call_llm_provider is not _ORIGINAL_SYNC_PROVIDER:
        draft, provider_used, model_name, provider_ok = call_llm_provider(ctx, settings)
    else:
        draft, provider_used, model_name, provider_ok = await call_llm_provider_async(ctx, settings)
    return _finalize_assistant_response(
        db,
        ctx=ctx,
        draft=draft,
        provider_used=provider_used,
        model_name=model_name,
        provider_ok=provider_ok,
        payload=payload,
        actor=actor,
        request_id=request_id,
        ip_address=ip_address,
    )
