"""FastAPI routes for the read-only RAG AI Investigation Assistant."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.entities import User
from app.services.ai_assistant.assistant_service import answer_analyst_question_async
from app.services.ai_assistant.contracts import (
    AskAssistantRequest,
    AssistantAnswerResponse,
)
from app.services.ai_assistant.provider import is_ai_provider_configured

router = APIRouter(prefix="/assistant", tags=["AI Assistant"])


@router.get(
    "/status",
    summary="Report AI provider readiness and safety guardrails (never leaks API keys)",
)
def assistant_status(
    settings: Settings = Depends(get_settings),
    _current_user: User = Depends(get_current_user),
) -> dict:
    available = is_ai_provider_configured(settings)
    return {
        "ai_provider": settings.ai_provider,
        "ai_provider_available": available,
        "model": settings.ai_model or ("none" if not available else "default"),
        "fallback_mode": "deterministic-rag-fallback",
        "read_only": True,
        "prompt_injection_defense": True,
        "citation_verification": True,
    }


@router.post(
    "/ask",
    response_model=AssistantAnswerResponse,
    summary="Ask a forensic question grounded strictly in retrieved PostgreSQL evidence",
)
async def ask_assistant(
    payload: AskAssistantRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current_user: User = Depends(get_current_user),
) -> AssistantAnswerResponse:
    return await answer_analyst_question_async(
        db,
        payload=payload,
        actor=current_user,
        settings=settings,
        request_id=getattr(request.state, "request_id", "unknown"),
        ip_address=request.client.host if request.client else None,
    )
