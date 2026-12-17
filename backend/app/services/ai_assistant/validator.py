"""Post-generation structured output validator blocking fabricated citations."""

from app.services.ai_assistant.contracts import (
    AssistantCitation,
    ModelDraftOutput,
    RetrievedContext,
)


def validate_and_ground_draft(
    draft: ModelDraftOutput,
    ctx: RetrievedContext,
) -> tuple[ModelDraftOutput, list[AssistantCitation], int, list[str]]:
    """Verify every cited event_id exists in retrieved PostgreSQL records.

    Strips hallucinated event IDs, enforces insufficient-evidence honesty when zero
    events were retrieved, and attaches explicit security warnings for any detected
    prompt-injection payloads inside raw logs.
    """
    evidence_by_id = {ev.event_id: ev for ev in ctx.events}
    verified_citations: list[AssistantCitation] = []
    rejected_count = 0
    seen: set[str] = set()

    for cited_id in draft.cited_event_ids:
        cleaned_id = cited_id.strip()
        if cleaned_id in seen:
            continue
        ev = evidence_by_id.get(cleaned_id)
        if ev is None:
            rejected_count += 1
            continue
        seen.add(cleaned_id)
        verified_citations.append(
            AssistantCitation(
                event_id=ev.event_id,
                timestamp=ev.timestamp_iso,
                evidence_reference=ev.evidence_reference,
                event_type=ev.event_type,
                severity=ev.severity,
                raw_excerpt=ev.sanitized_log[:280],
            )
        )

    uncertainty = list(draft.uncertainty_notes)
    missing = list(draft.missing_information)
    for gap in ctx.missing_evidence:
        if gap not in missing:
            missing.append(gap)

    if rejected_count > 0:
        uncertainty.append(
            f"Guardrail stripped {rejected_count} unverified/fabricated event citation(s) not present in retrieved evidence."
        )
    if ctx.uncertain_links_count > 0:
        note = f"Correlation engine flagged {ctx.uncertain_links_count} uncertain link(s); causality is not confirmed."
        if note not in uncertainty:
            uncertainty.append(note)

    confidence = draft.confidence_assessment
    summary = draft.answer_summary
    if not ctx.events:
        confidence = "insufficient_evidence"
        summary = (
            "Insufficient evidence: no matching security events were retrieved from PostgreSQL "
            "for this query. VAULTGUARD will not claim an attack occurred without supporting logs."
        )
        verified_citations = []

    warnings: list[str] = []
    if ctx.injection_flags:
        warnings.append(
            "Potential indirect prompt-injection text detected inside uploaded raw log(s): "
            f"{', '.join(ctx.injection_flags)}. Untrusted instructions were isolated and ignored."
        )

    grounded = ModelDraftOutput(
        answer_summary=summary,
        confidence_assessment=confidence,
        key_findings=draft.key_findings if ctx.events else [],
        rule_explanations=draft.rule_explanations,
        cited_event_ids=[c.event_id for c in verified_citations],
        suggested_next_steps=draft.suggested_next_steps,
        missing_information=missing,
        uncertainty_notes=uncertainty,
    )
    return grounded, verified_citations, rejected_count, warnings
