"""Post-generation structured output validator blocking fabricated citations & ungrounded IPs."""

from app.services.ai_assistant.contracts import (
    AssistantCitation,
    ModelDraftOutput,
    RetrievedContext,
)
from app.services.ai_assistant.sanitizer import extract_ipv4_addresses, sanitize_model_prose


def validate_and_ground_draft(
    draft: ModelDraftOutput,
    ctx: RetrievedContext,
) -> tuple[ModelDraftOutput, list[AssistantCitation], int, list[str]]:
    """Verify every cited event_id, rule_code, and IP mention against retrieved PostgreSQL records."""
    evidence_by_id = {ev.event_id: ev for ev in ctx.events}
    known_ips: set[str] = set()
    for ev in ctx.events:
        if ev.source_ip:
            known_ips.add(ev.source_ip)
        if ev.destination_ip:
            known_ips.add(ev.destination_ip)
        known_ips.update(extract_ipv4_addresses(ev.raw_log))
    known_rule_codes = {d["rule_code"] for d in ctx.detections}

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

    # Sanitize and ground narrative fields + verify rule codes & IP addresses
    summary, sum_flagged = sanitize_model_prose(draft.answer_summary, max_len=1500)
    findings: list[str] = []
    prose_flagged = sum_flagged
    for f in draft.key_findings:
        sf, fl = sanitize_model_prose(f, max_len=500)
        prose_flagged = prose_flagged or fl
        if sf:
            findings.append(sf)

    next_steps: list[str] = []
    for s in draft.suggested_next_steps:
        ss, fl = sanitize_model_prose(s, max_len=400)
        prose_flagged = prose_flagged or fl
        if ss:
            next_steps.append(ss)

    grounded_rules = [
        r for r in draft.rule_explanations if not known_rule_codes or r.rule_code in known_rule_codes
    ]

    narrative_ips = extract_ipv4_addresses(
        " ".join([summary, *findings, *next_steps])
    )
    ungrounded_ips = sorted(narrative_ips - known_ips)
    if ungrounded_ips:
        uncertainty.append(
            f"Guardrail flagged unverified IP address(es) in model narrative not present in retrieved evidence: {', '.join(ungrounded_ips[:5])}."
        )

    confidence = draft.confidence_assessment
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
    if prose_flagged:
        warnings.append(
            "Guardrail detected imperative/verdict-manipulation phrasing in model narrative; VAULTGUARD AI remains strictly read-only."
        )

    grounded = ModelDraftOutput(
        answer_summary=summary,
        confidence_assessment=confidence,
        key_findings=findings if ctx.events else [],
        rule_explanations=grounded_rules,
        cited_event_ids=[c.event_id for c in verified_citations],
        suggested_next_steps=next_steps,
        missing_information=missing,
        uncertainty_notes=uncertainty,
    )
    return grounded, verified_citations, rejected_count, warnings
