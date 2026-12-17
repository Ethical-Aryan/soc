"""Read-only PostgreSQL RAG evidence retriever with lexical + entity ranking."""

import re
from uuid import UUID

from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.core.exceptions import NotFoundError
from app.models.entities import Detection, Incident, IncidentEvent, SecurityEvent
from app.models.enums import DetectionStatus
from app.services.ai_assistant.contracts import RetrievedContext, RetrievedEvidenceItem
from app.services.ai_assistant.sanitizer import sanitize_untrusted_text

_TOKEN_RE = re.compile(r"[a-zA-Z0-9_.:/\-]{3,}")
_STOPWORDS = {
    "what", "which", "were", "was", "the", "and", "for", "this", "that", "during",
    "there", "about", "does", "appear", "appears", "should", "next", "with", "from",
    "have", "has", "been", "into", "over", "possible", "any", "are", "how", "why",
}


def _extract_query_terms(question: str) -> set[str]:
    return {
        tok.lower()
        for tok in _TOKEN_RE.findall(question)
        if tok.lower() not in _STOPWORDS
    }


def _score_event(item: RetrievedEvidenceItem, terms: set[str], q_lower: str) -> float:
    haystack = " ".join(
        [
            item.event_type,
            item.action,
            item.severity,
            item.status,
            item.source_ip or "",
            item.destination_ip or "",
            item.username or "",
            item.hostname or "",
            item.detection_rule or "",
            item.sanitized_log,
        ]
    ).lower()

    score = 0.0
    for term in terms:
        if term in haystack:
            score += 2.0
    # Boost domain-intent keywords
    if "brute" in q_lower and any(k in haystack for k in ("fail", "ssh", "login", "4625", "brute")):
        score += 4.0
    if "exfil" in q_lower and any(k in haystack for k in ("bytes", "outbound", "export", "network_firewall")):
        score += 4.0
    if any(k in q_lower for k in ("account", "user", "suspicious")) and item.username:
        score += 2.0
    if any(k in q_lower for k in ("system", "server", "host")) and item.hostname:
        score += 2.0
    if item.severity == "critical":
        score += 2.5
    elif item.severity == "high":
        score += 1.5
    return score


_EMBED_MODEL = None
_EMBED_TRIED = False


def _optional_semantic_scores(question: str, items: list[RetrievedEvidenceItem]) -> dict[str, float]:
    """Optionally score items via local all-MiniLM-L6-v2 when sentence-transformers is installed."""
    global _EMBED_MODEL, _EMBED_TRIED
    if not items:
        return {}
    if not _EMBED_TRIED:
        _EMBED_TRIED = True
        try:
            from sentence_transformers import SentenceTransformer  # type: ignore[import-not-found]

            _EMBED_MODEL = SentenceTransformer("all-MiniLM-L6-v2", local_files_only=True)
        except Exception:
            _EMBED_MODEL = None
    if _EMBED_MODEL is None:
        return {}
    try:
        q_emb = _EMBED_MODEL.encode([question], normalize_embeddings=True)[0]
        docs = [f"{i.event_type} {i.action} {i.username or ''} {i.sanitized_log[:300]}" for i in items]
        d_embs = _EMBED_MODEL.encode(docs, normalize_embeddings=True)
        return {items[idx].event_id: float(max(0.0, d_embs[idx] @ q_emb)) * 6.0 for idx in range(len(items))}
    except Exception:
        return {}


def retrieve_evidence_context(
    db: Session,
    *,
    workspace_id: str = "default",
    question: str,
    incident_id: UUID | None = None,
    max_events: int = 15,
) -> RetrievedContext:
    """Retrieve strictly read-only workspace-scoped evidence rows and sanitize untrusted logs."""
    q_terms = _extract_query_terms(question)
    q_lower = question.lower()
    all_injection_flags: set[str] = set()

    inc_code: str | None = None
    inc_title: str | None = None
    inc_summary: str | None = None
    observed_stages: list[str] = []
    affected_users: list[str] = []
    affected_hosts: list[str] = []
    affected_resources: list[str] = []
    missing_evidence: list[str] = []
    uncertain_count = 0

    candidates: list[RetrievedEvidenceItem] = []

    if incident_id is not None:
        inc = db.scalar(
            select(Incident)
            .options(joinedload(Incident.incident_events).joinedload(IncidentEvent.event))
            .where(Incident.id == incident_id, Incident.workspace_id == workspace_id)
        )
        if inc is None:
            raise NotFoundError(f"Incident '{incident_id}' not found.")

        inc_code = inc.incident_code
        inc_title = inc.title
        inc_summary = inc.summary
        observed_stages = list(inc.observed_stages or [])
        affected_users = list(inc.affected_users or [])
        affected_hosts = list(inc.affected_hosts or [])
        affected_resources = list(inc.affected_resources or [])
        missing_evidence = list(inc.missing_evidence or [])
        uncertain_count = inc.uncertain_links_count

        for link in inc.incident_events:
            ev = link.event
            sanitized, flags = sanitize_untrusted_text(ev.raw_message)
            all_injection_flags.update(flags)
            item = RetrievedEvidenceItem(
                event_id=ev.event_id,
                timestamp_iso=ev.event_timestamp.isoformat(),
                event_type=ev.event_type,
                action=ev.action,
                status=ev.status,
                severity=ev.severity,
                source_ip=str(ev.src_ip) if ev.src_ip else None,
                destination_ip=str(ev.dst_ip) if ev.dst_ip else None,
                username=ev.username,
                hostname=ev.host,
                evidence_reference=link.evidence_reference or f"{ev.source_file}:line {ev.line_number} ({ev.event_id})",
                sanitized_log=sanitized,
                raw_log=ev.raw_message[:600],
                detection_rule=link.detection_rule_code,
                injection_flags=flags,
            )
            item.score = _score_event(item, q_terms, q_lower)
            candidates.append(item)
    else:
        rows = list(
            db.scalars(
                select(SecurityEvent)
                .where(SecurityEvent.workspace_id == workspace_id)
                .order_by(desc(SecurityEvent.event_timestamp))
                .limit(200)
            ).all()
        )
        for ev in rows:
            sanitized, flags = sanitize_untrusted_text(ev.raw_message)
            all_injection_flags.update(flags)
            item = RetrievedEvidenceItem(
                event_id=ev.event_id,
                timestamp_iso=ev.event_timestamp.isoformat(),
                event_type=ev.event_type,
                action=ev.action,
                status=ev.status,
                severity=ev.severity,
                source_ip=str(ev.src_ip) if ev.src_ip else None,
                destination_ip=str(ev.dst_ip) if ev.dst_ip else None,
                username=ev.username,
                hostname=ev.host,
                evidence_reference=f"{ev.source_file}:line {ev.line_number} ({ev.event_id})",
                sanitized_log=sanitized,
                raw_log=ev.raw_message[:600],
                injection_flags=flags,
            )
            item.score = _score_event(item, q_terms, q_lower)
            candidates.append(item)
        if rows:
            affected_users = sorted({r.username for r in rows if r.username})[:10]
            affected_hosts = sorted({r.host for r in rows if r.host})[:10]

    # Optional local semantic rerank bonus (no network calls; silent fallback if model unavailable)
    sem_scores = _optional_semantic_scores(question, candidates)
    for item in candidates:
        item.score += sem_scores.get(item.event_id, 0.0)

    # Rank strictly by relevance + severity, keeping deterministic tie-break by timestamp
    candidates.sort(key=lambda i: (i.score, i.timestamp_iso), reverse=True)
    selected_events = sorted(candidates[:max_events], key=lambda i: i.timestamp_iso)
    selected_event_ids = {e.event_id for e in selected_events}

    # Fetch active detection alerts supporting retrieved events
    det_rows = list(
        db.scalars(
            select(Detection)
            .where(
                Detection.workspace_id == workspace_id,
                Detection.status.notin_(
                    [
                        DetectionStatus.BENIGN.value,
                        DetectionStatus.FALSE_POSITIVE.value,
                        DetectionStatus.SUPPRESSED.value,
                    ]
                ),
            )
            .order_by(desc(Detection.risk_score))
            .limit(40)
        ).all()
    )
    matched_detections: list[dict] = []
    for d in det_rows:
        overlap = set(d.evidence_event_ids or []) & selected_event_ids
        if incident_id is not None and not overlap:
            continue
        matched_detections.append(
            {
                "detection_id": d.detection_id,
                "rule_code": d.rule_code,
                "rule_name": d.rule_name,
                "mitre_tactic": d.mitre_tactic,
                "mitre_technique": d.mitre_technique,
                "severity": d.severity,
                "confidence": float(d.confidence),
                "explanation": d.explanation,
                "recommended_steps": list(d.recommended_steps or []),
                "is_weak_indicator": d.is_weak_indicator,
                "evidence_event_ids": sorted(overlap) if overlap else list(d.evidence_event_ids or [])[:5],
            }
        )

    if not selected_events:
        missing_evidence.append("No matching security events found in the database for this scope.")
    if not matched_detections:
        missing_evidence.append("No active detection alerts matched the retrieved event set.")

    return RetrievedContext(
        question=question,
        incident_id=str(incident_id) if incident_id else None,
        incident_code=inc_code,
        incident_title=inc_title,
        incident_summary=inc_summary,
        observed_stages=observed_stages,
        affected_users=affected_users,
        affected_hosts=affected_hosts,
        affected_resources=affected_resources,
        missing_evidence=missing_evidence,
        uncertain_links_count=uncertain_count,
        events=selected_events,
        detections=matched_detections,
        injection_flags=sorted(all_injection_flags),
    )
