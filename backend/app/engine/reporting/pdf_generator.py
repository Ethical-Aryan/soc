"""Enterprise PDF Forensic Investigation Report generator using pure-Python ReportLab.

Escapes all untrusted log strings safely before Paragraph XML rendering and
explicitly states SHA-256 hash integrity limitations (hashes alone do not prove
source authenticity or absence of prior tampering).
"""

import io
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

_CHARCOAL = colors.HexColor("#111827")
_SLATE = colors.HexColor("#475569")
_EMERALD = colors.HexColor("#059669")
_LIGHT_BG = colors.HexColor("#f3f4f6")
_BORDER = colors.HexColor("#cbd5e1")
_AMBER_BG = colors.HexColor("#fffbeb")
_AMBER_BORDER = colors.HexColor("#d97706")

HASH_LIMITATION_NOTICE = (
    "Evidence Integrity Limitation: SHA-256 digests recorded in this report detect accidental "
    "or unauthorized post-ingestion modification relative to the stored baseline. Cryptographic "
    "hashes alone do NOT prove original source authenticity, absence of pre-ingestion tampering, "
    "or legal admissibility without independent acquisition controls and chain-of-custody verification."
)


def _safe(text: Any, limit: int = 800) -> str:
    raw = str(text if text is not None else "—")
    if len(raw) > limit:
        raw = raw[:limit] + "...[truncated]"
    return escape(raw)


def _draw_footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setStrokeColor(_BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, 14 * mm, A4[0] - 18 * mm, 14 * mm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(_SLATE)
    canvas.drawString(18 * mm, 9 * mm, "VAULTGUARD DFIR Platform — Evidence-Backed Forensic Report")
    canvas.drawRightString(A4[0] - 18 * mm, 9 * mm, f"Page {doc.page}")
    canvas.restoreState()


def render_forensic_pdf(report_data: dict[str, Any]) -> bytes:
    """Render a complete 12-section forensic investigation report PDF to bytes."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=20 * mm,
        title=f"VAULTGUARD {report_data.get('report_code', 'Report')}",
        author="VAULTGUARD DFIR Platform",
    )

    styles = getSampleStyleSheet()
    s_brand = ParagraphStyle(
        "VGBrand", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=9, textColor=_EMERALD, spaceAfter=2
    )
    s_title = ParagraphStyle(
        "VGTitle", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=17, textColor=_CHARCOAL, spaceAfter=6
    )
    s_h2 = ParagraphStyle(
        "VGH2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=11, textColor=_CHARCOAL, spaceBefore=12, spaceAfter=4
    )
    s_body = ParagraphStyle(
        "VGBody", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=12.5, textColor=_CHARCOAL
    )
    s_mono = ParagraphStyle(
        "VGMono", parent=styles["Normal"], fontName="Courier", fontSize=7.2, leading=9.5, textColor=_CHARCOAL
    )
    s_small = ParagraphStyle(
        "VGSmall", parent=styles["Normal"], fontName="Helvetica", fontSize=8, leading=11, textColor=_SLATE
    )
    s_warn = ParagraphStyle(
        "VGWarn", parent=styles["Normal"], fontName="Helvetica", fontSize=8, leading=11, textColor=colors.HexColor("#92400e")
    )

    story: list = []

    # Header
    story.append(Paragraph("VAULTGUARD · DIGITAL FORENSICS &amp; THREAT RECONSTRUCTION", s_brand))
    story.append(Paragraph(_safe(report_data.get("title", "Forensic Investigation Report"), 200), s_title))
    story.append(HRFlowable(width="100%", thickness=1.5, color=_EMERALD, spaceAfter=8))

    # 1. Incident ID and Investigation Date + 3. Severity and Confidence
    meta_rows = [
        [
            Paragraph(f"<b>Report Code:</b> {_safe(report_data.get('report_code'))}", s_small),
            Paragraph(f"<b>Investigation Date (UTC):</b> {_safe(report_data.get('generated_at'))}", s_small),
        ],
        [
            Paragraph(f"<b>Incident ID:</b> {_safe(report_data.get('incident_code') or 'Global / Unscoped')}", s_small),
            Paragraph(f"<b>Analyst / Author:</b> {_safe(report_data.get('generated_by'))}", s_small),
        ],
        [
            Paragraph(f"<b>Severity:</b> {_safe(str(report_data.get('severity') or 'N/A').upper())}", s_small),
            Paragraph(f"<b>Confidence:</b> {_safe(report_data.get('confidence') if report_data.get('confidence') is not None else 'N/A')}", s_small),
        ],
        [
            Paragraph(f"<b>Report Status:</b> {_safe(str(report_data.get('status', 'draft')).upper())}", s_small),
            Paragraph(f"<b>Snapshot SHA-256:</b> {_safe(str(report_data.get('report_sha256', ''))[:24])}...", s_small),
        ],
    ]
    meta_tbl = Table(meta_rows, colWidths=[87 * mm, 87 * mm])
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _LIGHT_BG),
                ("BOX", (0, 0), (-1, -1), 0.6, _BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, _BORDER),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_tbl)
    story.append(Spacer(1, 6))

    # 2. Incident Summary
    story.append(Paragraph("1. Incident Summary", s_h2))
    story.append(Paragraph(_safe(report_data.get("executive_summary") or "No summary provided.", 3000), s_body))
    if report_data.get("incident_summary"):
        story.append(Spacer(1, 3))
        story.append(Paragraph(f"<b>Correlated System Summary:</b> {_safe(report_data['incident_summary'], 2000)}", s_small))

    # 4. Affected Users and Systems
    story.append(Paragraph("2. Affected Users, Hosts &amp; Resources", s_h2))
    users = ", ".join(report_data.get("affected_users") or []) or "None observed"
    hosts = ", ".join(report_data.get("affected_hosts") or []) or "None observed"
    resources = ", ".join(report_data.get("affected_resources") or []) or "None observed"
    aff_tbl = Table(
        [
            [Paragraph("<b>Affected Accounts</b>", s_small), Paragraph(_safe(users), s_mono)],
            [Paragraph("<b>Affected Systems</b>", s_small), Paragraph(_safe(hosts), s_mono)],
            [Paragraph("<b>Affected Resources</b>", s_small), Paragraph(_safe(resources), s_mono)],
        ],
        colWidths=[42 * mm, 132 * mm],
    )
    aff_tbl.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.5, _BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.3, _BORDER),
                ("BACKGROUND", (0, 0), (0, -1), _LIGHT_BG),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(aff_tbl)

    # 5. Attack Timeline
    story.append(Paragraph("3. Reconstructed Attack Timeline", s_h2))
    stages = ", ".join(report_data.get("observed_stages") or []) or "None classified"
    story.append(Paragraph(f"<b>Observed Stages (evidence-backed only):</b> {_safe(stages)}", s_small))
    story.append(Spacer(1, 4))
    timeline = report_data.get("timeline") or []
    if timeline:
        tl_rows = [
            [
                Paragraph("<b>UTC Time</b>", s_small),
                Paragraph("<b>Stage / Class</b>", s_small),
                Paragraph("<b>Event</b>", s_small),
                Paragraph("<b>Actor / Host</b>", s_small),
            ]
        ]
        for item in timeline[:40]:
            tl_rows.append(
                [
                    Paragraph(_safe(str(item.get("timestamp", ""))[:19]), s_mono),
                    Paragraph(
                        f"{_safe(item.get('attack_stage') or 'Unclassified')}<br/>"
                        f"{_safe(item.get('classification', ''))}",
                        s_small,
                    ),
                    Paragraph(
                        f"{_safe(item.get('event_id'))}: {_safe(item.get('action'))} "
                        f"({_safe(item.get('severity'))})",
                        s_mono,
                    ),
                    Paragraph(
                        f"{_safe(item.get('username') or '—')} @ {_safe(item.get('hostname') or '—')}",
                        s_mono,
                    ),
                ]
            )
        tl_tbl = Table(tl_rows, colWidths=[34 * mm, 38 * mm, 62 * mm, 40 * mm], repeatRows=1)
        tl_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _LIGHT_BG),
                    ("BOX", (0, 0), (-1, -1), 0.5, _BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.3, _BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(tl_tbl)
    else:
        story.append(Paragraph("No reconstructed timeline events linked to this report.", s_small))

    # 6. Detected Security Events
    story.append(Paragraph("4. Detected Security Events (Sample)", s_h2))
    events = report_data.get("detected_events") or []
    if events:
        ev_rows = [[Paragraph("<b>Event ID</b>", s_small), Paragraph("<b>Type / Sev</b>", s_small), Paragraph("<b>Sanitized Raw Excerpt</b>", s_small)]]
        for ev in events[:25]:
            ev_rows.append(
                [
                    Paragraph(_safe(ev.get("event_id")), s_mono),
                    Paragraph(f"{_safe(ev.get('event_type'))}<br/>{_safe(str(ev.get('severity')).upper())}", s_small),
                    Paragraph(_safe(ev.get("raw_log"), 220), s_mono),
                ]
            )
        ev_tbl = Table(ev_rows, colWidths=[36 * mm, 30 * mm, 108 * mm], repeatRows=1)
        ev_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _LIGHT_BG),
                    ("BOX", (0, 0), (-1, -1), 0.5, _BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.3, _BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(ev_tbl)
    else:
        story.append(Paragraph("No security event records linked.", s_small))

    # 7. Evidence References & SHA-256 Manifest
    story.append(Paragraph("5. Evidence References &amp; Source File SHA-256 Manifest", s_h2))
    ev_files = report_data.get("evidence_files") or []
    if ev_files:
        f_rows = [[Paragraph("<b>Filename</b>", s_small), Paragraph("<b>Category</b>", s_small), Paragraph("<b>SHA-256 Digest</b>", s_small)]]
        for ef in ev_files:
            f_rows.append(
                [
                    Paragraph(_safe(ef.get("filename")), s_mono),
                    Paragraph(_safe(ef.get("log_category")), s_small),
                    Paragraph(_safe(ef.get("sha256_hash")), s_mono),
                ]
            )
        f_tbl = Table(f_rows, colWidths=[46 * mm, 32 * mm, 96 * mm], repeatRows=1)
        f_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _LIGHT_BG),
                    ("BOX", (0, 0), (-1, -1), 0.5, _BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.3, _BORDER),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(f_tbl)
    else:
        story.append(Paragraph("No source log files attached.", s_small))

    refs = report_data.get("evidence_references") or []
    if refs:
        story.append(Spacer(1, 3))
        story.append(Paragraph(f"<b>Referenced Event Citations:</b> {_safe(', '.join(refs[:30]), 1200)}", s_mono))

    # 8. Detection Rules Triggered
    story.append(Paragraph("6. Detection Rules Triggered", s_h2))
    rules = report_data.get("detections") or []
    if rules:
        r_rows = [
            [
                Paragraph("<b>Rule Code</b>", s_small),
                Paragraph("<b>Sev / Conf</b>", s_small),
                Paragraph("<b>Status</b>", s_small),
                Paragraph("<b>Explanation</b>", s_small),
            ]
        ]
        for r in rules:
            r_rows.append(
                [
                    Paragraph(f"{_safe(r.get('rule_code'))}<br/>{_safe(r.get('rule_name'))}", s_mono),
                    Paragraph(f"{_safe(str(r.get('severity')).upper())}<br/>{float(r.get('confidence', 0)):.2f}", s_mono),
                    Paragraph(_safe(r.get("status")), s_small),
                    Paragraph(_safe(r.get("explanation"), 260), s_small),
                ]
            )
        r_tbl = Table(r_rows, colWidths=[38 * mm, 24 * mm, 24 * mm, 88 * mm], repeatRows=1)
        r_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), _LIGHT_BG),
                    ("BOX", (0, 0), (-1, -1), 0.5, _BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.3, _BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(r_tbl)
    else:
        story.append(Paragraph("No active detection rules triggered.", s_small))

    # 9. Related Attack Techniques (MITRE ATT&CK)
    story.append(Paragraph("7. Related Attack Techniques (MITRE ATT&amp;CK)", s_h2))
    mitre = report_data.get("mitre_mappings") or []
    if mitre:
        for m in mitre:
            story.append(
                Paragraph(
                    f"&bull; <b>{_safe(m.get('technique'))}</b> — {_safe(m.get('tactic'))} "
                    f"(rules: {_safe(', '.join(m.get('rule_codes') or []))})",
                    s_body,
                )
            )
    else:
        story.append(Paragraph("No evidence-backed MITRE techniques mapped.", s_small))

    # 10. Analyst Observations
    story.append(Paragraph("8. Analyst Observations &amp; Triage Decisions", s_h2))
    obs = report_data.get("analyst_observations") or []
    if obs:
        for o in obs:
            story.append(Paragraph(f"&bull; {_safe(o, 600)}", s_body))
    else:
        story.append(Paragraph("No analyst observations recorded at report generation time.", s_small))

    # 11. Recommended Remediation Steps
    story.append(Paragraph("9. Recommended Remediation Steps", s_h2))
    rems = report_data.get("remediation_steps") or []
    if rems:
        for idx, step in enumerate(rems, start=1):
            story.append(Paragraph(f"{idx}. {_safe(step, 500)}", s_body))
    else:
        story.append(Paragraph("Review evidence and apply least-privilege containment as appropriate.", s_small))

    # 12. Investigation Limitations + Explicit Hash Authenticity Disclaimer
    story.append(Paragraph("10. Investigation Limitations &amp; Integrity Notice", s_h2))
    limitations = list(report_data.get("investigation_limitations") or [])
    limitations.append(HASH_LIMITATION_NOTICE)
    lim_rows = [[Paragraph(f"&bull; {_safe(lim, 600)}", s_warn)] for lim in limitations]
    lim_tbl = Table(lim_rows, colWidths=[174 * mm])
    lim_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _AMBER_BG),
                ("BOX", (0, 0), (-1, -1), 0.7, _AMBER_BORDER),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(lim_tbl)

    doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    return buf.getvalue()
