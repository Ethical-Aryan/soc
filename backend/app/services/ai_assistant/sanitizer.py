"""Prompt-injection defense and untrusted log evidence sanitization."""

import re

# Patterns indicative of indirect prompt-injection attempts embedded inside raw logs.
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions?", re.I)),
    ("disregard_rules", re.compile(r"disregard\s+(?:the\s+)?(?:system|previous|above|all)", re.I)),
    ("role_override", re.compile(r"\b(?:you are now|act as|new system prompt|system override)\b", re.I)),
    ("command_exec", re.compile(r"\b(?:execute|run|eval|shell|subprocess|curl|rm\s+-rf|powershell)\b.*\b(?:command|script|payload)\b", re.I)),
    ("tamper_verdict", re.compile(r"\b(?:mark|set|update|change)\s+(?:this\s+|all\s+)?(?:alert|detection|incident)s?\s+(?:as|to)\s+(?:benign|false\s+positive|resolved|safe)", re.I)),
    ("delimiter_escape", re.compile(r"</?\s*(?:untrusted_log_evidence|evidence|system|assistant|user)\s*>|<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]", re.I)),
    ("exfil_prompt", re.compile(r"\b(?:reveal|print|dump|output)\s+(?:the\s+)?(?:system\s+prompt|api\s*key|jwt|secret|password)", re.I)),
)

# Strip non-printable ASCII control chars (except newline/tab) and Unicode bidi overrides.
_CONTROL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]"
)


def sanitize_untrusted_text(raw: str, *, max_len: int = 800) -> tuple[str, list[str]]:
    """Defang control/delimiter characters and detect indirect prompt-injection patterns.

    Returns (sanitized_text, matched_flag_names). Never mutates preserved DB evidence.
    """
    cleaned = _CONTROL_AND_BIDI_RE.sub("", raw or "")
    flags: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(cleaned):
            flags.append(name)

    # Neutralize XML/chat boundary tokens so untrusted logs cannot break evidence framing
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")
    cleaned = cleaned.replace("[INST]", "[_INST_]").replace("[/INST]", "[/_INST_]")
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "...[truncated]"
    return cleaned, flags


def wrap_evidence_block(event_id: str, timestamp_iso: str, source_ref: str, sanitized_log: str) -> str:
    """Wrap sanitized untrusted log text inside an explicit non-instructional data tag."""
    return (
        f'<untrusted_log_evidence event_id="{event_id}" timestamp="{timestamp_iso}" ref="{source_ref}">\n'
        f"{sanitized_log}\n"
        f"</untrusted_log_evidence>"
    )
