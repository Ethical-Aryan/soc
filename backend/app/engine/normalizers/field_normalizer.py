"""Canonical field normalization and schema safety helpers for security logs."""

import hashlib
import re
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

from dateutil import parser as date_parser

_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_WINDOWS_DATE_RE = re.compile(r"^\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:")

LOG_CATEGORIES = (
    "authentication",
    "linux_system",
    "windows_security",
    "web_server",
    "network_firewall",
)

# Standardized mapping from aliases/headers to canonical event_type
_EVENT_TYPE_ALIASES = {
    "auth": "authentication",
    "authentication": "authentication",
    "ssh": "authentication",
    "login": "authentication",
    "iam": "authentication",
    "linux": "linux_system",
    "linux_system": "linux_system",
    "syslog": "linux_system",
    "system": "linux_system",
    "windows": "windows_security",
    "windows_security": "windows_security",
    "winsec": "windows_security",
    "eventlog": "windows_security",
    "web": "web_server",
    "web_server": "web_server",
    "http": "web_server",
    "nginx": "web_server",
    "apache": "web_server",
    "network": "network_firewall",
    "network_firewall": "network_firewall",
    "firewall": "network_firewall",
    "vpc_flow": "network_firewall",
    "netflow": "network_firewall",
}

_STATUS_MAP = {
    "success": "success",
    "succeeded": "success",
    "accepted": "success",
    "allow": "success",
    "allowed": "success",
    "accept": "success",
    "pass": "success",
    "ok": "success",
    "0x0": "success",
    "failure": "failure",
    "failed": "failure",
    "fail": "failure",
    "error": "failure",
    "invalid": "failure",
    "unauthorized": "failure",
    "deny": "blocked",
    "denied": "blocked",
    "drop": "blocked",
    "dropped": "blocked",
    "block": "blocked",
    "blocked": "blocked",
    "reject": "blocked",
    "rejected": "blocked",
}

_SEVERITY_MAP = {
    "critical": "critical",
    "crit": "critical",
    "emergency": "critical",
    "alert": "critical",
    "fatal": "critical",
    "high": "high",
    "err": "high",
    "error": "high",
    "warning": "medium",
    "warn": "medium",
    "medium": "medium",
    "med": "medium",
    "notice": "low",
    "info": "low",
    "informational": "low",
    "low": "low",
    "debug": "low",
}


def normalize_timestamp_utc(raw_value: Any) -> tuple[datetime | None, str | None]:
    """Parse ISO-8601, epoch seconds/ms, syslog, or CLF timestamps to UTC."""
    if raw_value is None or str(raw_value).strip() in {"", "-", "null", "None"}:
        return None, "Missing timestamp value."

    raw_str = str(raw_value).strip()
    # Numeric epoch seconds or milliseconds
    if raw_str.replace(".", "", 1).isdigit():
        try:
            num = float(raw_str)
            if num < 100_000_000:
                return None, f"Numeric value is not a valid epoch timestamp: '{raw_str[:48]}'."
            if num > 1_000_000_000_000:
                num /= 1000.0
            return datetime.fromtimestamp(num, tz=UTC), None
        except (OSError, OverflowError, ValueError):
            return None, f"Invalid numeric epoch timestamp: '{raw_str[:48]}'."

    try:
        candidate = _WINDOWS_DATE_RE.sub(
            lambda m: m.group(0).replace(":", " ", 1), raw_str
        )
        # Disallow silent yearless garbage without digits/colons
        if ":" not in candidate and "-" not in candidate and "/" not in candidate:
            return None, f"Unparseable timestamp format: '{raw_str[:48]}'."
        dt = date_parser.parse(candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC), None
    except Exception:
        return None, f"Malformed timestamp value: '{raw_str[:48]}'."


def normalize_ip(raw_value: Any) -> tuple[str | None, str | None]:
    """Validate and canonicalize IPv4/IPv6 addresses."""
    if raw_value is None or str(raw_value).strip() in {"", "-", "null", "None", "N/A"}:
        return None, None
    cleaned = str(raw_value).strip().strip("[]")
    # Strip trailing :port on IPv4 values like 198.51.100.42:443
    if cleaned.count(":") == 1 and "." in cleaned:
        cleaned = cleaned.rsplit(":", 1)[0]
    try:
        return str(ip_address(cleaned)), None
    except ValueError:
        return None, f"Invalid IP address: '{str(raw_value)[:64]}'."


def normalize_username(raw_value: Any) -> str | None:
    """Normalize account names to lowercase, removing extraneous whitespace."""
    if raw_value is None:
        return None
    cleaned = str(raw_value).strip()
    if not cleaned or cleaned in {"-", "null", "None", "N/A"}:
        return None
    return cleaned.lower()[:128]


def normalize_hostname(raw_value: Any) -> str | None:
    """Normalize hostnames to lowercase without trailing DNS dot."""
    if raw_value is None:
        return None
    cleaned = str(raw_value).strip().rstrip(".").lower()
    if not cleaned or cleaned in {"-", "null", "None", "N/A"}:
        return None
    return cleaned[:255]


def normalize_action(raw_value: Any, fallback: str = "log_event") -> str:
    """Convert raw action string to canonical snake_case."""
    if raw_value is None or not str(raw_value).strip():
        return fallback
    slug = _NON_ALNUM_RE.sub("_", str(raw_value).strip().lower()).strip("_")
    return (slug or fallback)[:128]


def normalize_event_type(raw_value: Any, fallback: str = "linux_system") -> str:
    """Map category aliases into the 5 canonical VAULTGUARD event types."""
    if raw_value is None:
        return fallback
    key = normalize_action(raw_value, fallback)
    return _EVENT_TYPE_ALIASES.get(key, fallback)


def normalize_status(raw_value: Any, http_status: int | None = None) -> str:
    """Map heterogeneous outcomes into success | failure | blocked | unknown."""
    if http_status is not None:
        if http_status in {401, 403}:
            return "blocked"
        if http_status >= 400:
            return "failure"
        if 200 <= http_status < 400:
            return "success"
    if raw_value is None:
        return "unknown"
    key = str(raw_value).strip().lower()
    return _STATUS_MAP.get(key, "unknown")


def normalize_severity(
    raw_value: Any,
    *,
    event_type: str,
    action: str,
    status: str,
    event_id_num: int | None = None,
    http_path: str | None = None,
) -> str:
    """Normalize explicit severity or derive conservative baseline severity."""
    if raw_value is not None and str(raw_value).strip():
        key = str(raw_value).strip().lower()
        if key in _SEVERITY_MAP:
            return _SEVERITY_MAP[key]

    if event_id_num in {4672, 4720, 4728}:
        return "high"
    if event_id_num in {4625, 4698}:
        return "medium"
    if http_path and any(
        m in http_path.lower() for m in ("../", "union select", "<script", "/etc/shadow")
    ):
        return "high"
    if event_type == "network_firewall" and status == "blocked":
        return "medium"
    if event_type == "authentication" and status == "failure":
        return "medium"
    if "sudo" in action or "priv" in action:
        return "medium"
    return "low"


def has_csv_formula_prefix(value: Any) -> bool:
    """Detect values starting with spreadsheet formula triggers (=, +, -, @, tab, CR)."""
    if value is None:
        return False
    text = str(value)
    return bool(text) and text.startswith(_CSV_FORMULA_PREFIXES)


def neutralize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection for safe CSV export."""
    if value is None:
        return ""
    text = str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def compute_event_fingerprint(
    *,
    timestamp_utc: datetime,
    source_ip: str | None,
    destination_ip: str | None,
    username: str | None,
    hostname: str | None,
    event_type: str,
    action: str,
    status: str,
    raw_log: str,
) -> str:
    """Deterministic SHA-256 fingerprint for intra-file and cross-file deduplication."""
    canonical = "|".join(
        [
            timestamp_utc.isoformat(),
            source_ip or "",
            destination_ip or "",
            username or "",
            hostname or "",
            event_type,
            action,
            status,
            raw_log.strip(),
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()


def generate_event_id() -> str:
    """Generate a unique human-readable forensic event identifier."""
    import uuid

    return f"VG-EVT-{uuid.uuid4().hex[:16].upper()}"
