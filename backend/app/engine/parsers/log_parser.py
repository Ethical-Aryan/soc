"""Pure Python parsers & ECS-style normalizer for server, auth, and network logs."""

import csv
import hashlib
import io
import json
import re
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any

from dateutil import parser as date_parser

from app.engine.contracts.dto import NormalizedEvent, ParseResult

# Linear-time, anchored regexes to prevent ReDoS on untrusted log inputs.
_SSH_FAILED_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>sshd(?:\[\d+\])?):\s+Failed\s+password\s+for\s+(?:invalid\s+user\s+)?"
    r"(?P<user>\S+)\s+from\s+(?P<src_ip>[0-9a-fA-F:.]+)\s+port\s+(?P<port>\d+)"
)
_SSH_ACCEPTED_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>sshd(?:\[\d+\])?):\s+Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+"
    r"(?P<src_ip>[0-9a-fA-F:.]+)\s+port\s+(?P<port>\d+)"
)
_SUDO_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sudo(?:\[\d+\])?:\s+(?P<user>[^:\s]+)\s*:\s+.*?USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
_NGINX_RE = re.compile(
    r'^(?P<src_ip>[0-9a-fA-F:.]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"\s+(?P<status>\d{3})\s+(?P<bytes>\d+)'
)
_FLOW_KV_RE = re.compile(r"(\w+)=([^\s]+)")
_WEB_ATTACK_MARKERS = ("../", "..\\", "union select", "or 1=1", "<script", "/etc/passwd", "/etc/shadow")


def _safe_ip(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return str(ip_address(value.strip()))
    except ValueError:
        return None


def _event_hash(line_number: int, raw_line: str) -> str:
    return hashlib.sha256(f"{line_number}:{raw_line}".encode("utf-8", errors="replace")).hexdigest()


def _parse_ts(raw_ts: str | None) -> datetime:
    if not raw_ts:
        return datetime.now(UTC)
    try:
        cleaned = raw_ts.replace(":", " ", 1) if re.match(r"^\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:", raw_ts) else raw_ts
        dt = date_parser.parse(cleaned, default=datetime(datetime.now(UTC).year, 1, 1, tzinfo=UTC))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except Exception:
        return datetime.now(UTC)


def _parse_int(value: Any) -> int | None:
    try:
        return int(value) if value not in (None, "", "-") else None
    except (TypeError, ValueError):
        return None


def _normalize_json_obj(obj: dict[str, Any], line_no: int, raw: str, hint: str) -> NormalizedEvent:
    ts = _parse_ts(
        str(obj.get("timestamp") or obj.get("@timestamp") or obj.get("TimeCreated") or "")
    )
    event_id = _parse_int(obj.get("EventID") or obj.get("event_id"))
    src_ip = _safe_ip(str(obj.get("src_ip") or obj.get("IpAddress") or obj.get("source_ip") or ""))
    dst_ip = _safe_ip(str(obj.get("dst_ip") or obj.get("dest_ip") or obj.get("destination_ip") or ""))
    username = obj.get("username") or obj.get("SubjectUserName") or obj.get("user")
    host = obj.get("host") or obj.get("Computer") or obj.get("hostname")

    source_type = hint if hint in {"server", "auth", "network"} else "server"
    category = str(obj.get("category") or obj.get("event_type") or "structured_log")
    action = str(obj.get("action") or (f"win_event_{event_id}" if event_id else "json_event"))
    outcome = str(obj.get("outcome") or "unknown").lower()
    if outcome not in {"success", "failure", "unknown"}:
        outcome = "unknown"
    severity = str(obj.get("severity") or "low").lower()
    if severity not in {"low", "medium", "high", "critical"}:
        severity = "low"

    if event_id == 4672:
        source_type, category, severity, outcome = "auth", "privilege_assignment", "critical", "success"
    elif event_id == 4698:
        source_type, category, severity, outcome = "auth", "persistence", "high", "success"
    elif event_id == 4625:
        source_type, category, severity, outcome = "auth", "authentication", "high", "failure"
    elif event_id == 4624:
        source_type, category, outcome = "auth", "authentication", "success"
    elif obj.get("event_type") == "dns" or obj.get("dest_ip") or obj.get("dst_ip"):
        source_type = "network" if hint == "auto" else source_type

    return NormalizedEvent(
        line_number=line_no,
        event_timestamp=ts,
        source_type=source_type,
        category=category,
        action=action,
        outcome=outcome,
        severity=severity,
        src_ip=src_ip,
        src_port=_parse_int(obj.get("src_port")),
        dst_ip=dst_ip,
        dst_port=_parse_int(obj.get("dst_port") or obj.get("dest_port")),
        protocol=str(obj.get("protocol") or obj.get("proto")) if (obj.get("protocol") or obj.get("proto")) else None,
        username=str(username) if username else None,
        host=str(host) if host else None,
        process_name=str(obj.get("process_name") or obj.get("process")) if (obj.get("process_name") or obj.get("process")) else None,
        raw_message=raw,
        parsed_attributes=obj,
        event_hash=_event_hash(line_no, raw),
    )


def parse_log_content(
    *,
    text: str,
    extension: str,
    source_type_hint: str = "auto",
    max_line_length: int = 16_384,
) -> ParseResult:
    """Parse uploaded log text into normalized SecurityEvent DTOs."""
    events: list[NormalizedEvent] = []
    errors: list[str] = []
    failed = 0
    detected_format = "unknown"

    if extension == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames:
            return ParseResult("invalid_csv", "network", [], 1, ["CSV header row is missing."])
        detected_format = "CSV Flow / Log Export"
        for idx, row in enumerate(reader, start=2):
            raw = ",".join(str(v or "") for v in row.values())[:max_line_length]
            bytes_out = _parse_int(row.get("bytes_out") or row.get("bytes"))
            severity = "critical" if (bytes_out and bytes_out >= 1_000_000_000) else "low"
            events.append(
                NormalizedEvent(
                    line_number=idx,
                    event_timestamp=_parse_ts(row.get("timestamp") or row.get("ts")),
                    source_type="network" if source_type_hint == "auto" else source_type_hint,
                    category=row.get("category") or "network_flow",
                    action=row.get("action") or "flow_record",
                    outcome="success" if str(row.get("action", "")).upper() in {"ACCEPT", "ALLOW"} else "unknown",
                    severity=severity,
                    src_ip=_safe_ip(row.get("src_ip") or row.get("srcip")),
                    src_port=_parse_int(row.get("src_port") or row.get("srcport")),
                    dst_ip=_safe_ip(row.get("dst_ip") or row.get("dstip")),
                    dst_port=_parse_int(row.get("dst_port") or row.get("dstport")),
                    protocol=row.get("protocol") or row.get("proto"),
                    username=row.get("username") or None,
                    host=row.get("host") or None,
                    raw_message=raw,
                    parsed_attributes={k: v for k, v in row.items() if k is not None},
                    event_hash=_event_hash(idx, raw),
                )
            )
        return ParseResult(detected_format, "network" if source_type_hint == "auto" else source_type_hint, events, failed, errors)

    if extension == ".json":
        try:
            loaded = json.loads(text)
            items = loaded if isinstance(loaded, list) else [loaded]
            detected_format = "Structured JSON Event Export"
            for idx, item in enumerate(items, start=1):
                if not isinstance(item, dict):
                    failed += 1
                    errors.append(f"Item {idx}: expected JSON object.")
                    continue
                raw = json.dumps(item, ensure_ascii=False)[:max_line_length]
                events.append(_normalize_json_obj(item, idx, raw, source_type_hint))
            inferred = events[0].source_type if events else (source_type_hint if source_type_hint != "auto" else "server")
            return ParseResult(detected_format, inferred, events, failed, errors)
        except json.JSONDecodeError as exc:
            return ParseResult("invalid_json", "server", [], 1, [f"Invalid JSON syntax: {exc.msg}"])

    # Line-oriented parsing: JSONL, OpenSSH auth.log, Nginx combined, key=value flow logs
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if len(line) > max_line_length:
            failed += 1
            errors.append(f"Line {line_no}: exceeded maximum length ({max_line_length} bytes).")
            continue

        if line.startswith("{"):
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    detected_format = "JSONL Structured Telemetry"
                    events.append(_normalize_json_obj(obj, line_no, line, source_type_hint))
                    continue
            except json.JSONDecodeError:
                failed += 1
                errors.append(f"Line {line_no}: malformed JSONL object.")
                continue

        if (m := _SSH_FAILED_RE.match(line)) is not None:
            detected_format = "Linux OpenSSH / RFC 3164 Syslog"
            events.append(
                NormalizedEvent(
                    line_number=line_no,
                    event_timestamp=_parse_ts(m.group("ts")),
                    source_type="auth",
                    category="authentication",
                    action="ssh_login_failed",
                    outcome="failure",
                    severity="medium",
                    src_ip=_safe_ip(m.group("src_ip")),
                    src_port=_parse_int(m.group("port")),
                    username=m.group("user"),
                    host=m.group("host"),
                    process_name=m.group("proc"),
                    protocol="SSH",
                    raw_message=line,
                    parsed_attributes=m.groupdict(),
                    event_hash=_event_hash(line_no, line),
                )
            )
            continue

        if (m := _SSH_ACCEPTED_RE.match(line)) is not None:
            detected_format = "Linux OpenSSH / RFC 3164 Syslog"
            events.append(
                NormalizedEvent(
                    line_number=line_no,
                    event_timestamp=_parse_ts(m.group("ts")),
                    source_type="auth",
                    category="authentication",
                    action="ssh_login_accepted",
                    outcome="success",
                    severity="low",
                    src_ip=_safe_ip(m.group("src_ip")),
                    src_port=_parse_int(m.group("port")),
                    username=m.group("user"),
                    host=m.group("host"),
                    process_name=m.group("proc"),
                    protocol="SSH",
                    raw_message=line,
                    parsed_attributes=m.groupdict(),
                    event_hash=_event_hash(line_no, line),
                )
            )
            continue

        if (m := _SUDO_RE.match(line)) is not None:
            detected_format = "Linux OpenSSH / RFC 3164 Syslog"
            cmd = m.group("cmd")
            is_risky = any(tok in cmd.lower() for tok in ("pty", "/bin/sh", "/bin/bash", "nc ", "python"))
            events.append(
                NormalizedEvent(
                    line_number=line_no,
                    event_timestamp=_parse_ts(m.group("ts")),
                    source_type="auth",
                    category="privilege_escalation",
                    action="sudo_command",
                    outcome="success",
                    severity="critical" if is_risky else "medium",
                    username=m.group("user"),
                    host=m.group("host"),
                    process_name="sudo",
                    protocol="LOCAL",
                    raw_message=line,
                    parsed_attributes=m.groupdict(),
                    event_hash=_event_hash(line_no, line),
                )
            )
            continue

        if (m := _NGINX_RE.match(line)) is not None:
            detected_format = "Nginx / Apache Combined Access Log"
            req_path = m.group("path")
            lower_path = req_path.lower()
            is_attack = any(marker in lower_path for marker in _WEB_ATTACK_MARKERS)
            status_code = _parse_int(m.group("status"))
            events.append(
                NormalizedEvent(
                    line_number=line_no,
                    event_timestamp=_parse_ts(m.group("ts")),
                    source_type="server",
                    category="web_attack" if is_attack else "web_access",
                    action="suspicious_http_request" if is_attack else "http_request",
                    outcome="failure" if (status_code and status_code >= 400) else "success",
                    severity="high" if is_attack else "low",
                    src_ip=_safe_ip(m.group("src_ip")),
                    username=None if m.group("user") == "-" else m.group("user"),
                    http_method=m.group("method"),
                    http_path=req_path,
                    http_status=status_code,
                    protocol="HTTP",
                    process_name="nginx",
                    raw_message=line,
                    parsed_attributes=m.groupdict(),
                    event_hash=_event_hash(line_no, line),
                )
            )
            continue

        kv_pairs = dict(_FLOW_KV_RE.findall(line))
        if "src" in kv_pairs and "dst" in kv_pairs:
            detected_format = "Key-Value Firewall / Flow Log"
            bytes_out = _parse_int(kv_pairs.get("bytes_out") or kv_pairs.get("bytes"))
            events.append(
                NormalizedEvent(
                    line_number=line_no,
                    event_timestamp=_parse_ts(kv_pairs.get("ts") or kv_pairs.get("timestamp")),
                    source_type="network",
                    category="exfiltration" if (bytes_out and bytes_out >= 1_000_000_000) else "network_flow",
                    action="outbound_volume_spike" if (bytes_out and bytes_out >= 1_000_000_000) else "flow_record",
                    outcome="success" if line.upper().startswith("ACCEPT") else "failure" if line.upper().startswith("DROP") else "unknown",
                    severity="critical" if (bytes_out and bytes_out >= 1_000_000_000) else "low",
                    src_ip=_safe_ip(kv_pairs.get("src")),
                    dst_ip=_safe_ip(kv_pairs.get("dst")),
                    dst_port=_parse_int(kv_pairs.get("dpt")),
                    protocol=kv_pairs.get("proto"),
                    raw_message=line,
                    parsed_attributes=kv_pairs,
                    event_hash=_event_hash(line_no, line),
                )
            )
            continue

        failed += 1
        if len(errors) < 25:
            errors.append(f"Line {line_no}: unrecognized log format.")

    inferred = events[0].source_type if events else (source_type_hint if source_type_hint != "auto" else "server")
    return ParseResult(detected_format, inferred, events, failed, errors)
