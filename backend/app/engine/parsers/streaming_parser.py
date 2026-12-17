"""Streaming CSV, JSON-array, and JSONL/NDJSON security log ingestion engine.

Processes records lazily with bounded O(1) memory per record, never discarding
invalid rows silently and never generating fake detection findings.
"""

import csv
import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from app.engine.normalizers.field_normalizer import (
    compute_event_fingerprint,
    generate_event_id,
    has_csv_formula_prefix,
    normalize_action,
    normalize_event_type,
    normalize_hostname,
    normalize_ip,
    normalize_severity,
    normalize_status,
    normalize_timestamp_utc,
    normalize_username,
)

# Canonical key aliases across CSV and JSON sources
_TS_KEYS = ("timestamp", "@timestamp", "time", "event_time", "timecreated", "date", "ts")
_SRC_IP_KEYS = ("source_ip", "src_ip", "srcip", "client_ip", "remote_addr", "ipaddress", "ip")
_DST_IP_KEYS = ("destination_ip", "dst_ip", "dstip", "dest_ip", "server_ip", "target_ip")
_SRC_PORT_KEYS = ("source_port", "src_port", "srcport", "client_port")
_DST_PORT_KEYS = ("destination_port", "dst_port", "dstport", "dest_port", "server_port")
_USER_KEYS = ("username", "user", "subjectusername", "targetusername", "account", "actor")
_HOST_KEYS = ("hostname", "host", "computer", "computername", "server", "device", "node")
_EVENT_TYPE_KEYS = ("event_type", "log_category", "category", "source_type", "log_type")
_ACTION_KEYS = ("action", "event_action", "activity", "operation", "command", "method")
_STATUS_KEYS = ("status", "outcome", "result", "disposition", "verdict")
_SEVERITY_KEYS = ("severity", "level", "priority", "log_level")
_PROTO_KEYS = ("protocol", "proto")
_PROC_KEYS = ("process_name", "process", "program", "service", "app")
_HTTP_METHOD_KEYS = ("http_method", "method", "request_method")
_HTTP_PATH_KEYS = ("http_path", "path", "url", "uri", "request_uri", "request")
_HTTP_STATUS_KEYS = ("http_status", "status_code", "response_code")
_WIN_EVENT_ID_KEYS = ("eventid", "event_id", "win_event_id")
_RAW_KEYS = ("raw_log", "raw_message", "message", "msg")


@dataclass(frozen=True, slots=True)
class StandardizedEvent:
    event_id: str
    line_number: int
    timestamp: datetime
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    protocol: str | None
    username: str | None
    hostname: str | None
    event_type: str
    source_type: str  # compatibility mapping: auth | server | network
    category: str
    action: str
    status: str  # success | failure | blocked | unknown
    outcome: str  # success | failure | unknown
    severity: str
    process_name: str | None
    http_method: str | None
    http_path: str | None
    http_status: int | None
    raw_log: str
    source_file: str
    event_hash: str
    missing_fields: list[str]
    parsed_attributes: dict[str, Any] = field(default_factory=dict)
    csv_injection_detected: bool = False


@dataclass(frozen=True, slots=True)
class InvalidRecord:
    record_number: int
    error_code: str
    error_message: str
    raw_record: str
    missing_fields: list[str] = field(default_factory=list)


def _lookup(lower_map: dict[str, Any], candidates: tuple[str, ...]) -> Any:
    for key in candidates:
        if key in lower_map and lower_map[key] not in (None, ""):
            return lower_map[key]
    return None


def _parse_port(raw: Any, field_name: str) -> tuple[int | None, str | None]:
    if raw is None or str(raw).strip() in {"", "-", "null", "None"}:
        return None, None
    try:
        port = int(str(raw).strip())
        if not (0 <= port <= 65535):
            return None, f"{field_name} out of valid range (0-65535): {port}."
        return port, None
    except ValueError:
        return None, f"Invalid integer for {field_name}: '{str(raw)[:32]}'."


def _parse_int(raw: Any) -> int | None:
    if raw is None or str(raw).strip() in {"", "-", "null", "None"}:
        return None
    try:
        return int(str(raw).strip())
    except ValueError:
        return None


def infer_event_type(lower_map: dict[str, Any], category_hint: str) -> str:
    """Detect canonical log category from explicit hint or field signatures."""
    if category_hint and category_hint != "auto":
        return normalize_event_type(category_hint, category_hint)

    explicit = _lookup(lower_map, _EVENT_TYPE_KEYS)
    if explicit is not None:
        normalized = normalize_event_type(explicit, "")
        if normalized:
            return normalized

    if _lookup(lower_map, _WIN_EVENT_ID_KEYS) is not None or "subjectusername" in lower_map:
        return "windows_security"
    if _lookup(lower_map, _HTTP_PATH_KEYS) is not None or "user_agent" in lower_map:
        return "web_server"
    if _lookup(lower_map, _DST_IP_KEYS) is not None and _lookup(lower_map, _DST_PORT_KEYS) is not None:
        return "network_firewall"
    if any(k in lower_map for k in ("sshd", "auth_method", "mfa", "login_result")):
        return "authentication"
    if any(k in lower_map for k in ("systemd", "facility", "unit", "pid", "kernel")):
        return "linux_system"
    return "authentication" if _lookup(lower_map, _USER_KEYS) else "linux_system"


def _to_legacy_source_type(event_type: str) -> str:
    if event_type in {"authentication", "windows_security"}:
        return "auth"
    if event_type == "network_firewall":
        return "network"
    return "server"


def normalize_record(
    record: dict[str, Any],
    *,
    record_number: int,
    raw_log: str,
    source_file: str,
    category_hint: str,
    max_line_length: int,
) -> StandardizedEvent | InvalidRecord:
    """Validate and transform one raw CSV/JSON dictionary into a StandardizedEvent."""
    if len(raw_log) > max_line_length:
        return InvalidRecord(
            record_number=record_number,
            error_code="RECORD_TOO_LARGE",
            error_message=f"Record exceeded maximum length of {max_line_length} bytes.",
            raw_record=raw_log[:512],
        )

    lower_map = {str(k).strip().lower(): v for k, v in record.items() if k is not None}

    # Check CSV/formula injection markers (flag without mutating raw evidence!)
    csv_injection = any(has_csv_formula_prefix(v) for v in record.values())

    # 1. Timestamp (required)
    raw_ts = _lookup(lower_map, _TS_KEYS)
    ts_utc, ts_err = normalize_timestamp_utc(raw_ts)
    if ts_utc is None:
        return InvalidRecord(
            record_number=record_number,
            error_code="INVALID_TIMESTAMP" if raw_ts is not None else "MISSING_TIMESTAMP",
            error_message=ts_err or "Timestamp is required.",
            raw_record=raw_log[:2000],
            missing_fields=["timestamp"] if raw_ts is None else [],
        )

    # 2. Validate IPs (reject malformed IPs rather than silently storing bad strings)
    src_ip, src_err = normalize_ip(_lookup(lower_map, _SRC_IP_KEYS))
    dst_ip, dst_err = normalize_ip(_lookup(lower_map, _DST_IP_KEYS))
    if src_err or dst_err:
        return InvalidRecord(
            record_number=record_number,
            error_code="INVALID_IP_ADDRESS",
            error_message=src_err or dst_err or "Malformed IP address.",
            raw_record=raw_log[:2000],
        )

    # 3. Validate ports
    src_port, sp_err = _parse_port(_lookup(lower_map, _SRC_PORT_KEYS), "source_port")
    dst_port, dp_err = _parse_port(_lookup(lower_map, _DST_PORT_KEYS), "destination_port")
    if sp_err or dp_err:
        return InvalidRecord(
            record_number=record_number,
            error_code="INVALID_PORT",
            error_message=sp_err or dp_err or "Malformed port number.",
            raw_record=raw_log[:2000],
        )

    # 4. Canonicalize remaining fields
    event_type = infer_event_type(lower_map, category_hint)
    win_event_id = _parse_int(_lookup(lower_map, _WIN_EVENT_ID_KEYS))
    username = normalize_username(_lookup(lower_map, _USER_KEYS))
    hostname = normalize_hostname(_lookup(lower_map, _HOST_KEYS))
    http_method_raw = _lookup(lower_map, _HTTP_METHOD_KEYS)
    http_method = str(http_method_raw).strip().upper()[:16] if (http_method_raw and event_type == "web_server") else None
    http_path_raw = _lookup(lower_map, _HTTP_PATH_KEYS)
    http_path = str(http_path_raw).strip()[:2048] if http_path_raw else None
    http_status = _parse_int(_lookup(lower_map, _HTTP_STATUS_KEYS)) if event_type == "web_server" else None

    raw_action = _lookup(lower_map, _ACTION_KEYS)
    if win_event_id is not None and raw_action is None:
        action = f"win_event_{win_event_id}"
    elif event_type == "web_server" and http_method:
        action = normalize_action(f"http_{http_method}")
    else:
        action = normalize_action(raw_action, fallback=f"{event_type}_event")

    raw_status = _lookup(lower_map, _STATUS_KEYS)
    if event_type == "windows_security" and win_event_id in {4625, 4771}:
        status = "failure"
    elif event_type == "windows_security" and win_event_id in {4624, 4672, 4688, 4698, 4720}:
        status = "success"
    else:
        status = normalize_status(raw_status, http_status=http_status)

    severity = normalize_severity(
        _lookup(lower_map, _SEVERITY_KEYS),
        event_type=event_type,
        action=action,
        status=status,
        event_id_num=win_event_id,
        http_path=http_path,
    )

    # Identify missing optional/recommended schema fields honestly
    missing_fields: list[str] = []
    if source_ip_required(event_type) and src_ip is None:
        missing_fields.append("source_ip")
    if event_type == "network_firewall" and dst_ip is None:
        missing_fields.append("destination_ip")
    if event_type in {"authentication", "windows_security"} and username is None:
        missing_fields.append("username")
    if hostname is None:
        missing_fields.append("hostname")
    if raw_status is None and http_status is None and status == "unknown":
        missing_fields.append("status")

    protocol_raw = _lookup(lower_map, _PROTO_KEYS)
    protocol = str(protocol_raw).strip().upper()[:32] if protocol_raw else None
    process_raw = _lookup(lower_map, _PROC_KEYS)
    process_name = str(process_raw).strip()[:128] if process_raw else None

    preserved_raw = raw_log.strip()
    if not preserved_raw:
        preserved_raw = str(_lookup(lower_map, _RAW_KEYS) or "")

    event_hash = compute_event_fingerprint(
        timestamp_utc=ts_utc,
        source_ip=src_ip,
        destination_ip=dst_ip,
        username=username,
        hostname=hostname,
        event_type=event_type,
        action=action,
        status=status,
        raw_log=preserved_raw,
    )

    return StandardizedEvent(
        event_id=generate_event_id(),
        line_number=record_number,
        timestamp=ts_utc,
        source_ip=src_ip,
        destination_ip=dst_ip,
        source_port=src_port,
        destination_port=dst_port,
        protocol=protocol,
        username=username,
        hostname=hostname,
        event_type=event_type,
        source_type=_to_legacy_source_type(event_type),
        category=event_type,
        action=action,
        status=status,
        outcome="failure" if status in {"failure", "blocked"} else status,
        severity=severity,
        process_name=process_name,
        http_method=http_method,
        http_path=http_path,
        http_status=http_status,
        raw_log=preserved_raw,
        source_file=source_file,
        event_hash=event_hash,
        missing_fields=missing_fields,
        parsed_attributes={
            str(k): (v if isinstance(v, (str, int, float, bool)) or v is None else str(v))
            for k, v in record.items()
            if k is not None
        },
        csv_injection_detected=csv_injection,
    )


def source_ip_required(event_type: str) -> bool:
    return event_type in {"authentication", "web_server", "network_firewall"}


def iter_csv_records(
    file_path: Path,
    *,
    source_file: str,
    category_hint: str,
    max_line_length: int,
) -> Iterator[StandardizedEvent | InvalidRecord]:
    """Stream CSV rows lazily from disk without loading the file into memory."""
    prev_limit = csv.field_size_limit()
    csv.field_size_limit(max(prev_limit, max_line_length * 4))
    try:
        with file_path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle)
            try:
                header = next(reader)
            except StopIteration:
                yield InvalidRecord(1, "EMPTY_CSV", "CSV file contains no header row.", "")
                return

            cleaned_header = [h.strip() for h in header]
            if not any(cleaned_header):
                yield InvalidRecord(1, "INVALID_HEADER", "CSV header row is empty.", ",".join(header))
                return

            expected_cols = len(cleaned_header)
            row_num = 1
            while True:
                row_num += 1
                try:
                    row = next(reader)
                except StopIteration:
                    break
                except csv.Error as exc:
                    yield InvalidRecord(
                        record_number=row_num,
                        error_code="MALFORMED_CSV_ROW",
                        error_message=f"CSV parsing error: {exc}",
                        raw_record="",
                    )
                    continue
                if not row or all(not cell.strip() for cell in row):
                    continue
                raw_line = ",".join(row)
                if len(row) != expected_cols:
                    yield InvalidRecord(
                        record_number=row_num,
                        error_code="MALFORMED_CSV_ROW",
                        error_message=f"Expected {expected_cols} columns, received {len(row)}.",
                        raw_record=raw_line[:2000],
                    )
                    continue
                record_dict = dict(zip(cleaned_header, row, strict=True))
                yield normalize_record(
                    record_dict,
                    record_number=row_num,
                    raw_log=raw_line,
                    source_file=source_file,
                    category_hint=category_hint,
                    max_line_length=max_line_length,
                )
    finally:
        csv.field_size_limit(prev_limit)


def _iter_json_array_stream(
    handle,
    *,
    chunk_size: int = 65_536,
) -> Iterator[tuple[int, Any] | InvalidRecord]:
    """Incrementally decode items from a JSON array (or single/wrapped object) using stdlib."""
    decoder = json.JSONDecoder()
    buffer = handle.read(chunk_size)
    pos = 0

    def _refill() -> bool:
        nonlocal buffer, pos
        more = handle.read(chunk_size)
        if not more:
            return False
        buffer = buffer[pos:] + more
        pos = 0
        return True

    def _skip_ws() -> None:
        nonlocal pos
        while True:
            while pos < len(buffer) and buffer[pos].isspace():
                pos += 1
            if pos < len(buffer) or not _refill():
                return

    _skip_ws()
    if pos >= len(buffer):
        yield InvalidRecord(1, "EMPTY_JSON", "JSON file contains no data.", "")
        return

    first = buffer[pos]
    # Single JSON object or wrapped {"events": [...] } / {"records": [...] } / {"logs": [...] }
    if first == "{":
        import re as _re

        wrap_match = _re.search(
            r'"(?:events|Events|records|Records|logs)"\s*:\s*\[',
            buffer[pos : pos + 4096],
        )
        if wrap_match is not None:
            pos += wrap_match.end() - 1  # position directly at '[' to stream array incrementally
        else:
            # Flat single-object JSON: bounded read (max 1 MB) to prevent OOM on malformed payloads
            chunks = [buffer[pos:]]
            total_len = len(chunks[0])
            while total_len <= 1_048_576:
                more = handle.read(chunk_size)
                if not more:
                    break
                chunks.append(more)
                total_len += len(more)
            if total_len > 1_048_576:
                yield InvalidRecord(
                    1,
                    "RECORD_TOO_LARGE",
                    "Unwrapped single JSON object exceeded 1 MB streaming limit.",
                    chunks[0][:500],
                )
                return
            rest = "".join(chunks)
            try:
                obj = json.loads(rest)
            except json.JSONDecodeError as exc:
                yield InvalidRecord(1, "INVALID_JSON", f"Malformed JSON: {exc.msg}.", rest[:500])
                return
            if isinstance(obj, dict):
                for wrap_key in ("events", "Events", "records", "Records", "logs"):
                    if wrap_key in obj and isinstance(obj[wrap_key], list):
                        for idx, item in enumerate(obj[wrap_key], start=1):
                            yield (idx, item)
                        return
            yield (1, obj)
            return

    if buffer[pos] != "[":
        yield InvalidRecord(
            1,
            "INVALID_JSON_SCHEMA",
            "JSON root must be an array of event objects or a single event object.",
            buffer[pos : pos + 200],
        )
        return

    pos += 1  # consume '['
    idx = 0
    while True:
        _skip_ws()
        if pos >= len(buffer):
            yield InvalidRecord(idx + 1, "TRUNCATED_JSON", "Unexpected EOF inside JSON array.", "")
            return
        if buffer[pos] == "]":
            return
        idx += 1
        while True:
            try:
                item, end = decoder.raw_decode(buffer, pos)
                pos = end
                yield (idx, item)
                break
            except json.JSONDecodeError as exc:
                if not _refill():
                    yield InvalidRecord(
                        idx,
                        "INVALID_JSON_ELEMENT",
                        f"Malformed JSON object at element {idx}: {exc.msg}.",
                        buffer[pos : pos + 500],
                    )
                    return

        _skip_ws()
        if pos < len(buffer) and buffer[pos] == ",":
            pos += 1
            continue
        if pos < len(buffer) and buffer[pos] == "]":
            return
        yield InvalidRecord(
            idx,
            "INVALID_JSON_SEPARATOR",
            f"Expected ',' or ']' after element {idx}.",
            buffer[pos : pos + 200],
        )
        return


def iter_json_records(
    file_path: Path,
    *,
    extension: str,
    source_file: str,
    category_hint: str,
    max_line_length: int,
) -> Iterator[StandardizedEvent | InvalidRecord]:
    """Stream JSON array or JSONL/NDJSON objects lazily from disk."""
    with file_path.open("r", encoding="utf-8-sig") as handle:
        if extension in {".jsonl", ".ndjson"}:
            for line_no, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                if len(stripped) > max_line_length:
                    yield InvalidRecord(
                        line_no,
                        "RECORD_TOO_LARGE",
                        f"Line exceeded maximum length of {max_line_length} bytes.",
                        stripped[:512],
                    )
                    continue
                try:
                    item = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    yield InvalidRecord(
                        line_no,
                        "INVALID_JSONL",
                        f"Malformed JSON line: {exc.msg}.",
                        stripped[:2000],
                    )
                    continue
                if not isinstance(item, dict):
                    yield InvalidRecord(
                        line_no,
                        "INVALID_RECORD_TYPE",
                        "Each JSONL line must be a JSON object.",
                        stripped[:500],
                    )
                    continue
                yield normalize_record(
                    item,
                    record_number=line_no,
                    raw_log=stripped,
                    source_file=source_file,
                    category_hint=category_hint,
                    max_line_length=max_line_length,
                )
            return

        for entry in _iter_json_array_stream(handle):
            if isinstance(entry, InvalidRecord):
                yield entry
                continue
            idx, item = entry
            if not isinstance(item, dict):
                yield InvalidRecord(
                    idx,
                    "INVALID_RECORD_TYPE",
                    f"Element {idx} must be a JSON object.",
                    str(item)[:500],
                )
                continue
            raw_json = json.dumps(item, ensure_ascii=False)
            yield normalize_record(
                item,
                record_number=idx,
                raw_log=raw_json,
                source_file=source_file,
                category_hint=category_hint,
                max_line_length=max_line_length,
            )


def stream_parse_file(
    file_path: Path,
    *,
    extension: str,
    source_file: str,
    category_hint: str,
    max_line_length: int,
) -> Iterator[StandardizedEvent | InvalidRecord]:
    """Dispatch streaming parser based on validated file extension."""
    if extension == ".csv":
        yield from iter_csv_records(
            file_path,
            source_file=source_file,
            category_hint=category_hint,
            max_line_length=max_line_length,
        )
    elif extension in {".json", ".jsonl", ".ndjson"}:
        yield from iter_json_records(
            file_path,
            extension=extension,
            source_file=source_file,
            category_hint=category_hint,
            max_line_length=max_line_length,
        )
    else:
        yield InvalidRecord(
            1,
            "UNSUPPORTED_FORMAT",
            f"Extension '{extension}' is not supported by the structured CSV/JSON ingestion engine.",
            "",
        )
