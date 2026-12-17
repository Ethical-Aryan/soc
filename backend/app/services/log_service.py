"""Streaming log ingestion, validation, normalization & deduplication service.

Strictly decoupled from detection logic: NEVER generates fake incidents or
detection results during ingestion.
"""

import hashlib
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from fastapi import UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import BadRequestError, ConflictError, PayloadTooLargeError
from app.engine.parsers.streaming_parser import (
    InvalidRecord,
    StandardizedEvent,
    stream_parse_file,
)
from app.engine.validation.file_validator import (
    sanitize_filename,
    validate_extension,
    validate_first_chunk,
)
from app.models.entities import IngestionError, LogFile, SecurityEvent, User
from app.models.enums import AuditOutcome, EvidenceAction, LogFileStatus
from app.services.audit_service import write_audit_log, write_evidence_record

_STRUCTURED_EXTENSIONS = {".csv", ".json", ".jsonl", ".ndjson"}
_STREAM_CHUNK_BYTES = 64 * 1024
_DB_BATCH_SIZE = 500
_ERROR_SAMPLE_LIMIT = 100


async def _stream_upload_to_vault(
    upload: UploadFile,
    *,
    storage_dir: Path,
    extension: str,
    max_bytes: int,
) -> tuple[Path, str, str, int]:
    """Stream uploaded chunks directly to disk while hashing and enforcing size/magic limits."""
    storage_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="vg_ingest_", suffix=extension, dir=storage_dir)
    tmp_path = Path(tmp_name)
    hasher = hashlib.sha256()
    total_bytes = 0
    first_chunk_checked = False

    try:
        with os.fdopen(fd, "wb") as out_handle:
            while True:
                chunk = await upload.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                if not first_chunk_checked:
                    validate_first_chunk(chunk)
                    first_chunk_checked = True
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise PayloadTooLargeError(
                        f"Uploaded file exceeds maximum allowed size of {max_bytes} bytes."
                    )
                hasher.update(chunk)
                out_handle.write(chunk)

        if not first_chunk_checked or total_bytes == 0:
            raise BadRequestError("Uploaded file is empty.")

        # Validate UTF-8 readability from leading bytes without buffering entire file
        with tmp_path.open("rb") as verify_handle:
            sample = verify_handle.read(65_536)
            try:
                sample.decode("utf-8-sig")
            except UnicodeDecodeError:
                # Handle valid multibyte UTF-8 split at 64 KB boundary
                trimmed = sample[:-4] if len(sample) == 65_536 else sample
                try:
                    trimmed.decode("utf-8-sig")
                except UnicodeDecodeError as exc:
                    raise BadRequestError("Log file must be valid UTF-8 encoded text.") from exc

        storage_key = f"{uuid4()}{extension}"
        final_path = storage_dir / storage_key
        os.replace(tmp_path, final_path)
        return final_path, storage_key, hasher.hexdigest(), total_bytes
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _flush_event_batch(
    db: Session,
    batch: list[StandardizedEvent],
    *,
    log_file_id,
    workspace_id: str,
    seen_hashes_in_file: set[str],
) -> tuple[int, int, datetime | None, datetime | None]:
    """Deduplicate against existing workspace DB hashes and flush valid events in one batch."""
    if not batch:
        return 0, 0, None, None

    candidate_hashes = [ev.event_hash for ev in batch]
    existing_hashes = set(
        db.scalars(
            select(SecurityEvent.event_hash).where(
                SecurityEvent.workspace_id == workspace_id,
                SecurityEvent.event_hash.in_(candidate_hashes),
            )
        ).all()
    )

    to_insert: list[SecurityEvent] = []
    valid_count = 0
    duplicate_count = 0
    min_ts: datetime | None = None
    max_ts: datetime | None = None

    for ev in batch:
        if ev.event_hash in seen_hashes_in_file or ev.event_hash in existing_hashes:
            duplicate_count += 1
            continue
        seen_hashes_in_file.add(ev.event_hash)
        valid_count += 1
        if min_ts is None or ev.timestamp < min_ts:
            min_ts = ev.timestamp
        if max_ts is None or ev.timestamp > max_ts:
            max_ts = ev.timestamp
        to_insert.append(
            SecurityEvent(
                workspace_id=workspace_id,
                event_id=ev.event_id,
                log_file_id=log_file_id,
                line_number=ev.line_number,
                event_timestamp=ev.timestamp,
                source_type=ev.source_type,
                event_type=ev.event_type,
                category=ev.category,
                action=ev.action,
                status=ev.status,
                outcome=ev.outcome,
                severity=ev.severity,
                src_ip=ev.source_ip,
                src_port=ev.source_port,
                dst_ip=ev.destination_ip,
                dst_port=ev.destination_port,
                protocol=ev.protocol,
                username=ev.username,
                host=ev.hostname,
                process_name=ev.process_name,
                http_method=ev.http_method,
                http_path=ev.http_path,
                http_status=ev.http_status,
                raw_message=ev.raw_log,
                source_file=ev.source_file,
                missing_fields=ev.missing_fields,
                parsed_attributes=ev.parsed_attributes,
                event_hash=ev.event_hash,
            )
        )

    if to_insert:
        db.add_all(to_insert)
        db.flush()
    return valid_count, duplicate_count, min_ts, max_ts


def _format_label(extension: str) -> str:
    if extension == ".csv":
        return "CSV Security Log"
    if extension in {".jsonl", ".ndjson"}:
        return "JSONL / NDJSON Stream"
    return "JSON Structured Log"


def _source_type_from_category(category: str) -> str:
    if category in {"authentication", "windows_security"}:
        return "auth"
    if category == "network_firewall":
        return "network"
    if category in {"linux_system", "web_server"}:
        return "server"
    return "auto"


async def ingest_log_file(
    db: Session,
    *,
    upload: UploadFile,
    log_category: str,
    actor: User,
    settings: Settings,
    request_id: str,
    ip_address: str | None = None,
) -> tuple[LogFile, list[IngestionError]]:
    """Stream, validate, hash, preserve, parse, normalize & store security events."""
    safe_name = sanitize_filename(upload.filename)
    allowed = settings.allowed_extensions_set & _STRUCTURED_EXTENSIONS
    if not allowed:
        allowed = _STRUCTURED_EXTENSIONS
    ext = validate_extension(safe_name, allowed)

    storage_dir = Path(settings.evidence_storage_dir)
    final_path, storage_key, sha256_hash, size_bytes = await _stream_upload_to_vault(
        upload,
        storage_dir=storage_dir,
        extension=ext,
        max_bytes=settings.max_upload_size_bytes,
    )

    duplicate = db.scalar(
        select(LogFile).where(
            LogFile.workspace_id == actor.workspace_id,
            LogFile.sha256_hash == sha256_hash,
        )
    )
    if duplicate is not None:
        final_path.unlink(missing_ok=True)
        write_audit_log(
            db,
            action="LOG_UPLOAD_DUPLICATE",
            resource_type="log_file",
            resource_id=str(duplicate.id),
            actor_id=actor.id,
            workspace_id=actor.workspace_id,
            outcome=AuditOutcome.DENIED,
            request_id=request_id,
            method="POST",
            path="/api/logs/upload",
            status_code=409,
            ip_address=ip_address,
            details={"filename": safe_name, "sha256_hash": sha256_hash},
        )
        db.commit()
        raise ConflictError(
            "An identical log file (matching SHA-256 hash) has already been ingested.",
            details={"existing_log_file_id": str(duplicate.id), "sha256_hash": sha256_hash},
        )

    log_file = LogFile(
        workspace_id=actor.workspace_id,
        uploaded_by_id=actor.id,
        original_filename=safe_name,
        storage_key=storage_key,
        source_type=_source_type_from_category(log_category),
        log_category=log_category,
        format_detected=_format_label(ext),
        mime_type=(upload.content_type or "text/plain")[:128],
        size_bytes=size_bytes,
        sha256_hash=sha256_hash,
        status=LogFileStatus.PARSING.value,
    )
    db.add(log_file)
    db.flush()

    write_evidence_record(
        db,
        action=EvidenceAction.UPLOADED,
        integrity_hash=sha256_hash,
        workspace_id=actor.workspace_id,
        log_file_id=log_file.id,
        actor_id=actor.id,
        ip_address=ip_address,
        details={
            "original_filename": safe_name,
            "size_bytes": size_bytes,
            "log_category": log_category,
        },
    )
    write_evidence_record(
        db,
        action=EvidenceAction.VALIDATED,
        integrity_hash=sha256_hash,
        workspace_id=actor.workspace_id,
        log_file_id=log_file.id,
        actor_id=actor.id,
        ip_address=ip_address,
        details={"format": _format_label(ext), "magic_byte_check": "passed"},
    )

    total_records = 0
    valid_records = 0
    invalid_records = 0
    duplicate_records = 0
    csv_injection_warnings = 0
    seen_hashes_in_file: set[str] = set()
    event_batch: list[StandardizedEvent] = []
    error_batch: list[IngestionError] = []
    error_samples: list[IngestionError] = []
    detected_types: dict[str, int] = {}
    min_ts: datetime | None = None
    max_ts: datetime | None = None

    for item in stream_parse_file(
        final_path,
        extension=ext,
        source_file=safe_name,
        category_hint=log_category,
        max_line_length=settings.max_log_line_length,
    ):
        total_records += 1
        if isinstance(item, InvalidRecord):
            invalid_records += 1
            err_row = IngestionError(
                log_file_id=log_file.id,
                record_number=item.record_number,
                error_code=item.error_code,
                error_message=item.error_message,
                raw_record=item.raw_record,
                missing_fields=item.missing_fields,
            )
            error_batch.append(err_row)
            if len(error_samples) < _ERROR_SAMPLE_LIMIT:
                error_samples.append(err_row)
            if len(error_batch) >= _DB_BATCH_SIZE:
                db.add_all(error_batch)
                db.flush()
                error_batch.clear()
            continue

        if item.csv_injection_detected:
            csv_injection_warnings += 1
        detected_types[item.event_type] = detected_types.get(item.event_type, 0) + 1
        event_batch.append(item)

        if len(event_batch) >= _DB_BATCH_SIZE:
            v_cnt, d_cnt, b_min, b_max = _flush_event_batch(
                db,
                event_batch,
                log_file_id=log_file.id,
                workspace_id=actor.workspace_id,
                seen_hashes_in_file=seen_hashes_in_file,
            )
            valid_records += v_cnt
            duplicate_records += d_cnt
            if b_min and (min_ts is None or b_min < min_ts):
                min_ts = b_min
            if b_max and (max_ts is None or b_max > max_ts):
                max_ts = b_max
            event_batch.clear()

    if event_batch:
        v_cnt, d_cnt, b_min, b_max = _flush_event_batch(
            db,
            event_batch,
            log_file_id=log_file.id,
            workspace_id=actor.workspace_id,
            seen_hashes_in_file=seen_hashes_in_file,
        )
        valid_records += v_cnt
        duplicate_records += d_cnt
        if b_min and (min_ts is None or b_min < min_ts):
            min_ts = b_min
        if b_max and (max_ts is None or b_max > max_ts):
            max_ts = b_max

    if error_batch:
        db.add_all(error_batch)
        db.flush()

    dominant_type = (
        max(detected_types, key=detected_types.get)  # type: ignore[arg-type]
        if detected_types
        else log_category
    )
    log_file.log_category = dominant_type if log_category == "auto" else log_category
    log_file.source_type = _source_type_from_category(log_file.log_category)
    log_file.total_records = total_records
    log_file.valid_records = valid_records
    log_file.invalid_records = invalid_records
    log_file.duplicate_records = duplicate_records
    log_file.csv_injection_warnings = csv_injection_warnings
    log_file.parsed_event_count = valid_records
    log_file.failed_line_count = invalid_records
    log_file.time_range_start = min_ts
    log_file.time_range_end = max_ts
    log_file.processed_at = datetime.now(UTC)

    if valid_records == 0 and duplicate_records == 0:
        log_file.status = LogFileStatus.FAILED.value
        log_file.error_detail = (
            error_samples[0].error_message if error_samples else "No valid records parsed."
        )
        audit_action = "LOG_INGEST_FAILED"
        audit_outcome = AuditOutcome.ERROR
    elif invalid_records > 0:
        log_file.status = LogFileStatus.PARTIAL.value
        log_file.error_detail = (
            f"{invalid_records} record(s) failed schema validation and were preserved in ingestion_errors."
        )
        audit_action = "LOG_INGEST_PARTIAL"
        audit_outcome = AuditOutcome.SUCCESS
    else:
        log_file.status = LogFileStatus.COMPLETED.value
        audit_action = "LOG_INGEST_COMPLETED"
        audit_outcome = AuditOutcome.SUCCESS

    write_evidence_record(
        db,
        action=EvidenceAction.PARSED,
        integrity_hash=sha256_hash,
        workspace_id=actor.workspace_id,
        log_file_id=log_file.id,
        actor_id=actor.id,
        ip_address=ip_address,
        details={
            "total_records": total_records,
            "valid_records": valid_records,
            "invalid_records": invalid_records,
            "duplicate_records": duplicate_records,
            "csv_injection_warnings": csv_injection_warnings,
            "detections_triggered": False,
        },
    )
    write_audit_log(
        db,
        action=audit_action,
        resource_type="log_file",
        resource_id=str(log_file.id),
        actor_id=actor.id,
        workspace_id=actor.workspace_id,
        outcome=audit_outcome,
        request_id=request_id,
        method="POST",
        path="/api/logs/upload",
        status_code=201,
        ip_address=ip_address,
        details={
            "filename": safe_name,
            "category": log_file.log_category,
            "total_records": total_records,
            "valid_records": valid_records,
            "invalid_records": invalid_records,
            "duplicate_records": duplicate_records,
        },
    )
    db.commit()
    db.refresh(log_file)
    for err in error_samples:
        db.refresh(err)
    return log_file, error_samples
