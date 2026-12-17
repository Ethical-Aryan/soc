"""Secure uploaded file validation and SHA-256 integrity hashing."""

import hashlib
import re
from pathlib import Path

from app.core.exceptions import BadRequestError

_FILENAME_SAFE_RE = re.compile(r"[^A-Za-z0-9._\-]")
_BLOCKED_MAGIC_PREFIXES = (
    b"MZ",  # Windows PE executable
    b"\x7fELF",  # Linux ELF binary
    b"%PDF-",  # PDF document
    b"\x89PNG\r\n\x1a\n",  # PNG image
    b"\xff\xd8\xff",  # JPEG image
    b"PK\x03\x04",  # ZIP/Office archive
    b"\x1f\x8b",  # GZIP archive
)


def sanitize_filename(raw_filename: str | None) -> str:
    """Strip directory traversal, null bytes, and unsafe characters from upload name."""
    if not raw_filename:
        return "evidence.log"
    base = raw_filename.replace("\\", "/").split("/")[-1]
    base = base.replace("\x00", "")
    cleaned = _FILENAME_SAFE_RE.sub("_", base).strip("._")
    return cleaned[:180] or "evidence.log"


def validate_extension(filename: str, allowed_extensions: set[str]) -> str:
    """Validate file extension against explicit allowlist."""
    ext = Path(filename).suffix.lower()
    if not ext or ext not in allowed_extensions:
        allowed_list = ", ".join(sorted(allowed_extensions))
        raise BadRequestError(
            f"Unsupported log file extension '{ext or '(none)'}'. Allowed: {allowed_list}."
        )
    return ext


def validate_first_chunk(first_chunk: bytes) -> None:
    """Validate leading bytes of a streamed upload against binary/archive signatures."""
    if not first_chunk:
        raise BadRequestError("Uploaded file is empty.")

    for magic in _BLOCKED_MAGIC_PREFIXES:
        if first_chunk.startswith(magic):
            raise BadRequestError(
                "Binary or archive file signature rejected. Upload CSV or JSON text logs only."
            )

    if b"\x00" in first_chunk[:4096]:
        raise BadRequestError("File contains null bytes and cannot be validated as text logs.")


def validate_text_payload(content: bytes) -> str:
    """Reject disguised binaries and decode UTF-8 safely."""
    validate_first_chunk(content)
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BadRequestError("Log file must be valid UTF-8 encoded text.") from exc


def compute_sha256(content: bytes) -> str:
    """Compute SHA-256 hex digest over immutable raw evidence bytes."""
    return hashlib.sha256(content).hexdigest()
