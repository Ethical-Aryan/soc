"""Shared string enumerations for ORM columns and Pydantic schemas."""

from enum import StrEnum


class UserRole(StrEnum):
    ADMIN = "admin"
    LEAD_INVESTIGATOR = "lead_investigator"
    ANALYST = "analyst"
    VIEWER = "viewer"


class SourceType(StrEnum):
    SERVER = "server"
    AUTH = "auth"
    NETWORK = "network"
    AUTO = "auto"


class LogCategory(StrEnum):
    AUTO = "auto"
    AUTHENTICATION = "authentication"
    LINUX_SYSTEM = "linux_system"
    WINDOWS_SECURITY = "windows_security"
    WEB_SERVER = "web_server"
    NETWORK_FIREWALL = "network_firewall"


class LogFileStatus(StrEnum):
    UPLOADED = "uploaded"
    VALIDATING = "validating"
    PARSING = "parsing"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class NormalizedStatus(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    BLOCKED = "blocked"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"


class IncidentEventRole(StrEnum):
    TRIGGER = "trigger"
    SUPPORTING = "supporting"
    CONTEXT = "context"


class ReportFormat(StrEnum):
    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"


class ReportStatus(StrEnum):
    DRAFT = "draft"
    FINALIZED = "finalized"


class EvidenceAction(StrEnum):
    UPLOADED = "uploaded"
    VALIDATED = "validated"
    PARSED = "parsed"
    ANALYZED = "analyzed"
    VIEWED = "viewed"
    DOWNLOADED = "downloaded"
    REPORT_GENERATED = "report_generated"
    INTEGRITY_VERIFIED = "integrity_verified"


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    DENIED = "denied"
    ERROR = "error"


class DetectionStatus(StrEnum):
    NEW = "new"
    UNDER_INVESTIGATION = "under_investigation"
    CONFIRMED = "confirmed"
    BENIGN = "benign"
    FALSE_POSITIVE = "false_positive"
    SUPPRESSED = "suppressed"
