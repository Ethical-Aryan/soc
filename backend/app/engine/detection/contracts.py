"""Pure domain contracts for the VAULTGUARD Threat Detection Engine."""

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class EventRecord:
    """Immutable normalized event passed into detection rules (no ORM dependency)."""

    db_id: str  # string UUID of security_events.id
    event_id: str  # VG-EVT-*
    timestamp: datetime
    source_ip: str | None
    destination_ip: str | None
    destination_port: int | None
    protocol: str | None
    username: str | None
    hostname: str | None
    event_type: str  # authentication | linux_system | windows_security | web_server | network_firewall
    action: str
    status: str  # success | failure | blocked | unknown
    severity: str  # low | medium | high | critical
    process_name: str | None
    http_method: str | None
    http_path: str | None
    http_status: int | None
    raw_log: str
    source_file: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class DetectionConfig:
    """Configurable thresholds, windows, and scoring weights for rule evaluation."""

    # Rule 1: Brute force
    brute_force_failure_threshold: int = 5
    brute_force_window_seconds: int = 300

    # Rule 2: Suspicious login
    suspicious_login_freq_threshold: int = 6
    suspicious_login_window_seconds: int = 600
    off_hours_utc_start: int = 0
    off_hours_utc_end: int = 5
    trusted_source_ips: set[str] = field(default_factory=set)

    # Rule 3: Privilege escalation
    priv_esc_window_seconds: int = 600
    privileged_accounts: set[str] = field(
        default_factory=lambda: {"root", "admin", "administrator", "system", "adm_vault_ops"}
    )

    # Rule 4: Account compromise indicators
    compromise_min_failures: int = 3
    compromise_window_seconds: int = 900
    compromise_distinct_ip_threshold: int = 2

    # Rule 5: Data access anomalies
    data_access_volume_threshold: int = 10
    data_access_window_seconds: int = 300
    data_download_bytes_threshold: int = 100 * 1024 * 1024  # 100 MB
    sensitive_resource_keywords: tuple[str, ...] = (
        "/etc/shadow",
        "/etc/passwd",
        ".env",
        "secrets",
        "payroll",
        "pg_dump",
        "backup",
        "/api/export",
        "/api/v1/export",
        "credentials",
        "vault",
        "private_key",
    )

    # Rule 6: Network anomalies
    net_connection_freq_threshold: int = 15
    net_unique_ports_threshold: int = 5
    net_window_seconds: int = 300
    outbound_bytes_threshold: int = 250 * 1024 * 1024  # 250 MB
    unexpected_ports: tuple[int, ...] = (4444, 5555, 6667, 1337, 31337)
    internal_only_ports: tuple[int, ...] = (445, 3389, 5432, 3306, 6379, 27017)

    # Risk Scoring weights & asset criticality overrides
    asset_criticality_map: dict[str, float] = field(
        default_factory=lambda: {
            "prod-db-02": 1.25,
            "auth-dc-01": 1.20,
            "vg-worm-vault-01": 1.30,
            "archive-nas-01": 1.15,
            "dmz-bastion-01": 1.10,
        }
    )
    default_asset_criticality: float = 1.0
    enabled_rule_ids: set[str] | None = None


@dataclass(frozen=True, slots=True)
class DetectionAlert:
    """Explainable detection output with separated severity and confidence."""

    rule_id: str
    rule_name: str
    mitre_tactic: str
    mitre_technique: str
    title: str
    explanation: str
    recommended_steps: list[str]
    timestamp: datetime
    window_start: datetime
    window_end: datetime
    severity: str  # low | medium | high | critical
    confidence: float  # 0.0 - 1.0 (distinct from severity!)
    risk_score: float  # 0.0 - 100.0
    risk_breakdown: dict[str, Any]
    is_weak_indicator: bool
    correlation_usernames: list[str]
    correlation_source_ips: list[str]
    correlation_hostnames: list[str]
    trigger_event_db_ids: list[str]
    supporting_event_db_ids: list[str]
    evidence_event_ids: list[str]  # VG-EVT-* identifiers
    dedupe_key: str


class BaseDetectionRule(Protocol):
    rule_id: str
    name: str
    description: str
    mitre_tactic: str
    mitre_technique: str
    default_severity: str

    def evaluate(
        self, events: list[EventRecord], config: DetectionConfig
    ) -> list[DetectionAlert]: ...


def build_dedupe_key(
    rule_id: str,
    window_start: datetime,
    usernames: list[str],
    source_ips: list[str],
    hostnames: list[str],
    trigger_event_ids: list[str],
) -> str:
    """Deterministic hash preventing duplicate alerts across repeated rule runs."""
    raw = "|".join(
        [
            rule_id,
            window_start.isoformat()[:16],
            ",".join(sorted(usernames)),
            ",".join(sorted(source_ips)),
            ",".join(sorted(hostnames)),
            ",".join(sorted(trigger_event_ids)[:10]),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


from ipaddress import ip_address, ip_network

_RFC1918_AND_INTERNAL_NETS = (
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
    ip_network("127.0.0.0/8"),
    ip_network("169.254.0.0/16"),
    ip_network("::1/128"),
    ip_network("fc00::/7"),
    ip_network("fe80::/10"),
)


def is_private_ip(ip_str: str | None) -> bool:
    """Return True only for genuine RFC 1918 / loopback / link-local internal IPs.

    Explicitly excludes RFC 5737 TEST-NET documentation ranges so simulated external
    threat IPs (192.0.2.x, 198.51.100.x, 203.0.113.x) are treated as external.
    """
    if not ip_str:
        return False
    try:
        addr = ip_address(ip_str)
        return any(addr in net for net in _RFC1918_AND_INTERNAL_NETS if addr.version == net.version)
    except ValueError:
        return False


def extract_bytes_transferred(event: EventRecord) -> int:
    """Safely inspect common byte-transfer attributes on normalized events."""
    for key in ("bytes_out", "bytes", "bytes_sent", "response_bytes", "size_bytes", "sc_bytes"):
        val = event.attributes.get(key)
        if val not in (None, ""):
            try:
                return max(0, int(float(str(val))))
            except ValueError:
                continue
    return 0
