"""Pure-Python numerical behavioural feature extraction for Isolation Forest ML."""

import math
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from app.engine.detection.contracts import EventRecord, extract_bytes_transferred, is_private_ip

FEATURE_NAMES: tuple[str, ...] = (
    "failed_auth_count",
    "success_auth_count",
    "unique_source_ips",
    "unique_dest_hosts",
    "unique_dest_ports",
    "outbound_bytes_log1p",
    "file_or_sensitive_access_count",
    "privilege_change_count",
    "off_hours_ratio",
    "total_events",
    "failure_ratio",
    "external_ip_ratio",
)

_SENSITIVE_KEYWORDS = (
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

_PRIV_MARKERS = (
    "4672",
    "4720",
    "4728",
    "4732",
    "sudo",
    "role_change",
    "grant_admin",
    "privilege",
)


@dataclass(frozen=True, slots=True)
class EntityWindowVector:
    entity_key: str
    window_start: datetime
    window_end: datetime
    vector: list[float]
    feature_map: dict[str, float]
    event_db_ids: list[str]
    evidence_event_ids: list[str]
    usernames: list[str]
    source_ips: list[str]
    hostnames: list[str]


def _bucket_start(ts: datetime, window_seconds: int) -> datetime:
    utc_ts = ts.astimezone(UTC) if ts.tzinfo else ts.replace(tzinfo=UTC)
    epoch = int(utc_ts.timestamp())
    floored = epoch - (epoch % window_seconds)
    return datetime.fromtimestamp(floored, tz=UTC)


def extract_entity_window_features(
    events: list[EventRecord],
    *,
    window_seconds: int = 900,
) -> list[EntityWindowVector]:
    """Aggregate normalized events into numerical entity-window behavioural vectors."""
    if not events:
        return []

    grouped: dict[tuple[str, datetime], list[EventRecord]] = defaultdict(list)
    for ev in events:
        entity = ev.username or ev.source_ip or ev.hostname or "unattributed"
        w_start = _bucket_start(ev.timestamp, window_seconds)
        grouped[(entity, w_start)].append(ev)

    vectors: list[EntityWindowVector] = []
    for (entity, w_start), group in sorted(grouped.items(), key=lambda item: (item[0][1], item[0][0])):
        group_sorted = sorted(group, key=lambda e: e.timestamp)
        w_end = max(w_start + timedelta(seconds=window_seconds), group_sorted[-1].timestamp)

        failed_auth = 0
        success_auth = 0
        src_ips: set[str] = set()
        hosts: set[str] = set()
        ports: set[int] = set()
        outbound_bytes = 0
        sensitive_hits = 0
        priv_hits = 0
        off_hours = 0
        failures = 0
        ext_ips = 0

        for ev in group_sorted:
            is_auth = ev.event_type in {"authentication", "windows_security"}
            if is_auth and ev.status in {"failure", "blocked"}:
                failed_auth += 1
            elif is_auth and ev.status == "success":
                success_auth += 1

            if ev.status in {"failure", "blocked"}:
                failures += 1
            if ev.source_ip:
                src_ips.add(ev.source_ip)
            if ev.hostname:
                hosts.add(ev.hostname)
            if ev.destination_ip:
                hosts.add(ev.destination_ip)
            if ev.destination_port is not None:
                ports.add(ev.destination_port)

            outbound_bytes += extract_bytes_transferred(ev)

            text = f"{ev.http_path or ''} {ev.action} {ev.raw_log}".lower()
            if any(kw in text for kw in _SENSITIVE_KEYWORDS) and (ev.http_path or "") != "/health":
                sensitive_hits += 1
            if any(pm in f"{ev.action.lower()} {ev.process_name or ''}" for pm in _PRIV_MARKERS):
                priv_hits += 1

            ts_utc = ev.timestamp.astimezone(UTC) if ev.timestamp.tzinfo else ev.timestamp.replace(tzinfo=UTC)
            if 0 <= ts_utc.hour < 6:
                off_hours += 1

            if (ev.source_ip and not is_private_ip(ev.source_ip)) or (
                ev.destination_ip and not is_private_ip(ev.destination_ip)
            ):
                ext_ips += 1

        n = len(group_sorted)
        fmap = {
            "failed_auth_count": float(failed_auth),
            "success_auth_count": float(success_auth),
            "unique_source_ips": float(len(src_ips)),
            "unique_dest_hosts": float(len(hosts)),
            "unique_dest_ports": float(len(ports)),
            "outbound_bytes_log1p": round(math.log1p(outbound_bytes), 4),
            "file_or_sensitive_access_count": float(sensitive_hits),
            "privilege_change_count": float(priv_hits),
            "off_hours_ratio": round(off_hours / n, 4),
            "total_events": float(n),
            "failure_ratio": round(failures / n, 4),
            "external_ip_ratio": round(ext_ips / n, 4),
        }
        vec = [fmap[name] for name in FEATURE_NAMES]
        vectors.append(
            EntityWindowVector(
                entity_key=entity,
                window_start=w_start,
                window_end=w_end,
                vector=vec,
                feature_map=fmap,
                event_db_ids=[e.db_id for e in group_sorted],
                evidence_event_ids=[e.event_id for e in group_sorted],
                usernames=sorted({e.username for e in group_sorted if e.username}),
                source_ips=sorted({e.source_ip for e in group_sorted if e.source_ip}),
                hostnames=sorted({e.hostname for e in group_sorted if e.hostname}),
            )
        )
    return vectors
