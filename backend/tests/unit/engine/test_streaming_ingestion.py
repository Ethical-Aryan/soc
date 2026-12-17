"""Unit tests for streaming CSV/JSON ingestion and canonical normalization."""

from pathlib import Path

from app.engine.normalizers.field_normalizer import (
    has_csv_formula_prefix,
    neutralize_csv_cell,
    normalize_hostname,
    normalize_ip,
    normalize_timestamp_utc,
    normalize_username,
)
from app.engine.parsers.streaming_parser import (
    InvalidRecord,
    StandardizedEvent,
    stream_parse_file,
)

SAMPLE_ROOT = Path(__file__).resolve().parents[3] / "sample_logs"


def test_field_normalizers_and_csv_injection_defense():
    ts, err = normalize_timestamp_utc("2026-12-16T05:30:00+05:30")
    assert err is None and ts is not None and ts.hour == 0 and ts.minute == 0

    bad_ts, bad_err = normalize_timestamp_utc("999")
    assert bad_ts is None and bad_err is not None

    ip, ip_err = normalize_ip("198.51.100.42:443")
    assert ip == "198.51.100.42" and ip_err is None

    bad_ip, bad_ip_err = normalize_ip("999.10.10.1")
    assert bad_ip is None and bad_ip_err is not None

    assert normalize_username("  SVC_Deploy ") == "svc_deploy"
    assert normalize_hostname("DMZ-BASTION-01.CORP. ") == "dmz-bastion-01.corp"
    assert has_csv_formula_prefix("=cmd|'/C calc'!A0") is True
    assert neutralize_csv_cell("=SUM(A1)") == "'=SUM(A1)"
    assert neutralize_csv_cell("safe") == "safe"


def test_sample_auth_csv_normalizes_and_preserves_errors():
    items = list(
        stream_parse_file(
            SAMPLE_ROOT / "auth" / "sample_auth_events.csv",
            extension=".csv",
            source_file="sample_auth_events.csv",
            category_hint="authentication",
            max_line_length=16_384,
        )
    )
    valid = [i for i in items if isinstance(i, StandardizedEvent)]
    invalid = [i for i in items if isinstance(i, InvalidRecord)]
    assert len(valid) == 6
    assert len(invalid) == 2
    assert {e.error_code for e in invalid} == {"INVALID_IP_ADDRESS", "INVALID_TIMESTAMP"}
    assert any(v.csv_injection_detected for v in valid)
    assert any("username" in v.missing_fields for v in valid)
    assert all(v.event_id.startswith("VG-EVT-") for v in valid)
    assert all(v.event_type == "authentication" for v in valid)


def test_sample_windows_json_stream():
    items = list(
        stream_parse_file(
            SAMPLE_ROOT / "auth" / "sample_windows_security.json",
            extension=".json",
            source_file="sample_windows_security.json",
            category_hint="auto",
            max_line_length=16_384,
        )
    )
    valid = [i for i in items if isinstance(i, StandardizedEvent)]
    invalid = [i for i in items if isinstance(i, InvalidRecord)]
    assert len(valid) == 4
    assert len(invalid) == 1
    assert invalid[0].error_code == "MISSING_TIMESTAMP"
    assert all(v.event_type == "windows_security" for v in valid)


def test_sample_firewall_web_and_linux_logs():
    fw = list(
        stream_parse_file(
            SAMPLE_ROOT / "network" / "sample_firewall_logs.csv",
            extension=".csv",
            source_file="sample_firewall_logs.csv",
            category_hint="network_firewall",
            max_line_length=16_384,
        )
    )
    assert len([i for i in fw if isinstance(i, InvalidRecord)]) == 1  # port 99999
    assert len([i for i in fw if isinstance(i, StandardizedEvent)]) == 6

    web = list(
        stream_parse_file(
            SAMPLE_ROOT / "server" / "sample_web_access.json",
            extension=".json",
            source_file="sample_web_access.json",
            category_hint="auto",
            max_line_length=16_384,
        )
    )
    assert len(web) == 3
    assert all(isinstance(i, StandardizedEvent) and i.event_type == "web_server" for i in web)

    linux = list(
        stream_parse_file(
            SAMPLE_ROOT / "server" / "sample_linux_system.csv",
            extension=".csv",
            source_file="sample_linux_system.csv",
            category_hint="linux_system",
            max_line_length=16_384,
        )
    )
    assert len(linux) == 3
    assert all(isinstance(i, StandardizedEvent) and i.event_type == "linux_system" for i in linux)
