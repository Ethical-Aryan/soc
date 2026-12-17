"""Unit tests for file validation, log parsers, and pure detection rules."""

import pytest

from app.core.exceptions import BadRequestError
from app.engine.detection.engine import run_detections
from app.engine.parsers.log_parser import parse_log_content
from app.engine.validation.file_validator import (
    compute_sha256,
    sanitize_filename,
    validate_extension,
    validate_text_payload,
)


def test_sanitize_filename_blocks_traversal():
    assert sanitize_filename("../../etc/passwd.log") == "passwd.log"
    assert sanitize_filename("win\\dir\\auth\x00.log") == "auth.log"


def test_extension_and_binary_validation():
    allowed = {".log", ".txt", ".csv", ".json", ".jsonl"}
    assert validate_extension("auth.log", allowed) == ".log"
    with pytest.raises(BadRequestError):
        validate_extension("malware.exe", allowed)
    with pytest.raises(BadRequestError):
        validate_text_payload(b"MZ\x90\x00disguised_binary")
    with pytest.raises(BadRequestError):
        validate_text_payload(b"")
    digest = compute_sha256(b"hello vaultguard")
    assert len(digest) == 64


def test_ssh_parse_and_detect_brute_force_and_sudo():
    sample = "\n".join(
        [
            "Dec 16 00:14:21 dmz-bastion-01 sshd[10]: Failed password for svc_deploy from 198.51.100.42 port 40001 ssh2",
            "Dec 16 00:14:25 dmz-bastion-01 sshd[10]: Failed password for svc_deploy from 198.51.100.42 port 40002 ssh2",
            "Dec 16 00:14:30 dmz-bastion-01 sshd[10]: Failed password for svc_deploy from 198.51.100.42 port 40003 ssh2",
            "Dec 16 00:21:05 dmz-bastion-01 sshd[11]: Accepted password for svc_deploy from 198.51.100.42 port 40004 ssh2",
            "Dec 16 00:46:18 dmz-bastion-01 sudo: svc_deploy : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/python3 -c import pty",
        ]
    )
    parsed = parse_log_content(text=sample, extension=".log", source_type_hint="auto")
    assert len(parsed.events) == 5
    assert parsed.failed_line_count == 0
    assert parsed.source_type == "auth"

    detections = run_detections(parsed.events)
    rule_codes = {d.rule_code for d in detections}
    assert "VG-AUTH-001" in rule_codes
    assert "VG-AUTH-004" in rule_codes


def test_nginx_web_attack_and_windows_4672():
    nginx_log = (
        '203.0.113.17 - - [16/Dec/2026:00:32:44 +0000] '
        '"GET /api/export?file=../../../../etc/shadow HTTP/1.1" 403 162'
    )
    res_web = parse_log_content(text=nginx_log, extension=".log")
    assert res_web.events[0].category == "web_attack"
    assert any(d.rule_code == "VG-WEB-003" for d in run_detections(res_web.events))

    win_json = (
        '[{"EventID":4672,"Computer":"auth-dc-01","SubjectUserName":"adm_vault",'
        '"IpAddress":"10.14.1.10","timestamp":"2026-12-16T01:09:51Z"}]'
    )
    res_win = parse_log_content(text=win_json, extension=".json")
    assert res_win.events[0].action == "win_event_4672"
    assert any(d.rule_code == "VG-AUTH-007" for d in run_detections(res_win.events))
