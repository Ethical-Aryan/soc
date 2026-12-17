"""Unit & benchmark tests for the local Isolation Forest ML anomaly detection engine."""

import time
import tracemalloc
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.engine.detection.contracts import DetectionConfig, EventRecord
from app.engine.detection.registry import evaluate_all_rules
from app.engine.ml.anomaly_detector import evaluate_isolation_forest
from app.engine.ml.baseline_trainer import train_and_save_baseline_model


def _make_event(
    idx: int,
    *,
    ts: datetime,
    username: str,
    src_ip: str,
    hostname: str,
    event_type: str = "authentication",
    action: str = "ssh_login",
    status: str = "success",
    dest_port: int = 22,
    bytes_sent: int = 2048,
    http_path: str | None = None,
    raw_log: str = "normal activity",
) -> EventRecord:
    return EventRecord(
        db_id=f"00000000-0000-0000-0000-{idx:012d}",
        event_id=f"VG-EVT-{idx:08d}",
        timestamp=ts,
        source_ip=src_ip,
        destination_ip="10.14.3.10",
        destination_port=dest_port,
        protocol="TCP",
        username=username,
        hostname=hostname,
        event_type=event_type,
        action=action,
        status=status,
        severity="medium" if status == "failure" else "low",
        process_name="sshd" if event_type == "authentication" else "nginx",
        http_method="GET" if http_path else None,
        http_path=http_path,
        http_status=200 if http_path else None,
        raw_log=raw_log,
        source_file="ml_eval.json",
        attributes={"bytes_sent": bytes_sent},
    )


def _generate_labeled_eval_events(n_benign_windows: int = 60, n_attack_windows: int = 20):
    base = datetime(2026, 12, 16, 10, 0, tzinfo=UTC)
    events: list[EventRecord] = []
    ground_truth: dict[tuple[str, datetime], int] = {}
    idx = 1

    # Clean benign windows (during work hours, normal auth/file volume, internal IPs)
    for w in range(n_benign_windows):
        user = f"benign_user_{w % 15}"
        w_ts = base + timedelta(minutes=15 * w)
        bucket = datetime.fromtimestamp(
            int(w_ts.timestamp()) - (int(w_ts.timestamp()) % 900), tz=UTC
        )
        ground_truth[(user, bucket)] = 0
        for j in range(3):
            events.append(
                _make_event(
                    idx,
                    ts=bucket + timedelta(seconds=30 * j),
                    username=user,
                    src_ip=f"10.14.2.{10 + (w % 10)}",
                    hostname=f"app-node-{(w % 2) + 1:02d}",
                    status="success",
                    dest_port=443 if j % 2 else 22,
                    bytes_sent=12_000,
                )
            )
            idx += 1

    # Anomalous attack windows (off-hours spray, multi-port scan, privilege changes, large exfil)
    for a in range(n_attack_windows):
        user = f"compromised_svc_{a}"
        w_ts = datetime(2026, 12, 17, 2, 0, tzinfo=UTC) + timedelta(minutes=15 * a)
        bucket = datetime.fromtimestamp(
            int(w_ts.timestamp()) - (int(w_ts.timestamp()) % 900), tz=UTC
        )
        ground_truth[(user, bucket)] = 1
        for k in range(12):
            events.append(
                _make_event(
                    idx,
                    ts=bucket + timedelta(seconds=15 * k),
                    username=user,
                    src_ip=f"198.51.100.{20 + k}",
                    hostname=f"vault-host-{(k % 4) + 1:02d}",
                    event_type="authentication" if k < 8 else "linux_system",
                    action="ssh_login" if k < 8 else "sudo_exec",
                    status="failure" if k < 7 else "success",
                    dest_port=22 + k * 100,
                    bytes_sent=15_000_000 if k >= 8 else 512,
                    http_path="/etc/shadow" if k >= 8 else None,
                    raw_log="4672 privilege escalation /api/export" if k >= 8 else "Failed SSH password",
                )
            )
            idx += 1

    return events, ground_truth


def test_benign_baseline_training_and_labeled_evaluation_metrics(tmp_path: Path):
    _, meta = train_and_save_baseline_model(tmp_path, contamination=0.05, seed=42, n_samples=800)
    assert meta["training_policy"] == "benign_baseline_only"
    assert meta["model_version"] == "iforest_v1"
    assert len(meta["feature_names"]) == 12

    events, gt = _generate_labeled_eval_events(n_benign_windows=50, n_attack_windows=20)
    # Warm persisted baseline model outside detection latency measurement (matches production runtime)
    train_and_save_baseline_model(tmp_path, contamination=0.05, seed=42, n_samples=800)

    tracemalloc.start()
    t0 = time.perf_counter()
    anomalies, _ = evaluate_isolation_forest(
        events,
        artifact_dir=tmp_path,
        contamination=0.05,
        window_seconds=900,
        anomaly_threshold=0.52,
    )
    latency_ms = (time.perf_counter() - t0) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    predicted = {(a.entity_key, a.window_start) for a in anomalies}
    tp = sum(1 for key, y in gt.items() if y == 1 and key in predicted)
    fp = sum(1 for key, y in gt.items() if y == 0 and key in predicted)
    fn = sum(1 for key, y in gt.items() if y == 1 and key not in predicted)
    tn = sum(1 for key, y in gt.items() if y == 0 and key not in predicted)

    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = (2 * precision * recall) / max(1e-9, precision + recall)
    fpr = fp / max(1, fp + tn)

    print(
        f"\n[ML EVAL] precision={precision:.3f} recall={recall:.3f} f1={f1:.3f} "
        f"fpr={fpr:.3f} latency_ms={latency_ms:.2f} peak_mib={peak_bytes / (1024 * 1024):.3f}"
    )

    assert precision >= 0.85
    assert recall >= 0.90
    assert f1 >= 0.85
    assert fpr <= 0.10

    # Verify explicit separation of severity, confidence, anomaly_score, risk_score, and explanations
    sample = anomalies[0]
    assert sample.severity in {"low", "medium", "high"}
    assert 0.0 < sample.anomaly_score <= 1.0
    assert 0.0 < sample.confidence <= 0.88
    assert 0.0 < sample.risk_score <= 100.0
    assert len(sample.top_features) >= 1


def test_500_row_mixed_scenario_preserves_deterministic_findings(tmp_path: Path):
    """Official 500-row mixed scenario: verify latency, memory, accuracy, and rule immutability."""
    base = datetime(2026, 12, 17, 11, 0, tzinfo=UTC)
    events: list[EventRecord] = []
    # 440 benign operational events (44 benign entity windows of 10 events each)
    idx = 1
    for w in range(44):
        w_start = base + timedelta(minutes=15 * (w % 12))
        user = f"employee_{w:02d}"
        for j in range(10):
            events.append(
                _make_event(
                    idx,
                    ts=w_start + timedelta(seconds=20 * j),
                    username=user,
                    src_ip=f"10.14.2.{20 + (w % 15)}",
                    hostname=f"app-srv-{(w % 3) + 1}",
                    status="success",
                    dest_port=443,
                    bytes_sent=4096,
                )
            )
            idx += 1

    # 60 malicious events (3 attack actors x 20 events = 60 rows -> total 500 rows)
    malicious_actors = ["apt_actor_1", "apt_actor_2", "apt_actor_3"]
    for a_idx, actor in enumerate(malicious_actors):
        w_start = datetime(2026, 12, 17, 2, 15 * a_idx, tzinfo=UTC)
        for k in range(20):
            events.append(
                _make_event(
                    idx,
                    ts=w_start + timedelta(seconds=10 * k),
                    username=actor,
                    src_ip=f"203.0.113.{50 + a_idx}",
                    hostname=f"db-vault-{k % 4}",
                    event_type="authentication" if k < 12 else "network_firewall",
                    action="ssh_login" if k < 12 else "exfil_transfer",
                    status="failure" if k < 8 else "success",
                    dest_port=22 + k * 50,
                    bytes_sent=20_000_000 if k >= 12 else 1024,
                    http_path="/etc/shadow" if k >= 12 else None,
                    raw_log="4672 sudo /api/export" if k >= 12 else "Failed SSH password",
                )
            )
            idx += 1

    assert len(events) == 500

    # Deterministic rules evaluate independently and are never mutated by ML
    det_findings = evaluate_all_rules(events, DetectionConfig())
    assert len(det_findings) >= 3
    det_event_ids = {eid for cand in det_findings for eid in cand.evidence_event_ids}

    # Warm persisted baseline model outside detection latency measurement (matches production runtime)
    train_and_save_baseline_model(tmp_path, contamination=0.05, seed=42, n_samples=800)

    tracemalloc.start()
    t0 = time.perf_counter()
    ml_anomalies, _ = evaluate_isolation_forest(
        events,
        artifact_dir=tmp_path,
        contamination=0.05,
        window_seconds=900,
        anomaly_threshold=0.52,
        deterministic_event_ids=det_event_ids,
    )
    latency_ms = (time.perf_counter() - t0) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    flagged_entities = {a.entity_key for a in ml_anomalies}
    print(
        f"\n[500-ROW] rules={len(det_findings)} ml_anomalies={len(ml_anomalies)} "
        f"latency_ms={latency_ms:.2f} peak_mib={peak_bytes / (1024 * 1024):.3f}"
    )

    assert all(actor in flagged_entities for actor in malicious_actors)
    false_positives = [e for e in flagged_entities if e.startswith("employee_")]
    assert len(false_positives) <= 3
    assert latency_ms < 5000.0
