"""Phase 5 comprehensive 10-scenario ML validation, ablation (Rules vs ML vs Hybrid), & flow mapping."""

import time
import tracemalloc
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sklearn.metrics import average_precision_score

from app.engine.detection.contracts import DetectionConfig, EventRecord
from app.engine.detection.registry import evaluate_all_rules
from app.engine.ml.anomaly_detector import evaluate_isolation_forest
from app.engine.ml.baseline_trainer import MODEL_VERSION, load_or_train_model, train_and_save_baseline_model


def _ev(
    idx: int,
    *,
    ts: datetime,
    username: str | None = "alice",
    src_ip: str | None = "10.14.2.15",
    dst_ip: str | None = "10.14.3.10",
    hostname: str | None = "app-node-01",
    event_type: str = "authentication",
    action: str = "ssh_login",
    status: str = "success",
    port: int | None = 22,
    bytes_sent: int | None = 2048,
    http_path: str | None = None,
    raw_log: str = "normal event",
) -> EventRecord:
    attrs = {}
    if bytes_sent is not None:
        attrs["bytes_sent"] = bytes_sent
    return EventRecord(
        db_id=f"00000000-0000-0000-0000-{idx:012d}",
        event_id=f"VG-EVT-{idx:08d}",
        timestamp=ts,
        source_ip=src_ip,
        destination_ip=dst_ip,
        destination_port=port,
        protocol="TCP",
        username=username,
        hostname=hostname,
        event_type=event_type,
        action=action,
        status=status,
        severity="medium" if status == "failure" else "low",
        process_name="sshd",
        http_method="GET" if http_path else None,
        http_path=http_path,
        http_status=200 if http_path else None,
        raw_log=raw_log,
        source_file="ml_scenarios.json",
        attributes=attrs,
    )


def _bucket(ts: datetime) -> datetime:
    epoch = int(ts.timestamp())
    return datetime.fromtimestamp(epoch - (epoch % 900), tz=UTC)


def _build_10_scenarios():
    """Construct held-out scenario suite covering all 10 benign & attack patterns."""
    events: list[EventRecord] = []
    # (entity_key, bucket_ts) -> (label: 0|1, scenario_name)
    gt: dict[tuple[str, datetime], tuple[int, str]] = {}
    idx = 1

    # 1. Benign administrator activity (work hours, routine logins & normal file ops)
    for u in range(15):
        user = f"sysadmin_{u:02d}"
        w = datetime(2026, 12, 18, 10 + (u % 5), 0, tzinfo=UTC)
        gt[(user, _bucket(w))] = (0, "1_benign_admin")
        for j in range(4):
            events.append(
                _ev(
                    idx,
                    ts=w + timedelta(seconds=30 * j),
                    username=user,
                    src_ip=f"10.14.2.{20 + u}",
                    hostname="app-node-01",
                    port=443 if j % 2 else 22,
                    bytes_sent=12_000,
                )
            )
            idx += 1

    # 2. Repeated failed authentication (brute force)
    for s in range(3):
        user = f"victim_bf_{s}"
        w = datetime(2026, 12, 18, 14, 15 * s, tzinfo=UTC)
        gt[(user, _bucket(w))] = (1, "2_repeated_failed_auth")
        for j in range(8):
            events.append(
                _ev(
                    idx,
                    ts=w + timedelta(seconds=10 * j),
                    username=user,
                    src_ip=f"198.51.100.{40 + s}",
                    status="failure",
                    raw_log="Failed SSH password",
                )
            )
            idx += 1

    # 3. Unusual outbound data transfer
    for s in range(3):
        user = f"exfil_actor_{s}"
        w = datetime(2026, 12, 18, 16, 15 * s, tzinfo=UTC)
        gt[(user, _bucket(w))] = (1, "3_unusual_outbound_transfer")
        for j in range(5):
            events.append(
                _ev(
                    idx,
                    ts=w + timedelta(seconds=20 * j),
                    username=user,
                    src_ip="10.14.3.99",
                    dst_ip="203.0.113.88",
                    hostname="archive-nas-01",
                    event_type="network_firewall",
                    action="outbound_transfer",
                    port=443,
                    bytes_sent=80_000_000,
                    http_path="/api/export/payroll.csv",
                    raw_log="POST /api/export/payroll.csv 80MB",
                )
            )
            idx += 1

    # 4. Unusual destination host access (lateral fan-out across 6 internal hosts)
    for s in range(2):
        user = f"lateral_op_{s}"
        w = datetime(2026, 12, 18, 18, 15 * s, tzinfo=UTC)
        gt[(user, _bucket(w))] = (1, "4_unusual_dest_host")
        for h in range(7):
            events.append(
                _ev(
                    idx,
                    ts=w + timedelta(seconds=25 * h),
                    username=user,
                    src_ip="10.14.1.50",
                    dst_ip=f"10.14.5.{10 + h}",
                    hostname=f"core-srv-{h:02d}",
                    port=445,
                    bytes_sent=200_000,
                    raw_log=f"SMB session to core-srv-{h:02d}",
                )
            )
            idx += 1

    # 5. Privilege escalation
    for s in range(3):
        user = f"privesc_op_{s}"
        w = datetime(2026, 12, 18, 20, 15 * s, tzinfo=UTC)
        gt[(user, _bucket(w))] = (1, "5_privilege_escalation")
        for j in range(4):
            events.append(
                _ev(
                    idx,
                    ts=w + timedelta(seconds=15 * j),
                    username=user,
                    event_type="windows_security",
                    action="sudo_exec" if j % 2 else "grant_admin",
                    status="success",
                    raw_log="EventID=4672 Special privileges assigned to new logon",
                )
            )
            idx += 1

    # 6. Low-and-slow suspicious activity (spread below single-rule brute-force threshold=5 in 300s)
    # 3 failures + 3 sensitive file probes + off-hours from external IPs
    for s in range(2):
        user = f"low_slow_{s}"
        w = datetime(2026, 12, 19, 2, 15 * s, tzinfo=UTC)
        gt[(user, _bucket(w))] = (1, "6_low_and_slow")
        for j in range(4):
            events.append(
                _ev(
                    idx,
                    ts=w + timedelta(minutes=3 * j),
                    username=user,
                    src_ip=f"198.51.100.{70 + j}",
                    hostname=f"vault-host-{j}",
                    status="failure" if j < 2 else "success",
                    port=22 + j * 300,
                    bytes_sent=25_000_000 if j >= 2 else 512,
                    http_path="/etc/shadow" if j >= 2 else None,
                    raw_log="off-hours access /etc/shadow",
                )
            )
            idx += 1

    # 7. Unusual port diversity (recon scan)
    for s in range(2):
        user = f"scanner_{s}"
        w = datetime(2026, 12, 19, 9, 15 * s, tzinfo=UTC)
        gt[(user, _bucket(w))] = (1, "7_port_diversity")
        for p_idx in range(10):
            events.append(
                _ev(
                    idx,
                    ts=w + timedelta(seconds=5 * p_idx),
                    username=user,
                    src_ip="192.0.2.99",
                    event_type="network_firewall",
                    action="port_probe",
                    status="blocked",
                    port=1000 + p_idx * 111,
                    bytes_sent=256,
                )
            )
            idx += 1

    # 8. Normal after-hours administrator activity (negative case: 2 quiet logins during maintenance window)
    for u in range(8):
        user = f"maint_admin_{u}"
        w = datetime(2026, 12, 19, 3, 0, tzinfo=UTC) + timedelta(minutes=15 * u)
        gt[(user, _bucket(w))] = (0, "8_normal_after_hours")
        events.append(
            _ev(
                idx,
                ts=w + timedelta(seconds=10),
                username=user,
                src_ip="10.14.2.5",
                hostname="app-node-01",
                status="success",
                port=22,
                bytes_sent=8192,
            )
        )
        idx += 1

    # 9. Duplicate & noisy benign telemetry
    noisy_user = "noisy_benign"
    w_noisy = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    gt[(noisy_user, _bucket(w_noisy))] = (0, "9_duplicate_noisy")
    for j in range(3):
        events.append(
            _ev(
                idx,
                ts=w_noisy + timedelta(seconds=5 * j),
                username=noisy_user,
                src_ip="10.14.2.40",
                hostname="app-node-02",
                port=443,
                bytes_sent=4096,
            )
        )
        idx += 1

    # 10. Missing / malformed optional attributes (should not crash feature extraction)
    mal_user = "missing_fields_benign"
    w_mal = datetime(2026, 12, 19, 13, 0, tzinfo=UTC)
    gt[(mal_user, _bucket(w_mal))] = (0, "10_missing_features")
    events.append(
        _ev(
            idx,
            ts=w_mal,
            username=mal_user,
            src_ip=None,
            dst_ip=None,
            hostname=None,
            port=None,
            bytes_sent=None,
            raw_log="",
        )
    )

    return events, gt


def _score_set(gt: dict[tuple[str, datetime], tuple[int, str]], predicted: set[tuple[str, datetime]]):
    tp = sum(1 for k, (y, _) in gt.items() if y == 1 and k in predicted)
    fp = sum(1 for k, (y, _) in gt.items() if y == 0 and k in predicted)
    fn = sum(1 for k, (y, _) in gt.items() if y == 1 and k not in predicted)
    tn = sum(1 for k, (y, _) in gt.items() if y == 0 and k not in predicted)
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = (2 * prec * rec) / max(1e-9, prec + rec)
    fpr = fp / max(1, fp + tn)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "prec": prec, "rec": rec, "f1": f1, "fpr": fpr}


def test_10_scenario_evaluation_and_ablation_comparison(tmp_path: Path):
    train_and_save_baseline_model(tmp_path, contamination=0.05, seed=42, n_samples=800)

    t_load0 = time.perf_counter()
    _pipe, meta = load_or_train_model(tmp_path)
    load_ms = (time.perf_counter() - t_load0) * 1000.0
    assert meta["model_version"] == MODEL_VERSION
    assert meta["training_policy"] == "benign_baseline_only"

    events, gt = _build_10_scenarios()

    # A. Deterministic rules
    det_alerts = evaluate_all_rules(events, DetectionConfig())
    det_event_ids = {eid for a in det_alerts for eid in a.evidence_event_ids}
    # Map deterministic alerts to (entity, bucket) for fair window comparison
    rule_preds: set[tuple[str, datetime]] = set()
    for a in det_alerts:
        b = _bucket(a.window_start)
        for u in a.correlation_usernames:
            rule_preds.add((u, b))

    # B. Isolation Forest ML
    tracemalloc.start()
    t_inf0 = time.perf_counter()
    ml_anomalies, _ = evaluate_isolation_forest(
        events,
        artifact_dir=tmp_path,
        contamination=0.05,
        window_seconds=900,
        anomaly_threshold=0.52,
        deterministic_event_ids=det_event_ids,
    )
    inf_ms = (time.perf_counter() - t_inf0) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    ml_preds = {(a.entity_key, a.window_start) for a in ml_anomalies}
    hybrid_preds = rule_preds | ml_preds

    m_rules = _score_set(gt, rule_preds)
    m_ml = _score_set(gt, ml_preds)
    m_hyb = _score_set(gt, hybrid_preds)

    # Approximate PR-AUC over continuous ML anomaly scores on predicted windows
    ml_score_map = {(a.entity_key, a.window_start): a.anomaly_score for a in ml_anomalies}
    y_true = [y for _, (y, _) in gt.items()]
    y_scores = [ml_score_map.get(k, 0.0) for k in gt]
    pr_auc = average_precision_score(y_true, y_scores)

    print(
        f"\n[10-SCENARIO ABLATION] load_ms={load_ms:.2f} inf_ms={inf_ms:.2f} "
        f"peak_mib={peak_bytes / (1024 * 1024):.3f} ml_pr_auc={pr_auc:.3f}\n"
        f"  Rules : P={m_rules['prec']:.3f} R={m_rules['rec']:.3f} F1={m_rules['f1']:.3f} FPR={m_rules['fpr']:.3f} (TP={m_rules['tp']} FP={m_rules['fp']} FN={m_rules['fn']})\n"
        f"  ML    : P={m_ml['prec']:.3f} R={m_ml['rec']:.3f} F1={m_ml['f1']:.3f} FPR={m_ml['fpr']:.3f} (TP={m_ml['tp']} FP={m_ml['fp']} FN={m_ml['fn']})\n"
        f"  Hybrid: P={m_hyb['prec']:.3f} R={m_hyb['rec']:.3f} F1={m_hyb['f1']:.3f} FPR={m_hyb['fpr']:.3f} (TP={m_hyb['tp']} FP={m_hyb['fp']} FN={m_hyb['fn']})"
    )
    fps = sorted((gt[k][1], k[0]) for k in ml_preds if gt[k][0] == 0)
    fns = sorted((gt[k][1], k[0]) for k in gt if gt[k][0] == 1 and k not in ml_preds)
    print(f"  [ML DIAGNOSTIC] FPs={fps} FNs={fns}")

    # Honest bounds: unsupervised ML complements deterministic rules cleanly; hybrid boosts recall without inflating FPR
    assert m_hyb["rec"] >= m_rules["rec"]
    assert m_hyb["rec"] >= 0.90
    assert m_ml["rec"] >= 0.60
    assert m_ml["fpr"] <= 0.10
    assert pr_auc >= 0.75
    for cand in ml_anomalies:
        assert cand.model_version == MODEL_VERSION
        assert len(cand.evidence_event_ids) >= 1
        assert cand.severity in {"low", "medium", "high"}
        assert cand.anomaly_score != cand.confidence


def test_cicids_and_unsw_mapped_surrogate_flows(tmp_path: Path):
    """Evaluate Isolation Forest on schema-mapped CICIDS2017/UNSW-NB15-style behavioral flow tuples.

    Note: Mapped flow tuples serve as behavioral surrogate vectors only and are NOT a substitute
    for full enterprise authentication/OS/application telemetry.
    """
    train_and_save_baseline_model(tmp_path, contamination=0.05, seed=42, n_samples=800)
    base = datetime(2026, 12, 19, 15, 0, tzinfo=UTC)
    flows: list[EventRecord] = []
    idx = 1

    # CICIDS2017 Benign HTTP/TLS flow windows
    for w in range(10):
        flows.append(
            _ev(
                idx,
                ts=base + timedelta(minutes=15 * w),
                username=f"cicids_benign_{w}",
                src_ip=f"192.168.10.{10 + w}",
                dst_ip="10.14.3.20",
                hostname="web-edge-01",
                event_type="network_firewall",
                action="flow_allow",
                status="success",
                port=443,
                bytes_sent=15_000,
            )
        )
        idx += 1

    # Mapped CICIDS2017 PortScan + DoS + UNSW-NB15 Generic/Exploits flows
    for k in range(12):
        flows.append(
            _ev(
                idx,
                ts=base,
                username="cicids_portscan_flow",
                src_ip="172.16.0.1",
                dst_ip="192.168.10.50",
                hostname="dmz-edge-01",
                event_type="network_firewall",
                action="flow_drop",
                status="blocked",
                port=80 + k * 250,
                bytes_sent=512,
            )
        )
        idx += 1
    for k in range(6):
        flows.append(
            _ev(
                idx,
                ts=base + timedelta(minutes=15),
                username="unsw_exfil_exploit",
                src_ip="149.171.126.18",
                dst_ip=f"10.14.5.{20 + k}",
                hostname=f"db-node-{k}",
                event_type="network_firewall",
                action="flow_allow",
                status="success",
                port=445 + k * 10,
                bytes_sent=45_000_000,
            )
        )
        idx += 1

    anomalies, _ = evaluate_isolation_forest(flows, artifact_dir=tmp_path)
    ml_ev_ids = {eid for a in anomalies for eid in a.evidence_event_ids}
    det_alerts = evaluate_all_rules(flows, DetectionConfig())
    det_ev_ids = {eid for a in det_alerts for eid in a.evidence_event_ids}
    hybrid_ev_ids = ml_ev_ids | det_ev_ids

    assert "cicids_portscan_flow" in {a.entity_key for a in anomalies}
    unsw_ev_ids = {e.event_id for e in flows if e.username == "unsw_exfil_exploit"}
    benign_ev_ids = {e.event_id for e in flows if (e.username or "").startswith("cicids_benign_")}
    assert unsw_ev_ids & hybrid_ev_ids
    assert not (benign_ev_ids & hybrid_ev_ids)
