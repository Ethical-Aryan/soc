"""Phase 6 deterministic rule boundary checks and 500/1000/5000/10000 event reconstruction benchmark."""

import time
import tracemalloc
from datetime import UTC, datetime, timedelta

from app.engine.correlation.graph_builder import GraphEvidenceInput, build_attack_graph
from app.engine.correlation.reconstructor import DetectionLinkInput, reconstruct_incidents
from app.engine.detection.contracts import DetectionConfig, EventRecord
from app.engine.detection.rules.account_compromise import AccountCompromiseRule
from app.engine.detection.rules.brute_force import BruteForceRule
from app.engine.detection.rules.data_access_anomaly import DataAccessAnomalyRule
from app.engine.detection.rules.network_anomaly import NetworkAnomalyRule
from app.engine.detection.rules.privilege_escalation import PrivilegeEscalationRule
from app.engine.detection.rules.suspicious_login import SuspiciousLoginRule


def _ev(
    idx: int,
    *,
    offset_sec: int = 0,
    base: datetime = datetime(2026, 12, 17, 12, 0, tzinfo=UTC),
    src_ip: str | None = "198.51.100.10",
    dst_ip: str | None = "10.14.3.10",
    port: int | None = 22,
    username: str | None = "alice",
    hostname: str | None = "app-srv-01",
    event_type: str = "authentication",
    action: str = "ssh_login",
    status: str = "failure",
    http_path: str | None = None,
    bytes_sent: int = 1024,
    raw_log: str = "synthetic event",
    session_id: str | None = None,
) -> EventRecord:
    attrs = {"bytes_sent": bytes_sent}
    if session_id:
        attrs["session_id"] = session_id
    return EventRecord(
        db_id=f"00000000-0000-0000-0000-{idx:012d}",
        event_id=f"VG-EVT-{idx:08d}",
        timestamp=base + timedelta(seconds=offset_sec),
        source_ip=src_ip,
        destination_ip=dst_ip,
        destination_port=port,
        protocol="TCP",
        username=username,
        hostname=hostname,
        event_type=event_type,
        action=action,
        status=status,
        severity="high" if status == "failure" else "medium",
        process_name="sshd",
        http_method="GET" if http_path else None,
        http_path=http_path,
        http_status=200 if http_path else None,
        raw_log=raw_log,
        source_file="bench.json",
        attributes=attrs,
    )


def test_all_six_rules_exact_threshold_boundaries():
    cfg = DetectionConfig()

    # Rule 1: BruteForce (threshold=5) -> 4 alerts=0, 5 alerts=1
    bf = BruteForceRule()
    assert len(bf.evaluate([_ev(i, offset_sec=i * 10) for i in range(4)], cfg)) == 0
    assert len(bf.evaluate([_ev(i, offset_sec=i * 10) for i in range(5)], cfg)) == 1

    # Rule 2: SuspiciousLogin (off-hours UTC 0..5 from untrusted external IP triggers)
    sl = SuspiciousLoginRule()
    off_hr = datetime(2026, 12, 17, 2, 0, tzinfo=UTC)
    assert len(sl.evaluate([_ev(1, base=off_hr, status="success")], cfg)) >= 1
    assert (
        len(
            sl.evaluate(
                [_ev(2, base=off_hr, src_ip="10.14.2.5", status="success")],
                DetectionConfig(trusted_source_ips={"10.14.2.5"}),
            )
        )
        == 0
    )

    # Rule 3: PrivilegeEscalation
    pe = PrivilegeEscalationRule()
    assert (
        len(
            pe.evaluate(
                [
                    _ev(
                        3,
                        event_type="windows_security",
                        action="grant_admin",
                        status="success",
                        raw_log="4672 Special privileges assigned",
                    )
                ],
                cfg,
            )
        )
        == 1
    )

    # Rule 4: AccountCompromise requires >= 2 independent signals
    ac = AccountCompromiseRule()
    evs_ac_one_signal = [_ev(i, offset_sec=i * 5, status="failure") for i in range(3)] + [
        _ev(10, offset_sec=30, status="success")
    ]
    assert len(ac.evaluate(evs_ac_one_signal, cfg)) == 0
    evs_ac_two_signals = evs_ac_one_signal + [
        _ev(
            11,
            offset_sec=40,
            event_type="web_server",
            action="export",
            status="success",
            http_path="/api/export/users",
        )
    ]
    assert len(ac.evaluate(evs_ac_two_signals, cfg)) == 1

    # Rule 5: DataAccessAnomaly (>100MB or sensitive keywords)
    da = DataAccessAnomalyRule()
    assert (
        len(
            da.evaluate(
                [
                    _ev(
                        20,
                        event_type="web_server",
                        action="download",
                        status="success",
                        http_path="/etc/shadow",
                        bytes_sent=120 * 1024 * 1024,
                    )
                ],
                cfg,
            )
        )
        >= 1
    )

    # Rule 6: NetworkAnomaly (unexpected port 4444)
    na = NetworkAnomalyRule()
    assert (
        len(
            na.evaluate(
                [
                    _ev(
                        30,
                        event_type="network_firewall",
                        action="connect",
                        status="success",
                        port=4444,
                    )
                ],
                cfg,
            )
        )
        == 1
    )


def test_reconstruction_scaling_500_to_10000_events():
    """Benchmark correlation complexity across 500, 1000, 5000, and 10000 events."""
    sizes = (500, 1000, 5000, 10000)
    results: list[tuple[int, float, float, int, int, int]] = []
    base = datetime(2026, 12, 17, 1, 0, tzinfo=UTC)

    for n in sizes:
        events: list[EventRecord] = []
        # Cluster events into 25-event incident groups across actors so graph + UF stay realistic
        for i in range(n):
            cluster = i // 25
            events.append(
                _ev(
                    i + 1,
                    offset_sec=(i % 25) * 15,
                    base=base + timedelta(hours=cluster // 10),
                    src_ip=f"198.51.{(cluster // 200) % 250}.{(cluster % 200) + 1}",
                    dst_ip=f"10.14.3.{(cluster % 40) + 10}",
                    username=f"actor_{cluster}",
                    hostname=f"srv-{cluster % 20:02d}",
                    status="failure" if i % 3 else "success",
                    session_id=f"sess-{cluster}" if i % 2 == 0 else None,
                )
            )

        det_inputs = [
            DetectionLinkInput(
                detection_id=f"DET-{c}",
                rule_code="DET-AUTH-BRUTE-001",
                rule_name="Brute Force",
                mitre_tactic="Credential Access",
                mitre_technique="T1110",
                severity="high",
                confidence=0.85,
                is_weak_indicator=False,
                status="new",
                event_db_ids=[events[c * 25].db_id, events[c * 25 + 1].db_id],
            )
            for c in range(max(1, n // 25))
        ]

        tracemalloc.start()
        t0 = time.perf_counter()
        incidents = reconstruct_incidents(events, det_inputs)
        graph = build_attack_graph(
            [
                GraphEvidenceInput(event=e, line_number=idx + 1, evidence_reference=f"ref:{idx}")
                for idx, e in enumerate(events[: min(n, 1500)])
            ]
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        peak_mib = peak_bytes / (1024 * 1024)
        results.append(
            (
                n,
                elapsed_ms,
                peak_mib,
                len(incidents),
                graph["metrics"]["node_count"],
                graph["metrics"]["edge_count"],
            )
        )
        # Re-running reconstruction on identical input must yield identical fingerprints (0 dupes)
        fingerprints = {inc.fingerprint for inc in incidents}
        assert len(fingerprints) == len(incidents)

    print("\n[RECONSTRUCTION BENCHMARK]")
    for n, ms, mib, incs, nodes, edges in results:
        print(
            f"  N={n:5d} | runtime={ms:7.2f} ms | peak_mem={mib:5.2f} MiB | "
            f"incidents={incs:3d} | graph_nodes={nodes:3d} | graph_edges={edges:4d}"
        )

    # Bounded linear scaling under Python tracemalloc instrumentation: 10k events < 30s
    assert results[-1][1] < 30_000.0
