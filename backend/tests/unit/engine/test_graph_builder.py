"""Unit and scalability tests for evidence-backed Attack Graph builder."""

from datetime import UTC, datetime, timedelta

from app.engine.correlation.graph_builder import (
    GraphEvidenceInput,
    build_attack_graph,
)
from app.engine.detection.contracts import EventRecord

_T0 = datetime(2026, 12, 16, 3, 0, 0, tzinfo=UTC)


def _ev_in(idx: int, **kw) -> GraphEvidenceInput:
    ev = EventRecord(
        db_id=f"20000000-0000-0000-0000-{idx:012d}",
        event_id=f"VG-EVT-{idx:016d}",
        timestamp=_T0 + timedelta(seconds=kw.pop("offset", idx)),
        source_ip=kw.pop("source_ip", "198.51.100.77"),
        destination_ip=kw.pop("destination_ip", "10.14.3.22"),
        destination_port=kw.pop("destination_port", 22),
        protocol=kw.pop("protocol", "TCP"),
        username=kw.pop("username", "k.verma_svc"),
        hostname=kw.pop("hostname", "app-srv-01"),
        event_type=kw.pop("event_type", "authentication"),
        action=kw.pop("action", "ssh_login"),
        status=kw.pop("status", "failure"),
        severity=kw.pop("severity", "medium"),
        process_name=kw.pop("process_name", None),
        http_method=kw.pop("http_method", None),
        http_path=kw.pop("http_path", None),
        http_status=kw.pop("http_status", None),
        raw_log=kw.pop("raw_log", "synthetic"),
        source_file="test.json",
        attributes=kw.pop("attributes", {}),
    )
    return GraphEvidenceInput(event=ev, line_number=idx, evidence_reference=f"test.json:line {idx}")


def test_graph_collapses_500_events_without_node_or_edge_explosion():
    # 500 repeated SSH events across 10 servers -> should collapse cleanly into ~12 nodes and ~20 edges!
    inputs = [
        _ev_in(
            i,
            offset=i,
            source_ip="198.51.100.77",
            hostname=f"app-srv-{(i % 10):02d}",
            username="k.verma_svc",
        )
        for i in range(1, 501)
    ]
    graph = build_attack_graph(inputs, max_nodes=120)
    assert graph["metrics"]["raw_events_processed"] == 500
    assert graph["metrics"]["networkx_enabled"] is True
    assert graph["metrics"]["node_count"] == 12  # 1 IP + 1 user + 10 servers
    assert graph["metrics"]["edge_count"] == 11  # 1 IP->user + 10 user->server aggregated edges
    assert graph["truncated"] is False
    total_edge_weight = sum(e["weight"] for e in graph["edges"])
    assert total_edge_weight >= 500


def test_graph_never_invents_edges_for_isolated_unknown_node():
    inputs = [
        _ev_in(
            1,
            source_ip=None,
            destination_ip=None,
            username=None,
            hostname="unverified-relay",
            event_type="linux_system",
            action="daemon_notice",
            status="unknown",
            severity="low",
        )
    ]
    graph = build_attack_graph(inputs)
    assert len(graph["nodes"]) == 1
    assert graph["nodes"][0]["risk"] == "unknown"
    assert graph["edges"] == []
    assert len(graph["timeline_events"]) == 1


def test_graph_builds_semantic_categories_and_forensic_metadata():
    inputs = [
        _ev_in(
            1,
            source_ip="203.0.113.55",
            destination_ip="10.14.8.10",
            destination_port=5432,
            username="root",
            hostname="prod-db-02",
            event_type="web_server",
            action="http_get",
            http_path="/api/v1/export/payroll",
            status="success",
            severity="critical",
        )
    ]
    graph = build_attack_graph(inputs)
    cats = {n["category"] for n in graph["nodes"]}
    assert "external_ip" in cats
    assert "privileged_account" in cats
    assert "network_service" in cats
    assert "sensitive_resource" in cats
    first_ev = graph["nodes"][0]["supporting_events"][0]
    assert first_ev["source_file"] == "test.json"
    assert first_ev["line_number"] == 1
    assert first_ev["source_ip"] == "203.0.113.55"
