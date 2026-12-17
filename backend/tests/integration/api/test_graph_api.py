"""API integration tests using the synthetic attack_graph_demo.json scenario."""

import json
from pathlib import Path

DEMO_SCENARIO = Path(__file__).resolve().parents[3] / "sample_logs" / "attack_graph_demo.json"


def _auth_header(client):
    client.post(
        "/api/auth/register",
        json={
            "email": "graph@vaultguard.dev",
            "username": "graph_analyst",
            "full_name": "Graph Analyst",
            "password": "StrongPassword!123",
        },
    )
    tok = client.post(
        "/api/auth/login",
        json={"email": "graph@vaultguard.dev", "password": "StrongPassword!123"},
    ).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_attack_graph_demo_scenario_end_to_end_and_export(db_and_client):
    _session, client = db_and_client
    headers = _auth_header(client)

    raw_bytes = DEMO_SCENARIO.read_bytes()
    up = client.post(
        "/api/logs/upload",
        headers=headers,
        files={"file": ("attack_graph_demo.json", raw_bytes, "application/json")},
        data={"log_category": "auto"},
    )
    assert up.status_code == 201, up.text
    assert up.json()["valid_records"] == 12

    # Run detection + reconstruction
    assert client.post("/api/detections/run", headers=headers, json={}).status_code == 200
    rec = client.post("/api/reconstruction/run", headers=headers, json={})
    assert rec.status_code == 200
    inc_id = rec.json()["incidents"][0]["id"]

    # Global graph includes all 6 node types and all 4 visual risk classes
    g_res = client.get("/api/graph", headers=headers)
    assert g_res.status_code == 200
    graph = g_res.json()
    node_types = {n["node_type"] for n in graph["nodes"]}
    risk_classes = {n["risk"] for n in graph["nodes"]}
    edge_types = {e["edge_type"] for e in graph["edges"]}

    for nt in ("user_account", "ip_address", "server", "endpoint", "database", "protected_resource"):
        assert nt in node_types, f"Missing node type: {nt}"
    for rc in ("critical", "high", "normal", "unknown"):
        assert rc in risk_classes, f"Missing risk class: {rc}"
    for et in ("login_from", "connected_to", "accessed", "modified", "transferred_data_to"):
        assert et in edge_types, f"Missing edge type: {et}"

    assert graph["metrics"]["networkx_enabled"] is True
    assert graph["metrics"]["raw_events_processed"] == 12
    assert len(graph["affected_infrastructure"]["databases"]) >= 1
    assert len(graph["affected_infrastructure"]["protected_resources"]) >= 1

    # Incident isolation endpoint
    iso = client.get(f"/api/incidents/{inc_id}/graph", headers=headers)
    assert iso.status_code == 200
    assert iso.json()["metrics"]["node_count"] >= 4
    # Isolated incident excludes benign workstation-15 and unverified-relay
    iso_labels = {n["label"] for n in iso.json()["nodes"]}
    assert "unverified-relay" not in iso_labels

    # Severity filtering
    crit_only = client.get("/api/graph?severity=critical", headers=headers)
    assert crit_only.status_code == 200
    assert all(n["risk"] == "critical" for n in crit_only.json()["nodes"])

    # Export JSON downloadable artifact
    exp = client.get(f"/api/graph/export?incident_id={inc_id}", headers=headers)
    assert exp.status_code == 200
    assert "attachment" in exp.headers.get("content-disposition", "")
    exported_json = json.loads(exp.content)
    assert exported_json["export_sha256"] == iso.json()["export_sha256"]
