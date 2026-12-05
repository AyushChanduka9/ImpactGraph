from fastapi.testclient import TestClient

from impactgraph.api.main import app

client = TestClient(app)


def test_health():
    assert client.get("/health").json()["status"] == "ok"


def test_dataset_and_graph_endpoints():
    d = client.get("/api/dataset").json()
    assert d["summary"]["node_count"] >= 85
    g = client.get("/api/graph").json()
    assert len(g["nodes"]) == d["summary"]["node_count"] and len(g["edges"]) == d["summary"]["edge_count"]
    assert client.get("/api/nodes/app-erp").json()["type"] == "application"
    assert client.get("/api/nodes/ghost").status_code == 404


def test_continuity_endpoint():
    res = client.get("/api/continuity").json()
    assert res and all(r["satisfied"] for r in res)
