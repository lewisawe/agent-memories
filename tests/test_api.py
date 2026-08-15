"""API route tests (offline): validation, routing, error handling, serialization.

The data layer (cases/memory/agent/db) is monkeypatched, so no CockroachDB or Bedrock
call is made. Run: PYTHONPATH=src uv run pytest -q tests/test_api.py
"""
from fastapi.testclient import TestClient

from fraud_blackbox import agent, cases, db
from fraud_blackbox import memory as mem
from fraud_blackbox.api import app

client = TestClient(app)


def test_health(monkeypatch):
    monkeypatch.setattr(db, "db_latency_ms", lambda: 3.1)
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["db_latency_ms"] == 3.1
    assert "cluster_region" in body and "model" in body


def test_list_cases(monkeypatch):
    monkeypatch.setattr(cases, "list_cases",
                        lambda limit=50: [{"case_id": "c1", "description": "x", "amount": 1.0,
                                           "currency": "USD", "status": "open",
                                           "created_at": "2026-01-01T00:00:00", "action": None,
                                           "decided_at": None}])
    r = client.get("/api/cases")
    assert r.status_code == 200
    assert r.json()[0]["case_id"] == "c1"


def test_create_case(monkeypatch):
    monkeypatch.setattr(cases, "create_case", lambda *a, **k: "new-id")
    r = client.post("/api/cases", json={"description": "wire $9,500 to offshore", "amount": 9500})
    assert r.status_code == 200 and r.json()["case_id"] == "new-id"


def test_create_case_rejects_blank_description():
    r = client.post("/api/cases", json={"description": ""})
    assert r.status_code == 422  # min_length violated


def test_create_case_rejects_oversized_description():
    r = client.post("/api/cases", json={"description": "x" * 2001})
    assert r.status_code == 422  # max_length violated


def test_get_case_404(monkeypatch):
    monkeypatch.setattr(cases, "get_case", lambda cid: None)
    r = client.get("/api/cases/does-not-exist")
    assert r.status_code == 404


def test_triage(monkeypatch):
    monkeypatch.setattr(cases, "get_case", lambda cid: {"case_id": cid, "description": "d"})
    monkeypatch.setattr(agent, "triage",
                        lambda cid, agent_id=None: {"case_id": cid, "claimed": True,
                                                    "action": "escalate", "confidence": 0.95})
    r = client.post("/api/cases/abc/triage", json={})
    assert r.status_code == 200 and r.json()["action"] == "escalate"


def test_replay_404_when_undecided(monkeypatch):
    monkeypatch.setattr(mem, "replay_case", lambda cid: {"case_id": cid, "decided": False})
    r = client.get("/api/cases/abc/replay")
    assert r.status_code == 404


def test_recall(monkeypatch):
    monkeypatch.setattr(mem, "recall_patterns", lambda q, k=3: [{"label": "Structuring", "distance": 0.9}])
    monkeypatch.setattr(mem, "recall_memory",
                        lambda q, k=5, as_of_hlc=None: [{"content": "m", "distance": 1.0, "case_id": "c1"}])
    r = client.post("/api/recall", json={"query": "threshold", "k": 3})
    assert r.status_code == 200
    body = r.json()
    assert body["patterns"][0]["label"] == "Structuring" and len(body["memories"]) == 1


def test_recall_rejects_blank_query():
    r = client.post("/api/recall", json={"query": ""})
    assert r.status_code == 422


def test_recall_includes_sql(monkeypatch):
    monkeypatch.setattr(mem, "recall_patterns", lambda q, k=3: [])
    monkeypatch.setattr(mem, "recall_memory", lambda q, k=5, as_of_hlc=None: [])
    r = client.post("/api/recall", json={"query": "threshold", "k": 3})
    assert r.status_code == 200
    assert "AS OF SYSTEM TIME" not in r.json()["sql"]["memories"]
    assert "embedding <->" in r.json()["sql"]["memories"]


def test_counterfactual_404_when_undecided(monkeypatch):
    monkeypatch.setattr(mem, "counterfactual", lambda cid: {"case_id": cid, "decided": False})
    r = client.get("/api/cases/abc/counterfactual")
    assert r.status_code == 404


def test_counterfactual_ok(monkeypatch):
    monkeypatch.setattr(mem, "counterfactual",
                        lambda cid: {"case_id": cid, "decided": True, "verdict": "stable",
                                     "then": [], "now": [], "newly_ranked": []})
    r = client.get("/api/cases/abc/counterfactual")
    assert r.status_code == 200 and r.json()["verdict"] == "stable"


def test_integrity(monkeypatch):
    monkeypatch.setattr(mem, "verify_integrity",
                        lambda case_id=None: {"ok": True, "rows_verified": 12, "results": []})
    r = client.get("/api/integrity")
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["rows_verified"] == 12


def test_vectormap(monkeypatch):
    monkeypatch.setattr(mem, "vector_map",
                        lambda memory_limit=80: {"points": [{"type": "pattern", "x": 0.1, "y": 0.2}],
                                                 "patterns": 1, "memories": 0})
    r = client.get("/api/vectormap")
    assert r.status_code == 200 and r.json()["points"][0]["type"] == "pattern"


def test_create_pattern(monkeypatch):
    monkeypatch.setattr(mem, "add_known_pattern", lambda *a, **k: "pat-1")
    r = client.post("/api/patterns", json={"label": "Layering via crypto",
                                           "description": "rapid in-out through a mixer", "severity": "high"})
    assert r.status_code == 200 and r.json()["pattern_id"] == "pat-1"


def test_create_pattern_rejects_bad_severity():
    r = client.post("/api/patterns", json={"label": "x", "description": "y", "severity": "critical"})
    assert r.status_code == 422


def test_create_pattern_rejects_blank_label():
    r = client.post("/api/patterns", json={"label": "", "description": "y"})
    assert r.status_code == 422
