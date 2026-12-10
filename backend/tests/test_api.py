import os, sys
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from main import app

@pytest.fixture
def client():
    with TestClient(app) as client: yield client

def test_check_validation_and_shape(client):
    assert client.post("/api/check/message", json={"text":""}).status_code == 422
    assert client.post("/api/check/url", json={"text":"x" * 2001}).status_code == 422
    response = client.post("/api/check/url", json={"text":"https://example.com/account"})
    assert response.status_code == 200
    assert set(response.json()) == {"score", "label", "reasons", "action"}
    message = client.post("/api/check/message", json={"text":"Police alone is not enough to call this a scam."})
    assert message.status_code == 200 and message.json()["label"] == "Safe"
    app_check = client.post("/api/check/app", json={"name":"Notes", "package":"org.notes", "permissions":["READ_SMS"], "source":"play_store"})
    assert app_check.status_code == 200 and app_check.json()["risk_percent"] == app_check.json()["score"]

def test_other_endpoints(client):
    assert client.get("/api/health").json()["status"] == "ok"
    assert len(client.get("/api/topics").json()) == 3
    assert len(client.get("/api/quiz").json()) == 10
    assert client.get("/api/report").json()["helpline"] == "1930"
    body = {"answers":[2,1,2,2,1,1,1,1,1,1]}
    result = client.post("/api/quiz/submit", json=body)
    assert result.status_code == 200 and result.json()["total"] == 10
    assert "since_server_start" in client.get("/api/stats").json()

def test_rate_limit(client):
    statuses = [client.post("/api/check/url", json={"text":"https://example.com"}).status_code for _ in range(31)]
    assert 429 in statuses

def test_admin_requires_key(client, monkeypatch):
    monkeypatch.delenv("ADMIN_API_KEY", raising=False)
    payload = {"q":"Q?","a":["a","b","c","d"],"correct":0,"why":"because"}
    assert client.post("/api/admin/quiz", json=payload).status_code == 503
    monkeypatch.setenv("ADMIN_API_KEY", "expected")
    assert client.post("/api/admin/quiz", json=payload, headers={"X-Admin-Key":"wrong"}).status_code == 401
