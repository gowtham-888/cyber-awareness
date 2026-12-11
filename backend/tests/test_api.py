import os, sys, secrets
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from argon2 import PasswordHasher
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

def test_admin_login_session_logout_and_quiz_crud(client, monkeypatch):
    password = secrets.token_urlsafe(16)
    password_hash = PasswordHasher().hash(password)
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", password_hash)
    monkeypatch.setenv("COOKIE_SECURE", "false")

    payload = {"q":"Q?","a":["a","b","c","d"],"correct":0,"why":"because"}
    assert client.get("/api/admin/session").status_code == 401
    assert client.post("/api/admin/quiz", json=payload).status_code == 401

    wrong = client.post("/api/admin/login", json={"password":secrets.token_urlsafe(16)})
    assert wrong.status_code == 401
    assert wrong.json()["detail"] == "Incorrect password"

    login = client.post("/api/admin/login", json={"password":password})
    assert login.status_code == 200
    csrf = login.json()["csrfToken"]
    headers = {"X-CSRF-Token": csrf}

    assert client.get("/api/admin/session").status_code == 200
    assert client.post("/api/admin/quiz", json=payload).status_code == 403
    assert client.post("/api/admin/quiz", json=payload, headers=headers).status_code == 200
    assert len(client.get("/api/quiz").json()) == 11
    assert client.put("/api/admin/quiz/10", json={"q":"Edited?","a":["a","b","c","d"],"correct":1,"why":"edited"}, headers=headers).status_code == 200
    assert client.get("/api/quiz").json()[10]["q"] == "Edited?"
    assert client.delete("/api/admin/quiz/10", headers=headers).status_code == 200

    assert client.post("/api/admin/logout", headers=headers).status_code == 200
    assert client.get("/api/admin/session").status_code == 401


def test_admin_topic_crud(client, monkeypatch):
    password = secrets.token_urlsafe(16)
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", PasswordHasher().hash(password))
    monkeypatch.setenv("COOKIE_SECURE", "false")
    login = client.post("/api/admin/login", json={"password":password})
    csrf = login.json()["csrfToken"]
    headers = {"X-CSRF-Token": csrf}
    payload = {"label":"Test article","icon":"book","color":"blue","title":"Test title","lead":"Lead","what":"What","signs":["Sign"],"example":"Example","protect":["Protect"]}

    assert client.post("/api/admin/topics/test", json=payload, headers=headers).status_code == 200
    assert "test" in client.get("/api/topics").json()
    assert client.put("/api/admin/topics/test", json={**payload,"title":"Updated"}, headers=headers).status_code == 200
    assert client.delete("/api/admin/topics/test", headers=headers).status_code == 200


def test_admin_repeated_attempt_lockout(client, monkeypatch):
    password = secrets.token_urlsafe(16)
    monkeypatch.setenv("ADMIN_PASSWORD_HASH", PasswordHasher().hash(password))
    monkeypatch.setenv("COOKIE_SECURE", "false")
    statuses = [client.post("/api/admin/login", json={"password":secrets.token_urlsafe(16)}).status_code for _ in range(6)]
    assert 401 in statuses
    assert 429 in statuses
