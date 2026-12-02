"""
Milestone 1 test: /api/health returns 200 and expected body.
No database or API key required.
"""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_ok():
    response = client.get("/api/health")
    assert response.status_code == 200, f"Expected 200, got {response.status_code}"
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "trustlens-api"
    assert "version" in body


def test_health_content_type():
    response = client.get("/api/health")
    assert "application/json" in response.headers["content-type"]
