"""
Tests for the analysis API endpoints — mocked LLM and Safe Browsing.
No real API calls are made.
"""

import pytest
from unittest.mock import AsyncMock, patch
from fastapi.testclient import TestClient

from app.main import app
from app.core.schemas import (
    LLMAnalysis, RiskLevel, Indicator, IndicatorCategory, Severity,
    UrlReputationStatus,
)

client = TestClient(app)

# A minimal valid LLMAnalysis the mock will return
MOCK_LLM_RESULT = LLMAnalysis(
    risk_level=RiskLevel.HIGH,
    risk_score=80,
    confidence="moderate",
    summary="Mock: high risk phishing message detected.",
    indicators=[
        Indicator(
            category=IndicatorCategory.URGENCY,
            severity=Severity.MEDIUM,
            evidence="30 minutes",
            explanation="Time pressure used.",
        )
    ],
    recommended_actions=["Do not click links."],
    limitations=[],
)


# ---------------------------------------------------------------------------
# /api/analyze/text
# ---------------------------------------------------------------------------

@patch("app.api.llm.get_llm_analysis", new_callable=AsyncMock, return_value=MOCK_LLM_RESULT)
@patch("app.api.url_analyzer.check_safe_browsing", new_callable=AsyncMock, return_value=(UrlReputationStatus.CHECK_UNAVAILABLE, []))
def test_analyze_text_returns_200(mock_sb, mock_llm):
    resp = client.post("/api/analyze/text", json={"text": "Your account will be suspended in 30 minutes."})
    assert resp.status_code == 200
    body = resp.json()
    assert "risk_level" in body
    assert "risk_score" in body
    assert "indicators" in body


@patch("app.api.llm.get_llm_analysis", new_callable=AsyncMock, return_value=MOCK_LLM_RESULT)
@patch("app.api.url_analyzer.check_safe_browsing", new_callable=AsyncMock, return_value=(UrlReputationStatus.CHECK_UNAVAILABLE, []))
def test_analyze_text_empty_rejected(mock_sb, mock_llm):
    resp = client.post("/api/analyze/text", json={"text": ""})
    assert resp.status_code == 422  # Pydantic min_length=1


@patch("app.api.llm.get_llm_analysis", new_callable=AsyncMock, return_value=MOCK_LLM_RESULT)
@patch("app.api.url_analyzer.check_safe_browsing", new_callable=AsyncMock, return_value=(UrlReputationStatus.CHECK_UNAVAILABLE, []))
def test_analyze_text_too_long_rejected(mock_sb, mock_llm):
    resp = client.post("/api/analyze/text", json={"text": "x" * 5001})
    assert resp.status_code == 422  # Pydantic max_length=5000


@patch("app.api.llm.get_llm_analysis", new_callable=AsyncMock, return_value=None)
@patch("app.api.url_analyzer.check_safe_browsing", new_callable=AsyncMock, return_value=(UrlReputationStatus.CHECK_UNAVAILABLE, []))
def test_analyze_text_works_without_llm(mock_sb, mock_llm):
    """When LLM returns None, heuristic fallback should still return a valid response."""
    resp = client.post(
        "/api/analyze/text",
        json={"text": "Verify your password immediately at secure-login.example."},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_level"] in ("low", "moderate", "high", "insufficient_evidence")
    assert isinstance(body["risk_score"], int)


@patch("app.api.llm.get_llm_analysis", new_callable=AsyncMock, return_value=None)
@patch("app.api.url_analyzer.check_safe_browsing", new_callable=AsyncMock, return_value=(UrlReputationStatus.CHECK_UNAVAILABLE, []))
def test_benign_message_not_high_risk(mock_sb, mock_llm):
    """Benign messages should not be flagged as high risk by heuristics alone."""
    resp = client.post(
        "/api/analyze/text",
        json={"text": "Hi, our meeting is moved to 3 PM tomorrow. See you then."},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_level"] != "high", "Benign message incorrectly labelled high risk"


# ---------------------------------------------------------------------------
# /api/analyze/url
# ---------------------------------------------------------------------------

@patch("app.api.llm.get_llm_analysis", new_callable=AsyncMock, return_value=None)
@patch("app.api.url_analyzer.check_safe_browsing", new_callable=AsyncMock, return_value=(UrlReputationStatus.NOT_ON_LIST, []))
def test_analyze_url_returns_200(mock_sb, mock_llm):
    resp = client.post("/api/analyze/url", json={"url": "https://secure-bank-verify.example/login"})
    assert resp.status_code == 200
    body = resp.json()
    assert "urls" in body
    assert len(body["urls"]) >= 1


@patch("app.api.llm.get_llm_analysis", new_callable=AsyncMock, return_value=None)
@patch("app.api.url_analyzer.check_safe_browsing", new_callable=AsyncMock, return_value=(UrlReputationStatus.CHECK_UNAVAILABLE, []))
def test_analyze_url_empty_rejected(mock_sb, mock_llm):
    resp = client.post("/api/analyze/url", json={"url": ""})
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# /api/analyze/image — invalid file type
# ---------------------------------------------------------------------------

def test_analyze_image_wrong_type_rejected():
    resp = client.post(
        "/api/analyze/image",
        files={"file": ("test.pdf", b"%PDF-fake", "application/pdf")},
    )
    assert resp.status_code == 400
    assert "Unsupported" in resp.json()["detail"]


def test_analyze_image_too_large_rejected():
    big_bytes = b"\x89PNG" + b"0" * (6 * 1024 * 1024)  # 6 MB fake PNG
    resp = client.post(
        "/api/analyze/image",
        files={"file": ("big.png", big_bytes, "image/png")},
    )
    assert resp.status_code == 413


# ---------------------------------------------------------------------------
# /api/health still works
# ---------------------------------------------------------------------------

def test_health_still_ok():
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
