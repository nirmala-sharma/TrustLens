"""
International-student scam scenarios. These must be caught even when the AI
is unavailable (rule-based fallback), and normal university messages must not
be flagged. No real API calls are made.
"""

from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.api import analyze as analyze_module
from app.core.schemas import UrlReputationStatus
from app.main import app

client = TestClient(app)
SB_OK = (UrlReputationStatus.NOT_ON_LIST, [])


@pytest.fixture(autouse=True)
def _reset_rate_limit():
    analyze_module._request_log.clear()
    yield


def analyse(text: str) -> dict:
    with patch("app.api.llm.get_llm_analysis", new_callable=AsyncMock, return_value=None), \
         patch("app.api.url_analyzer.check_safe_browsing", new_callable=AsyncMock, return_value=SB_OK):
        resp = client.post("/api/analyze/text", json={"text": text})
    assert resp.status_code == 200
    return resp.json()


SCAMS = {
    "fake immigration officer": (
        "This is Officer Davis from US Immigration. Your SEVIS record shows a violation and "
        "your visa will be cancelled. To avoid deportation you must pay a $900 compliance fee "
        "today. Do not tell your university.",
        "International Student Office",
    ),
    "fake tuition demand": (
        "Final notice from the Bursar: your tuition payment failed. Pay $2,400 within 24 hours "
        "via Zelle to keep your enrollment active.",
        "official website",
    ),
    "rental scam": (
        "Hi, the apartment near campus is still available, $650/month. I'm overseas so I can't "
        "show it, but send the deposit by Western Union and I will mail you the keys.",
        "rental deposit",
    ),
    "fake check job": (
        "Campus job: work from home as a personal assistant, $400 per week. I will send you a "
        "check, deposit it and send back the extra to my vendor.",
        "career center",
    ),
}


@pytest.mark.parametrize("name", list(SCAMS))
def test_student_scam_is_high_risk_without_ai(name):
    text, advice_snippet = SCAMS[name]
    body = analyse(text)
    assert body["risk_level"] == "high", f"{name}: {body['risk_score']}"
    actions = " ".join(body["recommended_actions"])
    assert advice_snippet in actions, f"{name}: missing student advice in {actions}"


@pytest.mark.parametrize("text", [
    "Reminder from the International Student Office: please upload your updated I-20 to the "
    "student portal before December 15. Questions? Visit us in Room 204.",
    "Spring tuition is due January 10. You can pay your tuition through the student portal.",
    "Hey, are you still looking for a roommate? The apartment viewing is Saturday at 2pm, come by!",
    "Join our free immigration law workshop for international students on Friday.",
])
def test_normal_university_messages_are_low_risk(text):
    body = analyse(text)
    assert body["risk_level"] in ("low", "insufficient_evidence"), body


def test_tuition_scam_does_not_get_immigration_advice():
    from app.api.pipeline import _student_actions
    from app.core.schemas import Indicator, IndicatorCategory, Severity
    threat = [Indicator(category=IndicatorCategory.THREAT, severity=Severity.HIGH,
                        evidence="keep your enrollment active", explanation="x")]
    tuition = " ".join(_student_actions(threat, "Pay $2,400 via Zelle to keep your enrollment active."))
    assert "Immigration agencies" not in tuition
    visa = " ".join(_student_actions(threat, "Your visa will be cancelled."))
    assert "Immigration agencies" in visa
