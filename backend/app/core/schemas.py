"""
Shared Pydantic request/response schemas for all analysis endpoints.
The LLM must return JSON that validates against LLMAnalysis.
"""

from enum import Enum
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class RiskLevel(str, Enum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    INSUFFICIENT = "insufficient_evidence"


class IndicatorCategory(str, Enum):
    URGENCY = "urgency"
    CREDENTIAL_REQUEST = "credential_request"
    PAYMENT_REQUEST = "payment_request"
    IMPERSONATION = "impersonation"
    SUSPICIOUS_URL = "suspicious_url"
    THREAT = "threat"
    JOB_SCAM = "job_scam"
    PRIZE_SCAM = "prize_scam"
    RENTAL_SCAM = "rental_scam"
    UNUSUAL_SENDER = "unusual_sender"
    OTHER = "other"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class UrlReputationStatus(str, Enum):
    KNOWN_THREAT = "known_threat"
    NOT_ON_LIST = "not_on_list"
    NOT_CHECKED = "not_checked"
    CHECK_UNAVAILABLE = "check_unavailable"


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------

class Indicator(BaseModel):
    category: IndicatorCategory
    severity: Severity
    evidence: str = Field(description="Exact phrase or text from the message")
    explanation: str = Field(description="Why this is suspicious")


class UrlResult(BaseModel):
    url: str
    domain: str
    reputation_status: UrlReputationStatus = UrlReputationStatus.NOT_CHECKED
    structural_warnings: list[str] = []
    threat_types: list[str] = []  # from Google Safe Browsing


# ---------------------------------------------------------------------------
# LLM output — what the AI must return (validated strictly)
# ---------------------------------------------------------------------------

class LLMAnalysis(BaseModel):
    """
    Structured output the LLM must return.
    Validated before being sent to the frontend.
    """
    risk_level: RiskLevel
    risk_score: int = Field(ge=0, le=100, description="Heuristic score 0-100")
    confidence: str = Field(description="high | moderate | low")
    summary: str
    indicators: list[Indicator] = []
    recommended_actions: list[str] = []
    limitations: list[str] = []


# ---------------------------------------------------------------------------
# API request / response shapes
# ---------------------------------------------------------------------------

class TextAnalysisRequest(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


class ImageAnalysisResponse(BaseModel):
    extracted_text: str
    char_count: int
    analysis: "AnalysisResponse"


class UrlAnalysisRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2000)


class AnalysisResponse(BaseModel):
    """Final response returned to the frontend for all analysis types."""
    risk_level: RiskLevel
    risk_score: int
    confidence: str
    summary: str
    indicators: list[Indicator] = []
    urls: list[UrlResult] = []
    recommended_actions: list[str] = []
    limitations: list[str] = []
    # For highlighting — character offsets of each indicator's evidence in original text
    highlights: list[dict] = []
