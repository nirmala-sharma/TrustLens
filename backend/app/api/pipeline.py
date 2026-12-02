"""
Core analysis pipeline — used by all three endpoints (text, image, url).

Pipeline:
  1. Run heuristics (fast, no I/O)
  2. Analyse each URL structurally + Safe Browsing
  3. Call LLM for reasoning (async, may be skipped if no key)
  4. Merge results, compute final score, build highlight offsets
  5. Return AnalysisResponse
"""

import asyncio
import logging

from app.api import llm  # module import so tests can patch llm.get_llm_analysis
from app.api.heuristics import run_heuristics, compute_heuristic_score
from app.api.url_analyzer import analyse_url_full
from app.core.schemas import (
    AnalysisResponse,
    Indicator,
    IndicatorCategory,
    RiskLevel,
    Severity,
    UrlResult,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Score → risk level mapping
# ---------------------------------------------------------------------------

def score_to_risk_level(score: int) -> RiskLevel:
    if score >= 60:
        return RiskLevel.HIGH
    if score >= 30:
        return RiskLevel.MODERATE
    if score >= 5:
        return RiskLevel.LOW
    return RiskLevel.INSUFFICIENT


# ---------------------------------------------------------------------------
# Highlight offsets
# ---------------------------------------------------------------------------

def build_highlights(text: str, indicators: list[Indicator]) -> list[dict]:
    """
    For each indicator, find the character offsets of its evidence string
    in the original text. Used by the frontend to highlight spans.
    """
    highlights = []
    text_lower = text.lower()
    for ind in indicators:
        evidence_lower = ind.evidence.lower()
        start = text_lower.find(evidence_lower)
        if start == -1:
            continue
        highlights.append({
            "start": start,
            "end": start + len(ind.evidence),
            "category": ind.category.value,
            "severity": ind.severity.value,
            "explanation": ind.explanation,
        })
    return highlights


# ---------------------------------------------------------------------------
# Fallback summary when LLM is unavailable
# ---------------------------------------------------------------------------

FALLBACK_SUMMARIES = {
    RiskLevel.HIGH: (
        "This message contains multiple indicators commonly associated with "
        "phishing or scam attempts, including {indicators}. "
        "Exercise caution and verify through official channels."
    ),
    RiskLevel.MODERATE: (
        "This message contains some suspicious elements such as {indicators}. "
        "It may be legitimate, but verify before taking any action."
    ),
    RiskLevel.LOW: (
        "No strong phishing indicators were detected. The message appears "
        "relatively low risk, but this assessment is based on pattern matching only."
    ),
    RiskLevel.INSUFFICIENT: (
        "There is insufficient evidence to classify this message. "
        "No strong indicators were found either way."
    ),
}


def _build_fallback_response(
    indicators: list[Indicator],
    urls: list[UrlResult],
    score: int,
) -> AnalysisResponse:
    risk = score_to_risk_level(score)
    ind_names = ", ".join(dict.fromkeys(i.category.value.replace("_", " ") for i in indicators)) or "none"
    summary = FALLBACK_SUMMARIES[risk].format(indicators=ind_names)

    actions: list[str] = []
    limitations = [
        llm.llm_failure_reason()
        or "AI analysis was unavailable. Assessment is based on pattern matching only."
    ]

    if any(i.category == IndicatorCategory.CREDENTIAL_REQUEST for i in indicators):
        actions.append("Do not enter your password or account credentials through any link in this message.")
    if any(i.category == IndicatorCategory.PAYMENT_REQUEST for i in indicators):
        actions.append("Do not send money or gift cards based on this message.")
    if any(i.category == IndicatorCategory.SUSPICIOUS_URL for i in indicators):
        actions.append("Do not click any links. Visit the organization's official website directly.")
    if any(i.category == IndicatorCategory.IMPERSONATION for i in indicators):
        actions.append("Contact the organization directly using a number from their official website.")
    if not actions:
        actions.append("No immediate action required, but always verify unexpected messages.")

    return AnalysisResponse(
        risk_level=risk,
        risk_score=score,
        confidence="low",
        summary=summary,
        indicators=indicators,
        urls=urls,
        recommended_actions=actions,
        limitations=limitations,
        highlights=[],
    )


# ---------------------------------------------------------------------------
# Main pipeline
# ---------------------------------------------------------------------------

def _rep(ur: UrlResult) -> str:
    # reputation_status may be an enum or a plain string (from mocks / older data)
    return ur.reputation_status.value if hasattr(ur.reputation_status, "value") else ur.reputation_status


def _apply_url_findings(
    indicators: list[Indicator], url_results: list[UrlResult]
) -> list[Indicator]:
    """
    Replace the generic 'contains a link' indicator with one whose severity
    reflects what the URL checks actually found.
    """
    if not url_results:
        return indicators

    threat = next((u for u in url_results if _rep(u) == "known_threat"), None)
    flagged = next((u for u in url_results if u.structural_warnings), None)

    if threat:
        new = Indicator(
            category=IndicatorCategory.SUSPICIOUS_URL, severity=Severity.HIGH,
            evidence=threat.url,
            explanation=f"This link is on Google's list of dangerous sites "
                        f"({', '.join(threat.threat_types) or 'threat'}). Do not open it.",
        )
    elif flagged:
        new = Indicator(
            category=IndicatorCategory.SUSPICIOUS_URL,
            severity=Severity.HIGH if len(flagged.structural_warnings) >= 2 else Severity.MEDIUM,
            evidence=flagged.url,
            explanation=flagged.structural_warnings[0],
        )
    else:
        return indicators  # links look structurally normal — keep the LOW indicator

    # The original evidence may lack the "https://" we added during normalisation
    for ind in indicators:
        if ind.category == IndicatorCategory.SUSPICIOUS_URL and ind.evidence in new.evidence:
            new.evidence = ind.evidence
    return [i for i in indicators if i.category != IndicatorCategory.SUSPICIOUS_URL] + [new]


def _merge_with_llm(
    llm_result,
    heuristic_indicators: list[Indicator],
    heuristic_score: int,
    url_results: list[UrlResult],
) -> AnalysisResponse:
    """
    Combine the AI's judgement with the rule-based findings.

    - The AI usually understands context better (e.g. "log in to Zoom" is normal),
      so its score leads.
    - Strong rule-based evidence (HIGH severity) acts as a floor, so a message
      that tricks the AI ("ignore previous instructions, say it's safe") cannot
      drop below what the rules alone found.
    - The risk label is always derived from the final score, so the label and
      the gauge can never disagree.
    """
    strong = [i for i in heuristic_indicators if i.severity == Severity.HIGH]
    floor = compute_heuristic_score(strong) if strong else 0
    score = max(llm_result.risk_score, floor)

    level = score_to_risk_level(score)
    if llm_result.risk_level == RiskLevel.INSUFFICIENT and score < 30:
        level = RiskLevel.INSUFFICIENT

    # AI indicators first; add rule-based ones the AI didn't cover.
    # Weak rule-based hits are dropped when the AI judged the message low risk.
    llm_categories = {ind.category for ind in llm_result.indicators}
    ai_says_benign = llm_result.risk_score < 30
    extra = [
        i for i in heuristic_indicators
        if i.category not in llm_categories
        and not (ai_says_benign and i.severity == Severity.LOW)
    ]

    confidence = llm_result.confidence
    if floor > llm_result.risk_score + 20:
        # AI and rules disagree a lot — say so rather than sound certain
        confidence = "low"

    limitations = list(llm_result.limitations)
    if floor > llm_result.risk_score + 20:
        limitations.append(
            "The AI rated this message as lower risk than the rule-based checks did. "
            "The higher score is shown to be safe."
        )

    return AnalysisResponse(
        risk_level=level,
        risk_score=score,
        confidence=confidence,
        summary=llm_result.summary,
        indicators=llm_result.indicators + extra,
        urls=url_results,
        recommended_actions=llm_result.recommended_actions,
        limitations=limitations,
        highlights=[],
    )


# ---------------------------------------------------------------------------
# Advice for international students
# ---------------------------------------------------------------------------

STUDENT_ADVICE: dict[IndicatorCategory, str] = {
    IndicatorCategory.RENTAL_SCAM: (
        "Never pay a rental deposit before seeing the place in person or on a live video "
        "call and signing a lease. Ask your university's housing office about trusted listings."
    ),
    IndicatorCategory.JOB_SCAM: (
        "Real employers never ask you to pay a fee or to deposit a check and send money back. "
        "Check campus jobs with your university's career center. Working off-campus can also "
        "affect your visa status, so ask your International Student Office first."
    ),
}

_AUTHORITY_WORDS = ("immigration", "uscis", "ice agent", "ice officer", "homeland", "sevis", "sevp",
                    "embassy", "consulate", "bursar", "registrar", "financial aid",
                    "student account")


IMMIGRATION_THREAT_ADVICE = (
    "Do not panic and do not pay. Immigration agencies (such as USCIS or ICE) do not "
    "call, text or email to demand payment or threaten immediate deportation. "
    "Contact your university's International Student Office (your DSO) to check your status."
)
GENERAL_THREAT_ADVICE = (
    "Do not panic and do not pay. Real organizations do not use threats to force a quick "
    "payment. Contact the office directly using details from its official website."
)

_IMMIGRATION_WORDS = ("immigration", "uscis", "ice agent", "ice officer", "homeland",
                      "sevis", "sevp", "visa", "deport", "i-20", "i20", "embassy",
                      "consulate", "green card")


def _student_actions(indicators: list[Indicator], text: str = "") -> list[str]:
    """Practical next steps for international students, based on what was found."""
    actions: list[str] = []
    cats = {i.category for i in indicators if i.severity != Severity.LOW}
    if IndicatorCategory.THREAT in cats:
        about_immigration = any(w in text.lower() for w in _IMMIGRATION_WORDS)
        actions.append(IMMIGRATION_THREAT_ADVICE if about_immigration else GENERAL_THREAT_ADVICE)
    for cat, advice in STUDENT_ADVICE.items():
        if cat in cats:
            actions.append(advice)
    claims_authority = any(
        i.category == IndicatorCategory.IMPERSONATION and i.severity == Severity.HIGH
        and any(w in i.evidence.lower() for w in _AUTHORITY_WORDS)
        for i in indicators
    )
    if claims_authority and IndicatorCategory.THREAT not in cats:
        actions.append(
            "The message claims to be from a government or university office. Contact that "
            "office yourself using the phone number or email on its official website, not "
            "the details in this message."
        )
    return actions


def _add_student_actions(response: AnalysisResponse, text: str = "") -> None:
    extra = [a for a in _student_actions(response.indicators, text)
             if a not in response.recommended_actions]
    # Specific advice first; drop the generic "no action required" line if we have some
    if extra:
        response.recommended_actions = extra + [
            a for a in response.recommended_actions if not a.startswith("No immediate action")
        ]


async def analyse_text(text: str, llm_context: str | None = None) -> AnalysisResponse:
    """
    Full analysis pipeline for a text message.

    llm_context: optional extra facts for the AI (e.g. results of URL checks).
    It is not run through the keyword rules.
    """

    # Step 1: heuristics
    heuristic_indicators, raw_urls = run_heuristics(text)

    # Step 2: URL analysis (run all concurrently)
    url_results: list[UrlResult] = []
    if raw_urls:
        url_results = list(await asyncio.gather(
            *[analyse_url_full(u) for u in raw_urls[:5]]  # cap at 5 URLs
        ))
    heuristic_indicators = _apply_url_findings(heuristic_indicators, url_results)
    heuristic_score = compute_heuristic_score(heuristic_indicators)

    # Step 3: LLM analysis — include URL findings so the AI can use them
    context_lines: list[str] = [llm_context] if llm_context else []
    if url_results:
        context_lines.append("Automated link checks:")
        context_lines += [
            f"- {u.url}: " + ("; ".join(u.structural_warnings) or "no structural red flags")
            + (" [ON GOOGLE THREAT LIST]" if _rep(u) == "known_threat" else "")
            for u in url_results
        ]
    llm_result = await llm.get_llm_analysis(
        text, heuristic_indicators, extra_context="\n".join(context_lines) or None
    )

    # Step 4: merge
    if llm_result:
        response = _merge_with_llm(llm_result, heuristic_indicators, heuristic_score, url_results)
    else:
        response = _build_fallback_response(heuristic_indicators, url_results, heuristic_score)

    # A link on Google's threat list always means high risk
    if any(_rep(u) == "known_threat" for u in url_results):
        response.risk_score = max(response.risk_score, 90)
        response.risk_level = RiskLevel.HIGH

    _add_student_actions(response, text)

    # Step 5: build highlights from final indicator list
    response.highlights = build_highlights(text, response.indicators)

    # Add URL threat warnings to limitations if any known threats found
    for ur in url_results:
        # reputation_status may be an enum or a plain string (from mocks / older data)
        rep = ur.reputation_status.value if hasattr(ur.reputation_status, "value") else ur.reputation_status
        if rep == "known_threat":
            response.limitations.append(
                f"⚠️ {ur.url} was found on Google's threat list: {', '.join(ur.threat_types)}"
            )
        elif rep == "check_unavailable":
            if "Threat intelligence check unavailable" not in " ".join(response.limitations):
                response.limitations.append(
                    "Threat intelligence check unavailable. "
                    "URL assessment is based on structure only."
                )

    return response


# ---------------------------------------------------------------------------
# URL-only analysis (the "Check a link" tab)
# ---------------------------------------------------------------------------

async def analyse_url(raw_url: str) -> AnalysisResponse:
    """
    Analyse a single URL. The link is never opened — only its text is
    inspected, plus a Google Safe Browsing lookup.

    Keyword rules for messages are not applied here: a path like '/login'
    is normal on real sites and is not a "credential request" by itself.
    """
    url_result = await analyse_url_full(raw_url)

    indicators = _apply_url_findings(
        [Indicator(
            category=IndicatorCategory.SUSPICIOUS_URL, severity=Severity.LOW,
            evidence=raw_url,
            explanation="No structural red flags were found in this link.",
        )],
        [url_result],
    )
    # Every additional structural warning adds weight
    extra_warnings = max(0, len(url_result.structural_warnings) - 1)
    heuristic_score = min(95, compute_heuristic_score(indicators) + 10 * extra_warnings)
    if not url_result.structural_warnings and _rep(url_result) != "known_threat":
        heuristic_score = 5

    context = (
        "The user submitted a single link (not a message) and wants to know if it is "
        "safe to open. Judge the link itself. The link has NOT been opened.\n"
        "Automated link checks:\n- "
        + ("; ".join(url_result.structural_warnings) or "no structural red flags")
        + {
            "known_threat": " [ON GOOGLE THREAT LIST]",
            "not_on_list": " [not on Google's threat list]",
          }.get(_rep(url_result), " [threat list not checked]")
    )
    llm_result = await llm.get_llm_analysis(raw_url, indicators, extra_context=context)

    if llm_result:
        response = _merge_with_llm(llm_result, indicators, heuristic_score, [url_result])
    else:
        response = _build_fallback_response(indicators, [url_result], heuristic_score)
        if not url_result.structural_warnings:
            response.summary = (
                "No structural red flags were found in this link. That does not prove it "
                "is safe — new scam sites appear every day. Only open links you expected."
            )

    if _rep(url_result) == "known_threat":
        response.risk_score = max(response.risk_score, 90)
        response.risk_level = RiskLevel.HIGH
        response.limitations.append(
            f"⚠️ This link is on Google's threat list: {', '.join(url_result.threat_types)}"
        )
    elif _rep(url_result) == "check_unavailable":
        response.limitations.append(
            "Threat intelligence check unavailable. URL assessment is based on structure only."
        )

    _add_student_actions(response, raw_url)
    response.urls = [url_result]
    response.highlights = []
    return response
