"""
Heuristic engine — rule-based pre-analysis before the LLM is called.

Detects:
- Urgency / pressure tactics
- Credential and payment requests
- Brand impersonation signals
- Suspicious URL patterns in text
- Job scam and prize scam patterns

Returns a list of Indicator objects and extracts URLs.
Does NOT call any external service.
"""

import re
from app.core.schemas import Indicator, IndicatorCategory, Severity


# ---------------------------------------------------------------------------
# Pattern library
# ---------------------------------------------------------------------------

URGENCY_PATTERNS = [
    # A deadline ("within 24 hours", "in 30 minutes") — not every mention of time
    r"\b(within|in)\s*(the\s*next\s*)?\d+\s*(minutes?|mins?|hours?|hrs?|days?)\b",
    r"\bimmediately\b",
    r"\burgent(ly)?\b",
    r"\bact now\b",
    r"\bexpires?\s*(today|soon|in\s*\d+)\b",
    r"\bdeadline\b",
    r"\blast\s*chance\b",
    r"\bsuspend(ed|ing)?\b",
    r"\bdeactivat(ed|ing)?\b",
    r"\blimit(ed)?\s*time\b",
    r"\bwarning\b",
    r"\balert\b",
    r"\bcritical\b",
    r"\bfinal\s*notice\b",
    r"\baction\s*required\b",
]

CREDENTIAL_PATTERNS = [
    r"\bverify\s*(your\s*)?(password|account|identity|details|info)\b",
    r"\bconfirm\s*(your\s*)?(password|account|identity|details|login)\b",
    r"\benter\s*(your\s*)?(password|pin|ssn|social\s*security)\b",
    r"\bprovide\s*(your\s*)?(credentials?|password|login)\b",
    r"\bupdate\s*(your\s*)?(account|password|billing)\b",
    # Asking the recipient to hand over a one-time code (a genuine code
    # message says "do not share" — that alone is not a request)
    r"\b(share|send|give|tell|forward|read\s*out|reply\s*with)\s*(me\s*|us\s*)?"
    r"(the\s*|your\s*|that\s*|this\s*)?(\d+.digit\s*)?"
    r"(code|otp|one.?time.?(password|code)|verification\s*code|authentication\s*code|pin)\b",
]

# Mentioning a login on its own is common in normal messages ("log in to Zoom"),
# so it is only a weak signal.
WEAK_CREDENTIAL_PATTERNS = [
    r"\bsign\s*in\b",
    r"\blog\s*in\b",
]

PAYMENT_PATTERNS = [
    r"\bpay\s*(a\s*)?(small\s*)?(fee|charge|amount)\b",
    r"\bprocessing\s*fee\b",
    r"\bdelivery\s*fee\b",
    r"\bsend\s*\$?\d+\b",
    r"\bwire\s*transfer\b",
    r"\bgift\s*card\b",
    r"\bitunes?\s*card\b",
    r"\bgoogle\s*play\s*card\b",
    r"\bcrypto(currency)?\b",
    r"\bbitcoin\b",
    r"\bpayment\s*required\b",
    r"\bunlock\s*your\s*(account|package|parcel)\b",
    # Hard-to-reverse payment methods scammers prefer
    r"\bwestern\s*union\b",
    r"\bmoney\s*gram\b",
    r"\bmoney\s*order\b",
    r"\b(via|by|through|on|with|using)\s*(zelle|venmo|cash\s*app)\b",
    # Fines / fees demanded by "officials" or "the university"
    r"\b(compliance|clearance|penalty|processing|registration|visa|sevis)\s*fee\b",
    r"\bpay\s*(a\s*|the\s*)?\$\s?\d[\d,]*(\.\d{2})?\b",
    r"\bpay\s*(the\s*|a\s*)?(fine|penalty)\b",
    # Fake-check scam: "deposit the check and send back the extra"
    r"\bsend\s*(back\s*)?the\s*(extra|difference|remaining|excess|balance)\b",
    r"\bsend\s*(me\s*)?the\s*deposit\b",
]

# Threats used to frighten the recipient — especially international students
# (immigration status, deportation, arrest) or to isolate them from help.
THREAT_PATTERNS = [
    r"\bdeport(ed|ation)?\b",
    r"\b(arrest(ed)?|warrant)\b",
    r"\bvisa\s*(will\s*be\s*|has\s*been\s*|is\s*being\s*)?(cancel+ed|revoked|terminated|suspended|invalid)\b",
    r"\b(cancel|revoke|terminate)\s*(your\s*)?(visa|status|sevis|i-?20)\b",
    r"\b(sevis|immigration)\s*(record\s*)?(violation|problem|issue)\b",
    r"\blegal\s*action\b",
    r"\bpolice\s*will\b",
    r"\b(do\s*not|don'?t)\s*tell\s*(anyone|your\s*(university|school|family|parents|friends))\b",
    r"\bkeep\s*this\s*(confidential|secret|private)\b",
    r"\bstay\s*on\s*the\s*(line|phone)\b",
]

# Claimed senders that international students are taught to fear or trust.
# Severity is raised when paired with a payment request or threat.
AUTHORITY_PATTERNS = [
    (r"\b(us\s*)?immigration(\s*(officer|department|office|services))?\b", "immigration authorities"),
    (r"\buscis\b",   "USCIS"),
    (r"\bice\s*(agent|officer)\b", "ICE"),
    (r"\bhomeland\s*security\b", "Homeland Security"),
    (r"\bsevis\b|\bsevp\b", "SEVIS / SEVP"),
    (r"\b(embassy|consulate)\b", "an embassy or consulate"),
    (r"\b(bursar|registrar|financial\s*aid\s*office|student\s*accounts?)\b", "a university office"),
]

# Rental scams aimed at students looking for housing near campus
RENTAL_SCAM_PATTERNS = [
    r"\b(i\s*am|i'?m|we\s*are|we'?re)\s*(currently\s*)?(overseas|abroad|out\s*of\s*(the\s*)?(country|town|state))\b",
    r"\bcan(no|')?t\s*show\s*(you\s*)?(it|the\s*(apartment|room|house|flat|place|property))\b",
    r"\bmail\s*(you\s*)?the\s*keys?\b",
    r"\b(deposit|payment)\s*(first\s*)?(before|to\s*secure|to\s*hold|without)\s*(a\s*)?(viewing|seeing|visit|the\s*(room|apartment|place))\b",
    r"\bwithout\s*(a\s*)?viewing\b",
]

IMPERSONATION_PATTERNS = [
    (r"\busps\b",    "USPS"),
    (r"\bfedex\b",   "FedEx"),
    (r"\bups\b",     "UPS"),
    (r"\birs\b",     "IRS"),
    (r"\bfbi\b",     "FBI"),
    (r"\bssa\b",     "Social Security Administration"),
    (r"\bmedicare\b","Medicare"),
    (r"\bpaypal\b",  "PayPal"),
    (r"\bamazon\b",  "Amazon"),
    (r"\bnetflix\b", "Netflix"),
    (r"\bmicrosoft\b","Microsoft"),
    (r"\bapple\b",   "Apple"),
    (r"\bgoogle\b",  "Google"),
    (r"\bchase\b",   "Chase Bank"),
    (r"\bbank\s*of\s*america\b", "Bank of America"),
    (r"\bwells\s*fargo\b", "Wells Fargo"),
    (r"\bcitibank\b","Citibank"),
]

JOB_SCAM_PATTERNS = [
    r"\b\$\d{3,}\s*per\s*(day|week|hour)\b",
    r"\bwork\s*(from\s*)?home\b",
    r"\bno\s*experience\s*required\b",
    r"\bprocessing\s*fee\b",
    r"\bjob\s*offer\b",
    r"\bselected\s*for\b",
    r"\bhiring\s*immediately\b",
    r"\b(send|mail)\s*you\s*a\s*(check|cheque)\b",
    r"\bdeposit\s*(it|the\s*(check|cheque))\s*and\s*send\b",
]

PRIZE_SCAM_PATTERNS = [
    r"\byou\s*(have\s*)?(won|been\s*selected|are\s*a\s*winner)\b",
    r"\bcongratulations\b",
    r"\blottery\b",
    r"\bprize\b",
    r"\bclaim\s*(your\s*)?(prize|reward|winnings)\b",
    r"\bfree\s*(gift|iphone|ipad|laptop)\b",
]

# Regex to extract URLs from text.
# Bare domains (no scheme) must not be part of an email address or a longer word.
URL_REGEX = re.compile(
    r"https?://[^\s\"'<>()]+|"
    r"(?<![@\w.\-])www\.[^\s\"'<>()]+|"
    r"(?<![@\w.\-/])(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(?:/[^\s\"'<>()]*)?"
)

# Bare "name.ext" matches that are almost always file names, not websites
FILE_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "jpg",
    "jpeg", "png", "gif", "heic", "webp", "mp3", "mp4", "mov", "exe", "py",
    "js", "ts", "json", "html", "md",
}

# Trailing punctuation that ends a sentence, not a URL
_TRAILING_PUNCT = ".,;:!?)]}'\""


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def extract_urls(text: str) -> list[str]:
    """Extract all URLs from text. Returns raw URL strings."""
    urls: list[str] = []
    for raw in URL_REGEX.findall(text):
        url = raw.rstrip(_TRAILING_PUNCT)
        if not url:
            continue
        if not url.lower().startswith(("http://", "https://", "www.")):
            host = url.split("/", 1)[0]
            tld = host.rsplit(".", 1)[-1].lower()
            if tld in FILE_EXTENSIONS and "/" not in url:
                continue  # e.g. "report.pdf"
        urls.append(url)
    return list(dict.fromkeys(urls))  # deduplicate, preserve order


def find_evidence(text: str, patterns: list[str]) -> list[str]:
    """Return all matched substrings from text for a list of regex patterns."""
    text_lower = text.lower()
    matches = []
    for pattern in patterns:
        for m in re.finditer(pattern, text_lower):
            # Return the original-case snippet from the same position
            matches.append(text[m.start():m.end()])
    return list(dict.fromkeys(matches))  # deduplicate


def run_heuristics(text: str) -> tuple[list[Indicator], list[str]]:
    """
    Run all heuristic rules against the text.

    Returns:
        indicators: list of Indicator objects found
        urls: list of URL strings extracted from text
    """
    indicators: list[Indicator] = []
    text_lower = text.lower()

    # --- Urgency ---
    urgency_matches = find_evidence(text, URGENCY_PATTERNS)
    if urgency_matches:
        indicators.append(Indicator(
            category=IndicatorCategory.URGENCY,
            severity=Severity.MEDIUM,
            evidence=urgency_matches[0],
            explanation=(
                "The message uses time pressure or alarming language to push "
                "the recipient to act quickly without thinking."
            ),
        ))

    # --- Credential request ---
    cred_matches = find_evidence(text, CREDENTIAL_PATTERNS)
    if cred_matches:
        indicators.append(Indicator(
            category=IndicatorCategory.CREDENTIAL_REQUEST,
            severity=Severity.HIGH,
            evidence=cred_matches[0],
            explanation=(
                "The message requests account credentials or sensitive login "
                "information. Legitimate organizations rarely ask for this by message."
            ),
        ))
    else:
        weak_matches = find_evidence(text, WEAK_CREDENTIAL_PATTERNS)
        if weak_matches:
            indicators.append(Indicator(
                category=IndicatorCategory.CREDENTIAL_REQUEST,
                severity=Severity.LOW,
                evidence=weak_matches[0],
                explanation=(
                    "The message asks you to sign in. This is common in normal messages, "
                    "but only sign in through the official app or a site you type yourself."
                ),
            ))

    # --- Payment request ---
    pay_matches = find_evidence(text, PAYMENT_PATTERNS)
    if pay_matches:
        indicators.append(Indicator(
            category=IndicatorCategory.PAYMENT_REQUEST,
            severity=Severity.HIGH,
            evidence=pay_matches[0],
            explanation=(
                "The message requests a payment or fee. Scammers often invent "
                "small fees to extract money or card details."
            ),
        ))

    # --- Impersonation ---
    # A brand name on its own is weak ("I bought apples", "Amazon order arrived").
    # It becomes meaningful when combined with a request for money or credentials.
    has_request = bool(cred_matches or pay_matches)
    for pattern, brand in IMPERSONATION_PATTERNS:
        m = re.search(pattern, text_lower)
        if m:
            indicators.append(Indicator(
                category=IndicatorCategory.IMPERSONATION,
                severity=Severity.MEDIUM if has_request else Severity.LOW,
                # Use the exact text from the message so it can be highlighted
                evidence=text[m.start():m.end()],
                explanation=(
                    f"The message mentions {brand}. Verify any claimed "
                    f"{brand} communication through their official website or app."
                ),
            ))
            break  # one impersonation indicator is enough

    # --- Threats (deportation, arrest, visa cancellation, secrecy) ---
    threat_matches = find_evidence(text, THREAT_PATTERNS)
    if threat_matches:
        indicators.append(Indicator(
            category=IndicatorCategory.THREAT,
            severity=Severity.HIGH,
            evidence=threat_matches[0],
            explanation=(
                "The message threatens serious consequences such as deportation, arrest or "
                "losing your visa, or tells you to keep it secret. Real immigration agencies "
                "and universities do not threaten you by phone, text or email or demand "
                "immediate payment. Fear and secrecy are classic scam tactics."
            ),
        ))

    # --- Authority impersonation (immigration, embassy, university office) ---
    for pattern, who in AUTHORITY_PATTERNS:
        m = re.search(pattern, text_lower)
        if m:
            pressured = bool(threat_matches or pay_matches)
            indicators.append(Indicator(
                category=IndicatorCategory.IMPERSONATION,
                severity=Severity.HIGH if pressured else Severity.LOW,
                evidence=text[m.start():m.end()],
                explanation=(
                    f"The message claims to come from {who}. "
                    + ("Combined with threats or payment demands, this is a common scam "
                       "targeting international students. Check with your university's "
                       "International Student Office before doing anything."
                       if pressured else
                       "If you are unsure it is genuine, contact them through their "
                       "official website, not through details in the message.")
                ),
            ))
            break

    # --- Rental scam ---
    rental_matches = find_evidence(text, RENTAL_SCAM_PATTERNS)
    if rental_matches:
        indicators.append(Indicator(
            category=IndicatorCategory.RENTAL_SCAM,
            severity=Severity.HIGH,
            evidence=rental_matches[0],
            explanation=(
                "This matches a common rental scam: the 'landlord' cannot show the place "
                "and wants money first. Never pay a deposit before seeing the property in "
                "person (or by live video) and signing a lease."
            ),
        ))

    # --- Job scam ---
    job_matches = find_evidence(text, JOB_SCAM_PATTERNS)
    if job_matches:
        indicators.append(Indicator(
            category=IndicatorCategory.JOB_SCAM,
            # A job that asks you to pay or move money is a scam pattern, not just a hint
            severity=Severity.HIGH if pay_matches else Severity.MEDIUM,
            evidence=job_matches[0],
            explanation=(
                "The message contains language common in advance-fee job scams. "
                "Legitimate employers do not ask for upfront fees."
            ),
        ))

    # --- Prize scam ---
    prize_matches = find_evidence(text, PRIZE_SCAM_PATTERNS)
    if prize_matches:
        indicators.append(Indicator(
            category=IndicatorCategory.PRIZE_SCAM,
            severity=Severity.MEDIUM,
            evidence=prize_matches[0],
            explanation=(
                "The message claims you have won something. "
                "Unsolicited prize notifications are a common scam tactic."
            ),
        ))

    # --- URLs in text ---
    # Severity starts LOW; the pipeline raises it once each URL has been
    # checked for structural red flags and threat-list matches.
    urls = extract_urls(text)
    if urls:
        indicators.append(Indicator(
            category=IndicatorCategory.SUSPICIOUS_URL,
            severity=Severity.LOW,
            evidence=urls[0],
            explanation=(
                "The message contains a link. Verify that the domain belongs "
                "to the legitimate organization before clicking."
            ),
        ))

    return indicators, urls


def compute_heuristic_score(indicators: list[Indicator]) -> int:
    """
    Compute a 0-100 heuristic risk score from the indicator list.
    Clearly labeled as a heuristic — not a statistical probability.
    """
    if not indicators:
        return 5

    severity_weights = {Severity.HIGH: 30, Severity.MEDIUM: 15, Severity.LOW: 5}
    raw = sum(severity_weights.get(ind.severity, 5) for ind in indicators)
    return min(raw, 95)  # cap at 95 — never claim 100% certainty
