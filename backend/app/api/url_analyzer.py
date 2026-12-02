"""
URL analysis module.

Performs:
1. Structural analysis (no network requests, always runs)
2. Google Safe Browsing lookup (optional, requires API key)

SECURITY: This module never fetches the target URL.
All analysis is based on the URL string and external reputation APIs only.
"""

import re
import logging
from urllib.parse import urlparse

import httpx

from app.core.config import settings
from app.core.schemas import UrlResult, UrlReputationStatus

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Structural analysis helpers
# ---------------------------------------------------------------------------

# Suspicious keywords that commonly appear in phishing domains
SUSPICIOUS_KEYWORDS = [
    "verify", "secure", "login", "signin", "account", "update",
    "confirm", "banking", "paypal", "apple", "microsoft", "amazon",
    "netflix", "support", "help", "alert", "suspended", "unlock",
    "recovery", "wallet", "crypto",
]

# Brands commonly impersonated, mapped to the registrable domains they really own.
# A URL on one of these domains is not flagged for containing the brand name.
# The first domain listed is the main one shown to users.
BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal":     ("paypal.com", "paypal.me"),
    "apple":      ("apple.com", "icloud.com"),
    "microsoft":  ("microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"),
    "amazon":     ("amazon.com", "amazon.co.uk", "amazon.ca", "amazon.in", "amazon.de", "amzn.to"),
    "google":     ("google.com", "youtube.com", "gmail.com", "goo.gl", "google.co.uk", "google.ca"),
    "netflix":    ("netflix.com",),
    "usps":       ("usps.com",),
    "fedex":      ("fedex.com",),
    "dhl":        ("dhl.com",),
    "chase":      ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com", "bofa.com"),
    "irs":        ("irs.gov",),
    "uscis":      ("uscis.gov",),
    "dhs":        ("dhs.gov", "studyinthestates.dhs.gov"),
    "facebook":   ("facebook.com", "fb.com"),
    "instagram":  ("instagram.com",),
    "whatsapp":   ("whatsapp.com",),
    "coinbase":   ("coinbase.com",),
    "venmo":      ("venmo.com",),
}
BRAND_TLDS = list(BRAND_DOMAINS)  # kept for backwards compatibility

# Every domain known to be official — used to skip keyword false positives
OFFICIAL_DOMAINS: set[str] = set().union(*BRAND_DOMAINS.values())

# Link shorteners hide the real destination
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly",
}

# Top-level domains disproportionately used for phishing / spam
RISKY_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "buzz", "rest", "cam",
    "icu", "monster", "gq", "tk", "ml", "cf", "ga", "work", "support", "live",
}

# Second-level labels used under country codes (example.co.uk, example.com.au)
_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu"}

# Character swaps used in lookalike domains (paypa1, g00gle, rnicrosoft)
_LOOKALIKE_SWAPS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"),
                    ("3", "e"), ("5", "s"), ("4", "a"), ("7", "t"), ("8", "b")]


def _is_ip_based(hostname: str) -> bool:
    """Return True if the hostname is an IP address."""
    ip_pattern = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$"
    )
    return bool(ip_pattern.match(hostname))


def _has_punycode(hostname: str) -> bool:
    """Return True if the hostname contains punycode (xn--)."""
    return "xn--" in hostname.lower()


def _subdomain_count(hostname: str) -> int:
    """Count subdomains (parts before the registrable domain)."""
    parts = hostname.split(".")
    # e.g. login.verify.bank.example.com → 3 subdomains
    return max(0, len(parts) - 2)


def _has_suspicious_keyword(hostname: str) -> list[str]:
    """Return list of suspicious keywords found in the hostname."""
    lower = hostname.lower()
    return [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower]


def registrable_domain(hostname: str) -> str:
    """
    Best-effort registrable domain: 'login.paypal.com' → 'paypal.com',
    'shop.amazon.co.uk' → 'amazon.co.uk'. (No public-suffix list dependency.)
    """
    parts = [p for p in hostname.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_official_domain(hostname: str) -> bool:
    return registrable_domain(hostname) in OFFICIAL_DOMAINS


def _has_brand_in_subdomain(hostname: str) -> list[str]:
    """
    Detect brand names in subdomains e.g. paypal.secure-login.example.com
    Returns list of matched brand names.
    """
    if is_official_domain(hostname):
        return []
    reg = registrable_domain(hostname)
    sub_part = hostname.lower()[: -len(reg)] if reg else ""
    subdomains = [s for s in sub_part.split(".") if s]
    return list(dict.fromkeys(
        brand for brand in BRAND_DOMAINS for sub in subdomains if brand in sub
    ))


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _lookalike_brand(hostname: str) -> tuple[str, str] | None:
    """
    Detect a domain imitating a brand: 'paypa1.com', 'arnazon.com',
    'paypal-secure.com', 'micros0ft-support.net'.
    Returns (brand, reason) or None.
    """
    if is_official_domain(hostname):
        return None
    reg = registrable_domain(hostname)
    label = reg.split(".")[0]  # 'paypa1' from 'paypa1.com'
    normalised = label
    for fake, real in _LOOKALIKE_SWAPS:
        normalised = normalised.replace(fake, real)
    tokens = [t for t in re.split(r"[-_]", normalised) if t]

    raw_tokens = [t for t in re.split(r"[-_]", label) if t]

    def _contains(name: str, toks: list[str], brand: str) -> bool:
        # Whole token ("usps-help"), prefix ("paypalsecure"), or — for longer
        # brand names only — anywhere. Avoids 'chase' in 'purchase', 'irs' in 'first'.
        return (brand in toks or name.startswith(brand)
                or (len(brand) >= 6 and brand in name))

    for brand in BRAND_DOMAINS:
        if _contains(label, raw_tokens, brand):
            return brand, "contains the brand name but is not an official domain"
        if _contains(normalised, tokens, brand):
            return brand, "uses look-alike characters to imitate the brand"
        if len(brand) >= 6 and any(_levenshtein(t, brand) == 1 for t in tokens):
            return brand, "is one letter away from the brand name"
    return None


def analyse_url_structure(raw_url: str) -> UrlResult:
    """
    Perform structural analysis on a URL.
    No network requests are made here.
    """
    # Normalise — add scheme if missing
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url

    try:
        parsed = urlparse(raw_url)
        hostname = parsed.hostname or ""
        domain = hostname
    except Exception:
        return UrlResult(
            url=raw_url,
            domain="",
            structural_warnings=["Could not parse this URL."],
        )

    warnings: list[str] = []

    if _is_ip_based(hostname):
        warnings.append(
            "URL uses a raw IP address instead of a domain name. "
            "Legitimate services rarely do this."
        )

    if _has_punycode(hostname):
        warnings.append(
            "Domain contains Punycode (xn--). This can be used to create "
            "visually identical lookalike domains."
        )

    sub_count = _subdomain_count(hostname)
    if sub_count >= 3:
        warnings.append(
            f"Domain has {sub_count} subdomains. "
            "Phishing sites often hide behind deep subdomain chains."
        )

    official = is_official_domain(hostname)

    # "https://paypal.com@evil.example" really goes to evil.example
    if parsed.username or "@" in parsed.netloc:
        warnings.append(
            "URL contains an '@' before the domain. Everything before the '@' is ignored, "
            f"so this link really goes to {hostname}."
        )

    brand_hits = _has_brand_in_subdomain(hostname)
    if brand_hits:
        warnings.append(
            f"Brand name(s) found in subdomain: {', '.join(brand_hits)}, but the real "
            f"domain is {registrable_domain(hostname)}. This is a common impersonation technique."
        )
    else:
        lookalike = _lookalike_brand(hostname)
        if lookalike:
            brand, reason = lookalike
            warnings.append(
                f"Possible look-alike of {brand}: {registrable_domain(hostname)} {reason}. "
                f"The official {brand} domain is {BRAND_DOMAINS[brand][0]}."
            )

    if not official:
        suspicious_kws = [
            kw for kw in _has_suspicious_keyword(hostname) if kw not in BRAND_DOMAINS
        ]
        if suspicious_kws:
            warnings.append(
                f"Domain contains security-related keywords: {', '.join(suspicious_kws)}. "
                "Scammers use these to appear legitimate."
            )

    reg = registrable_domain(hostname)
    if reg in URL_SHORTENERS:
        warnings.append(
            f"{reg} is a link shortener, which hides the real destination. "
            "Do not open it unless you trust the sender."
        )

    tld = hostname.rsplit(".", 1)[-1].lower() if "." in hostname else ""
    if tld in RISKY_TLDS:
        warnings.append(
            f"The domain ends in .{tld}, an ending frequently used by scam and spam sites."
        )

    # Very long URLs are a common obfuscation tactic
    if len(raw_url) > 200:
        warnings.append("URL is unusually long, which can be used to hide the real destination.")

    # HTTP (not HTTPS)
    if parsed.scheme == "http":
        warnings.append("URL uses HTTP (not HTTPS). Data submitted to this site would not be encrypted.")

    return UrlResult(
        url=raw_url,
        domain=domain,
        structural_warnings=warnings,
    )


# ---------------------------------------------------------------------------
# Google Safe Browsing
# ---------------------------------------------------------------------------

SAFE_BROWSING_API = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


async def check_safe_browsing(url: str) -> tuple[UrlReputationStatus, list[str]]:
    """
    Check a URL against Google Safe Browsing API v4.

    Returns:
        (status, threat_types list)

    Never raises — returns CHECK_UNAVAILABLE on any error.
    """
    api_key = settings.google_safe_browsing_api_key
    if not api_key or api_key == "your_google_safe_browsing_key_here":
        return UrlReputationStatus.CHECK_UNAVAILABLE, []

    payload = {
        "client": {"clientId": "trustlens-ai", "clientVersion": "0.1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE", "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(
                SAFE_BROWSING_API,
                params={"key": api_key},
                json=payload,
            )
            resp.raise_for_status()
            data = resp.json()
    except Exception as e:
        logger.warning("Safe Browsing API error: %s", e)
        return UrlReputationStatus.CHECK_UNAVAILABLE, []

    matches = data.get("matches", [])
    if matches:
        threat_types = list({m.get("threatType", "") for m in matches})
        return UrlReputationStatus.KNOWN_THREAT, threat_types

    return UrlReputationStatus.NOT_ON_LIST, []


async def analyse_url_full(raw_url: str) -> UrlResult:
    """
    Run structural analysis then Safe Browsing check.
    Safe to call with any URL — never fetches the target.
    """
    result = analyse_url_structure(raw_url)
    status, threat_types = await check_safe_browsing(raw_url)
    result.reputation_status = status
    result.threat_types = threat_types
    return result
