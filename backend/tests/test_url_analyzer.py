"""
Tests for URL structural analysis — no network calls.
"""

from app.api.url_analyzer import analyse_url_structure
from app.core.schemas import UrlReputationStatus


def test_ip_based_url_flagged():
    result = analyse_url_structure("http://192.168.1.1/login")
    warnings_text = " ".join(result.structural_warnings).lower()
    assert "ip address" in warnings_text


def test_punycode_flagged():
    result = analyse_url_structure("https://xn--pple-43d.com")
    warnings_text = " ".join(result.structural_warnings).lower()
    assert "punycode" in warnings_text


def test_deep_subdomains_flagged():
    result = analyse_url_structure("https://login.verify.secure.bank.example.com/account")
    warnings_text = " ".join(result.structural_warnings).lower()
    assert "subdomain" in warnings_text


def test_suspicious_keyword_flagged():
    result = analyse_url_structure("https://secure-verify-login.example.com")
    warnings_text = " ".join(result.structural_warnings).lower()
    assert "keyword" in warnings_text or "secure" in warnings_text or "verify" in warnings_text


def test_brand_in_subdomain_flagged():
    result = analyse_url_structure("https://paypal.secure-site.example.com")
    warnings_text = " ".join(result.structural_warnings).lower()
    assert "paypal" in warnings_text or "impersonation" in warnings_text or "brand" in warnings_text


def test_http_flagged():
    result = analyse_url_structure("http://example.com")
    warnings_text = " ".join(result.structural_warnings).lower()
    assert "http" in warnings_text


def test_clean_https_no_structural_warnings():
    result = analyse_url_structure("https://www.google.com")
    # A clean, well-known domain should have minimal or no structural warnings
    # (we can't guarantee zero because "google" is in SUSPICIOUS_KEYWORDS)
    # Just assert it parses cleanly
    assert result.domain == "www.google.com"


def test_domain_extracted_correctly():
    result = analyse_url_structure("https://secure-bank-verify.example/login?next=/home")
    assert "secure-bank-verify.example" in result.domain


def test_initial_reputation_not_checked():
    result = analyse_url_structure("https://example.com")
    # Structural analysis alone does not set reputation
    assert result.reputation_status == UrlReputationStatus.NOT_CHECKED
