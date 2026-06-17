"""Tests for the phishing-URL detector."""

from phishdetect import extract_features, score_url


def test_clean_url_is_low_risk():
    result = score_url("https://www.github.com/ayondey47")
    assert result.level == "low"
    assert result.score < 30


def test_ip_host_flagged():
    f = extract_features("http://192.168.10.5/login")
    assert f["has_ip_host"]
    result = score_url("http://192.168.10.5/login")
    assert any("raw IP" in r for r in result.reasons)


def test_at_symbol_flagged():
    result = score_url("http://example.com@evil.tk/")
    assert any("@" in r for r in result.reasons)


def test_punycode_flagged():
    result = score_url("http://xn--pypal-4ve.com/login")
    assert any("Punycode" in r for r in result.reasons)


def test_brand_keyword_in_host():
    f = extract_features("http://secure-paypal.example.com/")
    assert f["brand_keyword"] in {"secure", "paypal"}


def test_classic_phishing_url_is_high_risk():
    # Brand bait + deep subdomains + throwaway TLD + no https.
    url = "http://paypal.com.secure-login.account-verify.tk/webscr?cmd=login"
    result = score_url(url)
    assert result.level == "high"
    assert result.score >= 60
    assert len(result.reasons) >= 4


def test_suspicious_tld_flagged():
    result = score_url("http://freegift.xyz/")
    assert result.features["suspicious_tld"]


def test_shortener_flagged():
    f = extract_features("https://bit.ly/3xYz")
    assert f["is_shortener"]


def test_https_clean_domain_low():
    result = score_url("https://mail.google.com/")
    assert result.level == "low"


def test_score_capped_at_100():
    url = "http://paypal-secure-login-verify-account.update.confirm.bank.tk@1.2.3.4/" + "a" * 80
    assert score_url(url).score <= 100


def test_summary_lists_reasons():
    text = score_url("http://192.168.0.1@phish.tk/login").summary()
    assert "Risk:" in text
    assert "-" in text
