"""Heuristic phishing-URL detection core — pure functions, no I/O.

Scores a URL's phishing risk from structural red flags, without contacting any
network service. None of these signals is conclusive alone, but phishing URLs
tend to stack several at once: a raw IP host, an embedded ``@``, punycode
look-alike domains, brand keywords buried in a subdomain, throwaway TLDs, and so
on. Each flag carries a weight; the weighted sum maps to a low/medium/high
verdict.

This is intentionally transparent and rule-based — every point in the score is
explained — which is what you want for a screening signal a human reviews.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse


_IP_HOST = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_BRAND_KEYWORDS = (
    "secure", "login", "signin", "verify", "account", "update", "confirm",
    "bank", "paypal", "apple", "amazon", "microsoft", "wallet", "webscr",
)
# TLDs disproportionately abused for free/throwaway phishing domains.
_SUSPICIOUS_TLDS = {
    "zip", "review", "country", "kim", "work", "gq", "tk", "ml", "ga", "cf",
    "xyz", "top", "click", "link", "support",
}
_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly",
}


@dataclass
class RiskResult:
    """Phishing risk assessment for a single URL."""

    url: str
    score: int        # 0-100
    level: str        # "low" | "medium" | "high"
    reasons: list[str] = field(default_factory=list)
    features: dict = field(default_factory=dict)

    def summary(self) -> str:
        lines = [f"{self.url}", f"  Risk: {self.level.upper()} ({self.score}/100)"]
        for r in self.reasons:
            lines.append(f"    - {r}")
        return "\n".join(lines)


def extract_features(url: str) -> dict:
    """Extract the structural features used for scoring."""
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    registrable = ".".join(host.split(".")[-2:]) if host.count(".") >= 1 else host

    return {
        "host": host,
        "has_ip_host": bool(_IP_HOST.match(host)),
        "has_at_symbol": "@" in url,
        "is_punycode": "xn--" in host,
        "no_https": parsed.scheme != "https",
        "subdomain_depth": max(host.count(".") - 1, 0),
        "url_length": len(url),
        "hyphen_in_host": "-" in host,
        "brand_keyword": next((k for k in _BRAND_KEYWORDS if k in host), None),
        "is_shortener": registrable in _SHORTENERS,
        "digit_count_in_host": sum(c.isdigit() for c in host),
        "suspicious_tld": tld in _SUSPICIOUS_TLDS,
    }


# (feature test, points, human-readable reason)
def score_url(url: str) -> RiskResult:
    """Score a URL's phishing risk and explain every contributing flag."""
    f = extract_features(url)
    score = 0
    reasons: list[str] = []

    def add(points: int, reason: str) -> None:
        nonlocal score
        score += points
        reasons.append(reason)

    if f["has_ip_host"]:
        add(30, "Host is a raw IP address instead of a domain name.")
    if f["has_at_symbol"]:
        add(20, "Contains '@', which hides the real destination host.")
    if f["is_punycode"]:
        add(25, "Punycode domain (xn--) can mimic a trusted brand.")
    if f["suspicious_tld"]:
        add(15, "Uses a TLD commonly abused for phishing.")
    if f["brand_keyword"]:
        add(15, f"Brand/security keyword '{f['brand_keyword']}' in the hostname.")
    if f["subdomain_depth"] >= 3:
        add(15, f"Deeply nested subdomains ({f['subdomain_depth']} levels).")
    if f["no_https"]:
        add(10, "Not served over HTTPS.")
    if f["hyphen_in_host"]:
        add(10, "Hyphenated hostname (often used for look-alike domains).")
    if f["url_length"] > 75:
        add(10, f"Unusually long URL ({f['url_length']} chars).")
    if f["is_shortener"]:
        add(10, "URL shortener hides the true destination.")
    if f["digit_count_in_host"] >= 4:
        add(10, "Many digits in the hostname.")

    score = min(score, 100)
    level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    return RiskResult(url=url, score=score, level=level, reasons=reasons, features=f)
