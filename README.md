# Phishing URL Detector

[![tests](https://github.com/ayondey47/phishing-url-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/ayondey47/phishing-url-detector/actions/workflows/tests.yml)

A dependency-free, **offline** phishing-URL risk scorer. It judges a URL from
structural red flags alone — no network calls, no blocklist lookups — and
explains every point in the score, which is exactly what you want for a
screening signal a human reviews.

## Signals

No single flag is conclusive, but phishing URLs tend to stack several:

| Flag | Why it matters |
|------|----------------|
| Raw IP host | Real sites use domain names, not bare IPs |
| `@` in URL | Hides the true destination host |
| Punycode (`xn--`) | Look-alike domains that mimic a brand |
| Brand keyword in host | `paypal`, `secure`, `login`, `bank`, … buried in a subdomain |
| Throwaway TLD | `.tk`, `.xyz`, `.support`, … abused for free phishing domains |
| Deep subdomains | `paypal.com.secure-login.evil.tk` |
| No HTTPS, hyphens, long URL, many digits, URL shorteners | Supporting signals |

Each flag carries a weight; the weighted total maps to **low / medium / high**.

## Install

Python 3.10+ standard library only.

```bash
git clone https://github.com/ayondey47/phishing-url-detector.git
cd phishing-url-detector
```

## Usage

```bash
python cli.py "http://paypal.com.secure-login.account-verify.tk/webscr?cmd=login"
python cli.py --file sample_data/urls.txt --min-level medium
```

```
http://paypal.com.secure-login.account-verify.tk/webscr?cmd=login
  Risk: HIGH (65/100)
    - Uses a TLD commonly abused for phishing.
    - Brand/security keyword 'secure' in the hostname.
    - Deeply nested subdomains (3 levels).
    - Not served over HTTPS.
    - Hyphenated hostname (often used for look-alike domains).
```

Exit code is `1` if any URL scores **high**, for use in scripts.

## Library use

```python
from phishdetect import score_url, extract_features

r = score_url("http://192.168.0.1@phish.tk/login")
r.score      # 0-100
r.level      # "low" | "medium" | "high"
r.reasons    # explained flags
r.features   # raw structural features
```

## Tests

```bash
python -m pytest
```

11 tests cover clean URLs, each individual flag (IP host, `@`, punycode, brand
keywords, suspicious TLDs, shorteners), a stacked high-risk phishing URL, and the
score cap.

## License

MIT — see [LICENSE](LICENSE).
