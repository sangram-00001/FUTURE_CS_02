"""
url_checker.py - URL Reputation and Domain Analysis Module
Checks URLs against trusted lists, detects typosquatting, and optionally queries VirusTotal.
"""

import re
import os
import time
import hashlib
import requests
from email_parser import extract_domain_from_url


# ─── Trusted domain list ────────────────────────────────────────────────────────
TRUSTED_DOMAINS = {
    "google.com", "gmail.com", "youtube.com", "googleapis.com",
    "amazon.com", "aws.amazon.com",
    "paypal.com",
    "microsoft.com", "office.com", "outlook.com", "live.com", "hotmail.com",
    "apple.com", "icloud.com",
    "facebook.com", "instagram.com", "whatsapp.com",
    "twitter.com", "x.com",
    "linkedin.com",
    "github.com", "gitlab.com",
    "dropbox.com",
    "netflix.com",
    "ebay.com",
    "wellsfargo.com", "bankofamerica.com", "chase.com", "citibank.com",
    "irs.gov", "usa.gov",
    "wikipedia.org",
    "cloudflare.com",
    "zoom.us",
    "slack.com",
    "shopify.com",
    "stripe.com",
}

# Common brand names whose typosquats we should flag
BRAND_ROOTS = [
    "google", "amazon", "paypal", "microsoft", "apple", "facebook",
    "netflix", "ebay", "wellsfargo", "bankofamerica", "chase", "instagram",
    "twitter", "linkedin", "dropbox", "spotify", "adobe",
]

# Highly suspicious TLDs sometimes used in phishing
SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
                   ".loan", ".win", ".bid", ".download", ".work"}

# Known phishing path patterns
SUSPICIOUS_PATH_PATTERNS = [
    r"login", r"signin", r"verify", r"secure", r"account", r"update",
    r"confirm", r"banking", r"authenticate", r"password", r"credential",
]

VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")


# ─── Public interface ───────────────────────────────────────────────────────────

def analyze_url(url: str) -> dict:
    """
    Analyse a single URL and return a dict with:
      - url
      - domain
      - trusted (bool)
      - typosquatting (bool)
      - suspicious_tld (bool)
      - suspicious_path (bool)
      - vt_malicious (bool | None if no API key)
      - risk_score (int 0-5)
      - flags (list of human-readable flag strings)
    """
    domain = extract_domain_from_url(url)
    base_domain = _base_domain(domain)

    result = {
        "url": url,
        "domain": domain,
        "trusted": False,
        "typosquatting": False,
        "suspicious_tld": False,
        "suspicious_path": False,
        "vt_malicious": None,
        "risk_score": 0,
        "flags": [],
    }

    # 1. Trusted domain check
    if base_domain in TRUSTED_DOMAINS or domain in TRUSTED_DOMAINS:
        result["trusted"] = True
        return result  # Short-circuit: trusted domain → 0 risk

    # 2. Typosquatting detection
    for brand in BRAND_ROOTS:
        if _is_typosquat(base_domain, brand):
            result["typosquatting"] = True
            result["flags"].append(f"Possible typosquat of '{brand}'")
            result["risk_score"] += 3
            break

    # 3. Suspicious TLD
    tld = _get_tld(domain)
    if tld in SUSPICIOUS_TLDS:
        result["suspicious_tld"] = True
        result["flags"].append(f"Suspicious TLD: {tld}")
        result["risk_score"] += 2

    # 4. Suspicious path keywords
    for pat in SUSPICIOUS_PATH_PATTERNS:
        if re.search(pat, url, re.IGNORECASE):
            result["suspicious_path"] = True
            result["flags"].append(f"Suspicious path keyword: '{pat}'")
            result["risk_score"] += 1
            break

    # 5. Unknown domain (not trusted, not typosquat) → small bump
    if not result["trusted"] and not result["typosquatting"]:
        result["risk_score"] += 1
        result["flags"].append("Unknown/untrusted domain")

    # 6. VirusTotal check (if API key is set)
    if VIRUSTOTAL_API_KEY:
        vt = _check_virustotal(url)
        result["vt_malicious"] = vt
        if vt is True:
            result["flags"].append("VirusTotal: reported as malicious")
            result["risk_score"] += 3

    return result


def analyze_urls(urls: list) -> list:
    """Analyse a list of URLs and return list of result dicts."""
    return [analyze_url(url) for url in urls]


# ─── Helpers ────────────────────────────────────────────────────────────────────

def _base_domain(domain: str) -> str:
    """Return the registrable part (last two labels) of a domain."""
    parts = domain.lower().split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def _get_tld(domain: str) -> str:
    """Return the TLD (last label) with leading dot."""
    parts = domain.split(".")
    return "." + parts[-1] if parts else ""


def _is_typosquat(candidate: str, brand: str) -> bool:
    """
    Heuristic: is 'candidate' a typosquat of 'brand'?
    Uses:
      - substring match with brand name present
      - Levenshtein-like edit-distance check (<=2 edits)
      - Homoglyph substitution check
    """
    candidate_base = candidate.split(".")[0] if "." in candidate else candidate

    # Direct substring: e.g. "paypal-login" contains "paypal"
    if brand in candidate_base and candidate_base != brand:
        return True

    # Homoglyph check: replace common substitutions and compare
    homoglyph_map = str.maketrans("0134578@", "oieasTba")
    normalised = candidate_base.translate(homoglyph_map)
    if normalised == brand or (brand in normalised and normalised != brand):
        return True

    # Edit distance ≤ 2 for short brands
    if len(brand) >= 5 and _edit_distance(candidate_base, brand) <= 2:
        return True

    return False


def _edit_distance(a: str, b: str) -> int:
    """Standard Levenshtein distance."""
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j] + (0 if ca == cb else 1),
                            curr[j] + 1,
                            prev[j + 1] + 1))
        prev = curr
    return prev[-1]


def _check_virustotal(url: str) -> bool | None:
    """
    Query VirusTotal v3 URL scan endpoint.
    Returns True if malicious, False if clean, None on error.
    """
    try:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": VIRUSTOTAL_API_KEY},
            timeout=8,
        )
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            return stats.get("malicious", 0) > 0
        return None
    except Exception:
        return None
