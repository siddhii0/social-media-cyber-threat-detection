"""Offline lexical and structural URL threat feature extraction."""

from __future__ import annotations

from collections import Counter
import math
import re
from urllib.parse import unquote, urlparse

import tldextract

# 100% offline Public Suffix List extractor (uses bundled snapshot, zero network calls).
_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUSPICIOUS_WORDS = {
    "login", "verify", "update", "secure", "account", "bank", "kyc", "upi",
    "wallet", "claim", "prize", "bonus", "free", "gift", "refund", "otp",
    "password", "confirm", "support", "payment", "signin", "suspend", "blocked",
    "reward", "lottery", "winner", "urgent", "expire", "unlock",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly",
    "rb.gy", "ow.ly", "buff.ly", "rebrand.ly", "shorturl.at",
}

RISKY_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "loan",
    "buzz", "icu", "work", "zip", "mov", "rest", "cam", "surf",
}

BRAND_OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "google": {"google.com", "google.co.in", "accounts.google.com"},
    "gmail": {"gmail.com", "google.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "aws.amazon.com"},
    "paypal": {"paypal.com"},
    "netflix": {"netflix.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "facebook": {"facebook.com", "fb.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "bank.sbi"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "irctc": {"irctc.co.in"},
    "uidai": {"uidai.gov.in"},
}

_URL_IN_TEXT_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\)\]\},;]+",
    re.IGNORECASE,
)


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def extract_urls_from_text(text: str) -> list[str]:
    """Return deduplicated URLs found inside a message body."""
    if not text:
        return []
    seen: set[str] = set()
    urls: list[str] = []
    for match in _URL_IN_TEXT_RE.findall(text):
        cleaned = match.rstrip(".,!?:;\"')")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return urls


def _detect_brand_impersonation(host: str, registered_domain: str) -> str | None:
    """Return the impersonated brand if a known brand token appears outside official domains."""
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if registered_domain in official_domains:
            continue
        # Match as a standalone domain label or hyphenated token (avoid substring false hits like 'google' in normal words).
        if re.search(rf"(?:^|[.\-_]){re.escape(brand)}(?:[.\-_]|$)", host):
            return brand
    return None


def extract_url_features(raw_url: str) -> dict:
    """Extract lexical and structural URL features completely offline."""
    value = raw_url.strip()
    if not value:
        raise ValueError("URL is empty")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", value):
        value = "http://" + value

    parsed = urlparse(value)
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        raise ValueError("Could not identify a hostname")

    path_query = unquote((parsed.path or "") + "?" + (parsed.query or "")).lower()
    try:
        port = parsed.port
    except ValueError:
        port = -1

    ext = _TLD_EXTRACT(host)
    tld = (ext.suffix or "").lower()
    registered_domain = f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else host
    subdomains = [s for s in (ext.subdomain or "").split(".") if s]
    subdomain_count = len(subdomains)

    # Check both host and path/query for suspicious lure keywords.
    combined_tokens = f"{host} {path_query}"
    matched_keywords = sorted(w for w in SUSPICIOUS_WORDS if w in combined_tokens)

    is_ip = bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))
    impersonated_brand = None if is_ip else _detect_brand_impersonation(host, registered_domain)
    top_level_part = tld.split(".")[-1] if tld else ""

    features = {
        "url_length": len(value),
        "host_length": len(host),
        "dot_count": host.count("."),
        "hyphen_count": host.count("-"),
        "digit_ratio": round(sum(c.isdigit() for c in value) / max(1, len(value)), 4),
        "at_symbol": int("@" in value),
        "https": int(parsed.scheme.lower() == "https"),
        "ip_host": int(is_ip),
        "subdomain_count": subdomain_count,
        "nonstandard_port": int(port not in (None, 80, 443)),
        "entropy": round(_entropy(value), 3),
        "suspicious_keyword_count": len(matched_keywords),
        "shortener": int(host in SHORTENERS or registered_domain in SHORTENERS),
        "double_slash_path": int("//" in (parsed.path or "")),
        "punycode": int("xn--" in host),
        "risky_tld": int(top_level_part in RISKY_TLDS),
        "brand_impersonation": int(impersonated_brand is not None),
    }

    return {
        "normalized_url": value,
        "host": host,
        "registered_domain": registered_domain,
        "tld": tld,
        "impersonated_brand": impersonated_brand,
        "matched_keywords": matched_keywords,
        **features,
    }


def url_risk(url: str) -> dict:
    """Compute a transparent structural URL risk score (0-100) and human-readable reasons."""
    f = extract_url_features(url)
    reasons: list[str] = []
    score = 0

    checks = [
        (f["ip_host"] == 1, 30, "URL uses a raw IP address instead of a domain name"),
        (f["brand_impersonation"] == 1, 28, f"Domain references '{f['impersonated_brand']}' outside its official domain"),
        (f["at_symbol"] == 1, 25, "URL contains an '@' symbol (credential/redirect obfuscation)"),
        (f["punycode"] == 1, 22, "Punycode ('xn--') domain may disguise look-alike characters"),
        (f["shortener"] == 1, 22, "URL uses a link shortener that hides the true destination"),
        (f["risky_tld"] == 1, 16, f"Domain uses a high-abuse top-level domain (.{f['tld']})"),
        (f["https"] == 0, 10, "URL does not use HTTPS encryption"),
        (f["nonstandard_port"] == 1, 14, "URL specifies a non-standard network port"),
        (f["double_slash_path"] == 1, 12, "URL path contains '//' redirect obfuscation"),
        (f["subdomain_count"] >= 3, 12, "Excessive subdomain nesting"),
        (f["hyphen_count"] >= 3, 10, "Multiple hyphens in hostname (common in spoofed domains)"),
        (f["suspicious_keyword_count"] >= 2, 20, f"Multiple lure/account keywords ({', '.join(f['matched_keywords'][:4])})"),
        (
            f["suspicious_keyword_count"] == 1 and (f["https"] == 0 or f["risky_tld"] == 1 or f["ip_host"] == 1 or f["hyphen_count"] >= 2),
            10,
            f"Suspicious account/lure keyword ('{f['matched_keywords'][0]}') combined with risky domain structure" if f["matched_keywords"] else "",
        ),
        (f["url_length"] > 100, 10, "Unusually long URL"),
        (f["digit_ratio"] > 0.25, 10, "High proportion of digits in URL"),
        (f["entropy"] > 4.6 and f["url_length"] > 45, 8, "High lexical randomness in URL string"),
    ]

    for condition, weight, reason in checks:
        if condition and reason:
            score += weight
            reasons.append(reason)

    score = min(100, score)
    return {
        "score": score,
        "band": "High" if score >= 65 else "Medium" if score >= 35 else "Low",
        "indicators": reasons or ["No strong structural warning signs detected"],
        "features": {k: v for k, v in f.items() if k not in {"matched_keywords", "impersonated_brand"}},
        "host": f["host"],
        "normalized_url": f["normalized_url"],
    }
