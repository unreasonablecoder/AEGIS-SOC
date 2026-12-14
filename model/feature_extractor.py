import re
import socket
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import urlparse

import requests
import whois

# Common targeted brands for typosquatting & impersonation detection (including Indian banking & global tech)
TARGET_BRANDS = [
    "google", "microsoft", "apple", "amazon", "paypal", "netflix",
    "facebook", "instagram", "linkedin", "sbi", "onlinesbi", "hdfcbank",
    "icicibank", "axisbank", "paytm", "phonepe", "upi", "irctc"
]

# High-risk lure keywords commonly injected into phishing URLs
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "kyc", "update", "secure", "account",
    "bank", "banking", "confirm", "wallet", "suspend", "reward", "free",
    "urgent", "password", "otp", "pan", "aadhaar"
]


def _is_ip_address(hostname: str) -> int:
    """Checks if the URL uses a raw IPv4 address instead of a registered domain name."""
    if not hostname:
        return 0
    # Strip port if present (e.g., 192.168.1.1:8080)
    host_only = hostname.split(":")[0]
    try:
        socket.inet_aton(host_only)
        return 1
    except socket.error:
        return 0


def unwrap_redirects(url: str, timeout: int = 3) -> tuple[str, int, bool]:
    """
    Safely follows HTTP redirects using HEAD requests to uncover shortened or cloaked URLs.
    Returns: (final_url, redirect_count, fetch_succeeded)
    """
    headers = {"User-Agent": "Mozilla/5.0 (SOC-URL-Triage-Analyzer/1.0)"}
    try:
        response = requests.head(
            url,
            allow_redirects=True,
            timeout=timeout,
            headers=headers
        )
        return response.url, len(response.history), True
    except requests.RequestException:
        # Graceful fallback if offline, DNS fails, or server blocks HEAD requests
        return url, 0, False


def check_domain_age_days(domain: str) -> int:
    """
    Queries WHOIS records to calculate domain age in days.
    Returns -1 if WHOIS lookup fails, is rate-limited, or runs offline.
    """
    if not domain or _is_ip_address(domain):
        return -1

    # Extract registrable domain (e.g., sub.example.com -> example.com)
    parts = domain.split(".")
    base_domain = ".".join(parts[-2:]) if len(parts) >= 2 else domain

    try:
        w = whois.whois(base_domain)
        creation_date = w.creation_date

        # python-whois sometimes returns a list of timestamps; take the earliest
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if isinstance(creation_date, datetime):
            if creation_date.tzinfo is None:
                creation_date = creation_date.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - creation_date).days
            return max(age_days, 0)
    except Exception:
        pass

    return -1


def detect_typosquatting(hostname: str) -> tuple[float, str]:
    """
    Compares the domain tokens against known high-value brands using SequenceMatcher
    to catch lookalike domains (e.g., 'paypa1-secure.com' or 'hdfc-kyc-update.in').
    Returns: (max_similarity_score, matched_brand)
    """
    if not hostname:
        return 0.0, ""

    clean_host = hostname.lower().replace("www.", "")
    # Split hostname by dots and hyphens to isolate brand-like tokens
    tokens = re.split(r"[.\-]", clean_host)
    # Remove common TLDs
    tlds = {"com", "org", "net", "in", "co", "io", "xyz", "info", "biz", "online"}
    tokens = [t for t in tokens if t and t not in tlds and len(t) >= 3]

    best_ratio = 0.0
    matched_brand = ""

    for token in tokens:
        for brand in TARGET_BRANDS:
            # Exact match inside a multi-part suspicious domain (e.g., sbi-login-verify.com)
            if token == brand and clean_host not in {f"{brand}.com", f"{brand}.co.in", f"{brand}.in"}:
                return 0.95, brand

            # Fuzzy similarity check for character substitutions (e.g., g00gle, micros0ft)
            ratio = SequenceMatcher(None, token, brand).ratio()
            if 0.78 <= ratio < 1.0 and ratio > best_ratio:
                best_ratio = ratio
                matched_brand = brand

    return round(best_ratio, 3), matched_brand


def extract_url_features(raw_url: str, enable_live_osint: bool = True) -> dict:
    """
    Main feature extraction pipeline combining static lexical analysis and live OSINT signals.
    Returns a dictionary containing:
      - 'features': numeric feature dict ready for Scikit-Learn inference
      - 'metadata': unwrapped URL, domain age, and OSINT status
      - 'reasons': list of plain-English red flags explaining the risk
    """
    reasons = []

    # Normalize URL scheme if missing
    normalized_url = raw_url.strip()
    if not normalized_url.startswith(("http://", "https://")):
        normalized_url = "http://" + normalized_url

    # 1. Live OSINT: Redirect Unwrapping
    final_url = normalized_url
    redirect_count = 0
    osint_live = False

    if enable_live_osint:
        final_url, redirect_count, osint_live = unwrap_redirects(normalized_url)
        if final_url != normalized_url:
            reasons.append(
                f"Redirect Chain Detected: Input URL redirected {redirect_count} time(s) to `{final_url}`."
            )

    parsed = urlparse(final_url)
    hostname = (parsed.hostname or "").lower()
    full_lower = final_url.lower()

    # 2. Static Lexical Features
    url_length = len(final_url)
    dot_count = hostname.count(".")
    hyphen_count = hostname.count("-")
    has_at_symbol = 1 if "@" in final_url else 0
    uses_ip = _is_ip_address(hostname)
    is_https = 1 if parsed.scheme == "https" else 0

    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_lower]
    keyword_count = len(matched_keywords)

    if url_length > 75:
        reasons.append(f"Abnormally Long URL ({url_length} chars): Attackers pad URLs to hide the true destination.")
    if dot_count >= 4:
        reasons.append(f"Excessive Subdomains ({dot_count} dots in host): Common technique to spoof legitimate domains.")
    if hyphen_count >= 2:
        reasons.append(f"Multiple Hyphens in Domain ({hyphen_count} hyphens): Frequently used in deceptive lookalike domains.")
    if has_at_symbol:
        reasons.append("Contains '@' Symbol: Browsers ignore everything before '@', redirecting users to an unexpected host.")
    if uses_ip:
        reasons.append(f"Raw IP Address Host ({hostname}): Legitimate organizations rarely serve login pages via bare IP addresses.")
    if not is_https:
        reasons.append("Unencrypted HTTP Protocol: Lacks TLS/SSL encryption (no HTTPS).")
    if keyword_count > 0:
        reasons.append(f"High-Risk Social Engineering Keywords Found: {', '.join(matched_keywords)}.")

    # 3. Live OSINT: Typosquatting & Brand Impersonation
    brand_similarity, impersonated_brand = detect_typosquatting(hostname)
    if brand_similarity >= 0.78 and impersonated_brand:
        reasons.append(
            f"Potential Brand Impersonation / Typosquatting: Domain closely resembles '{impersonated_brand.upper()}' "
            f"(similarity: {int(brand_similarity * 100)}%)."
        )

    # 4. Live OSINT: Domain Age via WHOIS
    domain_age_days = -1
    is_newly_registered = 0
    if enable_live_osint and hostname and not uses_ip:
        domain_age_days = check_domain_age_days(hostname)
        if 0 <= domain_age_days < 30:
            is_newly_registered = 1
            reasons.append(
                f"Newly Registered Domain ({domain_age_days} days old): Phishing infrastructure is typically < 30 days old."
            )

    if not reasons:
        reasons.append("No structural anomalies, suspicious keywords, or brand impersonation indicators detected.")

    # Feature vector strictly ordered for ML model training & inference
    features = {
        "url_length": url_length,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "has_at_symbol": has_at_symbol,
        "uses_ip": uses_ip,
        "is_https": is_https,
        "keyword_count": keyword_count,
        "redirect_count": redirect_count,
        "brand_similarity": brand_similarity,
        "is_newly_registered": is_newly_registered,
    }

    metadata = {
        "input_url": raw_url,
        "final_url": final_url,
        "hostname": hostname,
        "domain_age_days": domain_age_days if domain_age_days >= 0 else "Unavailable / Offline",
        "osint_checked": osint_live
    }

    return {
        "features": features,
        "metadata": metadata,
        "reasons": reasons
    }


