"""
PhishGuard AI - Lexical and Structural URL Feature Extraction
Extracts 30+ syntactic, structural, and obfuscation features from URLs.
"""

import re
import math
from urllib.parse import urlparse, parse_qs

# Known URL shorteners
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "buff.ly", "adf.ly",
    "ow.ly", "tiny.cc", "rcpt.at", "short.io", "rebrandly.com", "cutt.ly",
    "bl.ink", "trib.al", "qr.ae", "shorte.st", "hyperurl.co"
}

# TLDs heavily correlated with phishing, spam, and abuse
SUSPICIOUS_TLDS = {
    "xyz", "top", "buzz", "club", "work", "loan", "cfd", "rest", "icu", "sbs",
    "gq", "ml", "cf", "ga", "tk", "fit", "surf", "cn", "link", "click", "download",
    "racing", "stream", "bid", "accountant", "faith", "cricket", "science"
}

# Security and authentication sensitive keywords often abused in phishing paths
SECURITY_KEYWORDS = {
    "login", "signin", "sign-in", "log-in", "account", "update", "verify", "verification",
    "secure", "security", "webscr", "ebayisapi", "banking", "authenticate", "confirm",
    "validation", "password", "credential", "recovery", "wallet", "invoice", "payment",
    "authorize", "support", "billing", "free-gift", "claim", "suspended", "locked"
}

# IPv4 regex (standard dotted quad)
IPV4_REGEX = re.compile(
    r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
)

# Hexadecimal IP pattern e.g., 0x7f000001
HEX_IP_REGEX = re.compile(r"^0x[0-9a-fA-F]{1,8}$")


def calculate_entropy(text: str) -> float:
    """Calculate the Shannon entropy of a string."""
    if not text:
        return 0.0
    freq = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    length = len(text)
    for count in freq.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def extract_lexical_features(url: str) -> dict:
    """
    Analyzes a URL and extracts a rich feature dictionary.
    Handles malformed URLs gracefully by applying default normalizations.
    """
    url_clean = url.strip()
    if not url_clean.startswith(("http://", "https://", "ftp://")):
        url_with_scheme = "http://" + url_clean
    else:
        url_with_scheme = url_clean

    parsed = urlparse(url_with_scheme)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    # Split domain segments
    domain_parts = hostname.split(".")
    tld = domain_parts[-1] if domain_parts else ""

    # IP address detection (standard, hex, or port-based)
    is_ip = bool(IPV4_REGEX.match(hostname) or HEX_IP_REGEX.match(hostname))

    # Count characteristics
    url_len = len(url_clean)
    host_len = len(hostname)
    path_len = len(path)
    dot_count = url_clean.count(".")
    hyphen_count = url_clean.count("-")
    subdomain_count = max(0, len(domain_parts) - 2) if not is_ip else 0
    at_count = url_clean.count("@")
    slash_count = path.count("/")
    percent_count = url_clean.count("%")
    question_count = url_clean.count("?")
    equal_count = url_clean.count("=")

    # Digit counts
    num_digits = sum(c.isdigit() for c in url_clean)
    digit_ratio = round(num_digits / max(1, url_len), 4)

    # Keywords detection
    lowered_url = url_clean.lower()
    keyword_matches = [kw for kw in SECURITY_KEYWORDS if kw in lowered_url]
    keyword_count = len(keyword_matches)

    # Shortener check
    is_shortener = hostname in SHORTENER_DOMAINS

    # Suspicious TLD check
    is_suspicious_tld = tld in SUSPICIOUS_TLDS

    # HTTPS checks
    is_https = parsed.scheme == "https"
    has_https_in_domain = "https" in hostname

    # Port check
    has_non_standard_port = False
    if parsed.port and parsed.port not in (80, 443):
        has_non_standard_port = True

    # Double slash redirect check (e.g. http://example.com//phish)
    has_double_slash_redirect = "//" in path

    # Shannon Entropy of domain and entire URL
    url_entropy = calculate_entropy(url_clean)
    domain_entropy = calculate_entropy(hostname)

    # Longest token length
    tokens = re.split(r"[/._\-?=&]", url_clean)
    longest_token = max((len(t) for t in tokens if t), default=0)

    # Vowel to consonant ratio in domain (DGA detection)
    letters = [c for c in hostname if c.isalpha()]
    vowels = sum(c in "aeiou" for c in letters)
    consonants = len(letters) - vowels
    vowel_ratio = round(vowels / max(1, consonants), 4) if consonants > 0 else 0.0

    return {
        "url": url_clean,
        "hostname": hostname,
        "scheme": parsed.scheme,
        "tld": tld,
        "url_length": url_len,
        "domain_length": host_len,
        "path_length": path_len,
        "num_dots": dot_count,
        "num_subdomains": subdomain_count,
        "num_hyphens": hyphen_count,
        "num_underscores": url_clean.count("_"),
        "num_slashes": slash_count,
        "num_question_marks": question_count,
        "num_equal_signs": equal_count,
        "num_at_symbols": at_count,
        "num_percent_signs": percent_count,
        "num_digits": num_digits,
        "digit_ratio": digit_ratio,
        "is_ip_address": is_ip,
        "is_https": is_https,
        "has_https_in_domain": has_https_in_domain,
        "has_non_standard_port": has_non_standard_port,
        "is_shortened": is_shortener,
        "is_suspicious_tld": is_suspicious_tld,
        "has_double_slash_redirect": has_double_slash_redirect,
        "url_entropy": url_entropy,
        "domain_entropy": domain_entropy,
        "keyword_count": keyword_count,
        "matched_keywords": keyword_matches,
        "longest_token_length": longest_token,
        "vowel_consonant_ratio": vowel_ratio,
    }
