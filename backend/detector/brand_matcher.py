"""
PhishGuard AI - Brand Impersonation & Typosquatting Detection
Detects visual spoofing, homoglyphs, Levenshtein typosquatting, and subdomain masquerading.
"""

from typing import Dict, Any, Optional, Tuple

# High-profile brands frequently targeted by phishing campaigns
HIGH_TARGET_BRANDS = {
    # Tech & Software
    "google": ["google.com", "accounts.google.com", "gmail.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "outlook.com"],
    "apple": ["apple.com", "icloud.com", "appleid.apple.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.de", "aws.amazon.com"],
    "netflix": ["netflix.com"],
    "meta": ["facebook.com", "instagram.com", "whatsapp.com", "messenger.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "web.whatsapp.com"],
    "twitter": ["twitter.com", "x.com"],
    "linkedin": ["linkedin.com"],
    "dropbox": ["dropbox.com"],
    "adobe": ["adobe.com"],
    "zoom": ["zoom.us"],
    "spotify": ["spotify.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "github": ["github.com"],
    "gitlab": ["gitlab.com"],
    "telegram": ["telegram.org", "web.telegram.org"],
    "yahoo": ["yahoo.com", "mail.yahoo.com"],

    # Financial & Banking
    "paypal": ["paypal.com"],
    "chase": ["chase.com"],
    "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com", "bofa.com"],
    "citibank": ["citi.com", "citibank.com"],
    "capitalone": ["capitalone.com"],
    "hsbc": ["hsbc.com", "hsbc.co.uk"],
    "barclays": ["barclays.co.uk", "barclays.com"],
    "santander": ["santander.com", "santander.co.uk"],
    "fidelity": ["fidelity.com"],
    "schwab": ["schwab.com"],
    "stripe": ["stripe.com"],
    "square": ["squareup.com", "cash.app"],
    "revolut": ["revolut.com"],
    "binance": ["binance.com"],
    "coinbase": ["coinbase.com"],
    "kraken": ["kraken.com"],
    "metamask": ["metamask.io"],

    # Logistics & Delivery
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "usps": ["usps.com"]
}

# Common homoglyph & character substitutions used in phishing
HOMOGLYPH_MAP = {
    '0': 'o',
    '1': 'l',
    'l': 'i',
    'i': 'l',
    'vv': 'w',
    'rn': 'm',
    'cl': 'd',
    '5': 's',
    '@': 'a',
    '$': 's',
    '8': 'b',
}


def levenshtein_distance(s1: str, s2: str) -> int:
    """Computes the Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def normalize_homoglyphs(text: str) -> str:
    """Normalize common character substitutions used in spoofing."""
    normalized = text.lower()
    for sub, original in HOMOGLYPH_MAP.items():
        normalized = normalized.replace(sub, original)
    return normalized


def extract_base_domain(hostname: str) -> Tuple[str, str]:
    """
    Splits hostname into (subdomain, registered_domain).
    Example: 'login.paypal.com' -> ('login', 'paypal.com')
    """
    parts = hostname.lower().split('.')
    if len(parts) <= 2:
        return "", hostname.lower()
    # Handle two-part TLDs like co.uk, com.au, org.uk
    second_level_tlds = {"co.uk", "com.au", "co.nz", "com.br", "co.jp", "gov.uk", "edu.au", "ac.uk"}
    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in second_level_tlds and len(parts) >= 3:
        reg_domain = f"{parts[-3]}.{last_two}"
        subdomain = ".".join(parts[:-3])
    else:
        reg_domain = f"{parts[-2]}.{parts[-1]}"
        subdomain = ".".join(parts[:-2])
    return subdomain, reg_domain


def detect_brand_impersonation(hostname: str, path: str = "") -> Dict[str, Any]:
    """
    Examines a hostname and path to detect brand impersonation,
    typosquatting, homoglyphs, or subdomain spoofing.
    """
    hostname = (hostname or "").lower()
    path = (path or "").lower()
    subdomain, reg_domain = extract_base_domain(hostname)

    # Check if this hostname is an exact match for legitimate brand domain
    for brand, leg_domains in HIGH_TARGET_BRANDS.items():
        for legit in leg_domains:
            if hostname == legit or hostname.endswith("." + legit):
                return {
                    "is_spoofing": False,
                    "target_brand": brand,
                    "spoof_type": "legitimate_match",
                    "similarity_score": 1.0,
                    "confidence": 0.0,
                    "details": f"Matches verified legitimate domain for {brand.title()} ({legit})"
                }

    # Extract the main label of the registered domain (e.g. 'paypal' from 'paypal.com')
    reg_label = reg_domain.split('.')[0] if '.' in reg_domain else reg_domain
    normalized_label = normalize_homoglyphs(reg_label)

    # 1. Check Subdomain / Path Spoofing
    # e.g., 'paypal.com.account-update.xyz' or 'secure-paypal.xyz'
    for brand, leg_domains in HIGH_TARGET_BRANDS.items():
        # Case A: Legitimate brand in subdomain of a different registered domain
        if brand in subdomain or any(legit in subdomain for legit in leg_domains):
            return {
                "is_spoofing": True,
                "target_brand": brand,
                "spoof_type": "subdomain_spoofing",
                "similarity_score": 0.95,
                "confidence": 0.95,
                "details": f"Subdomain spoofing detected: uses '{brand}' subdomain on untrusted registered domain '{reg_domain}'."
            }

        # Case B: Brand combined with keywords in registered domain (e.g., 'paypal-security.com')
        if brand in reg_label and reg_label != brand:
            return {
                "is_spoofing": True,
                "target_brand": brand,
                "spoof_type": "brand_combo",
                "similarity_score": 0.90,
                "confidence": 0.90,
                "details": f"Domain embeds brand '{brand}' with secondary keywords: '{reg_domain}'."
            }

    # 2. Typosquatting & Levenshtein Distance Check
    for brand in HIGH_TARGET_BRANDS:
        # Check standard Levenshtein
        dist = levenshtein_distance(reg_label, brand)
        brand_len = len(brand)

        if dist == 1 and brand_len >= 4:
            sim = 1.0 - (dist / max(len(reg_label), brand_len))
            return {
                "is_spoofing": True,
                "target_brand": brand,
                "spoof_type": "typosquatting",
                "similarity_score": round(sim, 2),
                "confidence": 0.92,
                "details": f"Typosquatting detected: '{reg_label}' has Levenshtein distance of 1 from target brand '{brand}'."
            }
        elif dist == 2 and brand_len >= 7:
            sim = 1.0 - (dist / max(len(reg_label), brand_len))
            return {
                "is_spoofing": True,
                "target_brand": brand,
                "spoof_type": "typosquatting",
                "similarity_score": round(sim, 2),
                "confidence": 0.75,
                "details": f"Possible typosquatting: '{reg_label}' is very close to target brand '{brand}'."
            }

        # 3. Homoglyph Match Check
        if normalized_label == brand and reg_label != brand:
            return {
                "is_spoofing": True,
                "target_brand": brand,
                "spoof_type": "homoglyph_substitution",
                "similarity_score": 0.98,
                "confidence": 0.98,
                "details": f"Homoglyph spoofing detected: '{reg_label}' visually mimics '{brand}' via character substitution."
            }

    return {
        "is_spoofing": False,
        "target_brand": None,
        "spoof_type": "none",
        "similarity_score": 0.0,
        "confidence": 0.0,
        "details": "No known brand impersonation or typosquatting patterns detected."
    }
