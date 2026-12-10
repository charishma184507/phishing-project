"""
PhishGuard AI - Machine Learning Classification & Explainability (XAI)
Implements feature vectorization, Random Forest / Ensemble classification,
feature contribution explanations, and resilient heuristic fallback.
"""

import os
import math
from typing import Dict, Any, List, Tuple
from .lexical import extract_lexical_features
from .brand_matcher import detect_brand_impersonation
from .dataset import get_training_corpus

# Feature names in fixed order for model consistency
FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "path_length",
    "num_dots",
    "num_subdomains",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_question_marks",
    "num_equal_signs",
    "num_at_symbols",
    "num_percent_signs",
    "num_digits",
    "digit_ratio",
    "is_ip_address",
    "is_https",
    "has_https_in_domain",
    "has_non_standard_port",
    "is_shortened",
    "is_suspicious_tld",
    "has_double_slash_redirect",
    "url_entropy",
    "domain_entropy",
    "keyword_count",
    "longest_token_length",
    "vowel_consonant_ratio",
    "brand_is_spoofing",
    "brand_similarity_score"
]

# Calibrated feature weights for heuristic & explainability scoring
WEIGHTS = {
    "is_ip_address": 3.5,
    "brand_is_spoofing": 4.0,
    "is_suspicious_tld": 2.5,
    "has_https_in_domain": 2.8,
    "num_at_symbols": 3.0,
    "has_double_slash_redirect": 2.2,
    "has_non_standard_port": 2.0,
    "keyword_count": 0.8,
    "num_subdomains": 0.9,
    "num_dots": 0.4,
    "num_hyphens": 0.5,
    "digit_ratio": 1.5,
    "domain_entropy": 0.6,
    "url_length": 0.02,
}


def extract_feature_vector(url: str, lexical: Dict[str, Any] = None, brand: Dict[str, Any] = None) -> List[float]:
    """Converts a URL into a 28-dimensional numerical feature vector."""
    if lexical is None:
        lexical = extract_lexical_features(url)
    if brand is None:
        brand = detect_brand_impersonation(lexical["hostname"])

    return [
        float(lexical["url_length"]),
        float(lexical["domain_length"]),
        float(lexical["path_length"]),
        float(lexical["num_dots"]),
        float(lexical["num_subdomains"]),
        float(lexical["num_hyphens"]),
        float(lexical["num_underscores"]),
        float(lexical["num_slashes"]),
        float(lexical["num_question_marks"]),
        float(lexical["num_equal_signs"]),
        float(lexical["num_at_symbols"]),
        float(lexical["num_percent_signs"]),
        float(lexical["num_digits"]),
        float(lexical["digit_ratio"]),
        1.0 if lexical["is_ip_address"] else 0.0,
        1.0 if lexical["is_https"] else 0.0,
        1.0 if lexical["has_https_in_domain"] else 0.0,
        1.0 if lexical["has_non_standard_port"] else 0.0,
        1.0 if lexical["is_shortened"] else 0.0,
        1.0 if lexical["is_suspicious_tld"] else 0.0,
        1.0 if lexical["has_double_slash_redirect"] else 0.0,
        float(lexical["url_entropy"]),
        float(lexical["domain_entropy"]),
        float(lexical["keyword_count"]),
        float(lexical["longest_token_length"]),
        float(lexical["vowel_consonant_ratio"]),
        1.0 if brand["is_spoofing"] else 0.0,
        float(brand["similarity_score"])
    ]


def generate_risk_factors(lexical: Dict[str, Any], brand: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Generates human-readable security risk factors for Explainable AI (XAI)."""
    factors = []

    # Brand Spoofing Check
    if brand.get("is_spoofing"):
        factors.append({
            "category": "Brand Impersonation",
            "severity": "CRITICAL",
            "title": f"Target Brand Impersonation ({brand.get('target_brand', '').title()})",
            "description": brand.get("details", "Spoofed domain mimicry detected.")
        })

    # IP Address Host Check
    if lexical.get("is_ip_address"):
        factors.append({
            "category": "URL Structure",
            "severity": "CRITICAL",
            "title": "Direct IP Address Host",
            "description": "Legitimate organizations rarely use raw IP addresses instead of registered domain names."
        })

    # HTTPS in Domain / Token Spoofing
    if lexical.get("has_https_in_domain"):
        factors.append({
            "category": "Obfuscation",
            "severity": "HIGH",
            "title": "HTTPS Token Spoofing in Domain",
            "description": "Domain includes 'https' string to deceive users into believing the connection is secure."
        })

    # Credential Spoofing @ Symbol
    if lexical.get("num_at_symbols", 0) > 0:
        factors.append({
            "category": "Obfuscation",
            "severity": "HIGH",
            "title": "Credential Obfuscation (@ symbol)",
            "description": "URL uses '@' symbol to hide the real destination host in browsers."
        })

    # Suspicious TLD
    if lexical.get("is_suspicious_tld"):
        factors.append({
            "category": "Domain Reputation",
            "severity": "MEDIUM",
            "title": f"High-Abuse Top Level Domain (.{lexical.get('tld')})",
            "description": f"The TLD '.{lexical.get('tld')}' has elevated statistical correlation with spam and malicious infrastructure."
        })

    # Subdomain Count
    if lexical.get("num_subdomains", 0) >= 3:
        factors.append({
            "category": "URL Structure",
            "severity": "MEDIUM",
            "title": f"Excessive Subdomain Levels ({lexical.get('num_subdomains')} subdomains)",
            "description": "Phishers use deeply nested subdomains to disguise untrusted parent domains."
        })

    # Keyword Accumulation
    if lexical.get("keyword_count", 0) >= 2:
        kws = ", ".join(lexical.get("matched_keywords", []))
        factors.append({
            "category": "Social Engineering",
            "severity": "MEDIUM",
            "title": "Authentication / Security Keywords Detected",
            "description": f"URL contains high-risk authentication keywords: {kws}."
        })

    # Non-standard Port
    if lexical.get("has_non_standard_port"):
        factors.append({
            "category": "Network",
            "severity": "MEDIUM",
            "title": "Non-Standard Port Execution",
            "description": "URL communicates over an unusual port rather than standard HTTP(80)/HTTPS(443)."
        })

    # URL Shortener
    if lexical.get("is_shortened"):
        factors.append({
            "category": "Obfuscation",
            "severity": "LOW",
            "title": "URL Shortener / Redirection Service",
            "description": "The destination is masked by a URL shortening intermediary."
        })

    # High Entropy / Randomness
    if lexical.get("domain_entropy", 0) > 3.8:
        factors.append({
            "category": "Algorithmic Pattern",
            "severity": "LOW",
            "title": "Elevated Domain Entropy",
            "description": "Domain characters exhibit high randomness, characteristic of Domain Generation Algorithms (DGA)."
        })

    return factors


class PhishingClassifier:
    """Hybrid Classifier supporting Scikit-Learn Random Forest and calibrated heuristic engine."""

    def __init__(self):
        self.model = None
        self.is_trained = False
        self._initialize_model()

    def _initialize_model(self):
        """Train or load the scikit-learn model."""
        try:
            from sklearn.ensemble import RandomForestClassifier
            import numpy as np

            urls, labels = get_training_corpus()
            X = [extract_feature_vector(u) for u in urls]
            y = labels

            clf = RandomForestClassifier(n_estimators=60, max_depth=10, random_state=42)
            clf.fit(X, y)
            self.model = clf
            self.is_trained = True
        except Exception:
            # Fallback will seamlessly operate
            self.model = None
            self.is_trained = False

    def predict(self, url: str, lexical: Dict[str, Any], brand: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculates phishing probability (0.0 to 1.0) and generates explainability findings.
        """
        vec = extract_feature_vector(url, lexical, brand)
        risk_factors = generate_risk_factors(lexical, brand)

        # 1. Base ML Prediction
        ml_score = 0.0
        if self.is_trained and self.model is not None:
            try:
                import numpy as np
                probs = self.model.predict_proba([vec])[0]
                # Probability of phishing (class 1)
                ml_score = float(probs[1])
            except Exception:
                ml_score = self._heuristic_score(lexical, brand)
        else:
            ml_score = self._heuristic_score(lexical, brand)

        # 2. Hard Security Overrides
        # If brand spoofing is detected with high confidence or IP address is used, floor probability
        if brand.get("is_spoofing") and brand.get("confidence", 0) >= 0.9:
            ml_score = max(ml_score, 0.88)
        if lexical.get("is_ip_address"):
            ml_score = max(ml_score, 0.85)
        if brand.get("spoof_type") == "legitimate_match":
            # Confirmed legitimate brand domain (e.g. google.com, paypal.com)
            ml_score = min(ml_score, 0.10)

        # Normalize score
        final_score = round(max(0.0, min(1.0, ml_score)), 4)
        percentage = round(final_score * 100, 1)

        # Assign verdict
        if percentage >= 70.0:
            verdict = "PHISHING"
            risk_level = "CRITICAL"
        elif percentage >= 35.0:
            verdict = "SUSPICIOUS"
            risk_level = "MEDIUM"
        else:
            verdict = "SAFE"
            risk_level = "LOW"

        return {
            "verdict": verdict,
            "risk_level": risk_level,
            "phishing_probability": final_score,
            "risk_score_percentage": percentage,
            "risk_factors": risk_factors,
            "engine_mode": "Machine Learning (Random Forest) + Heuristics" if self.is_trained else "Calibrated Heuristic Engine"
        }

    def _heuristic_score(self, lexical: Dict[str, Any], brand: Dict[str, Any]) -> float:
        """Pure Python calibrated logistic heuristic scoring function."""
        raw_score = 0.0

        if lexical.get("is_ip_address"):
            raw_score += WEIGHTS["is_ip_address"]
        if brand.get("is_spoofing"):
            raw_score += WEIGHTS["brand_is_spoofing"] * brand.get("confidence", 0.8)
        if lexical.get("is_suspicious_tld"):
            raw_score += WEIGHTS["is_suspicious_tld"]
        if lexical.get("has_https_in_domain"):
            raw_score += WEIGHTS["has_https_in_domain"]
        if lexical.get("num_at_symbols", 0) > 0:
            raw_score += WEIGHTS["num_at_symbols"]
        if lexical.get("has_double_slash_redirect"):
            raw_score += WEIGHTS["has_double_slash_redirect"]
        if lexical.get("has_non_standard_port"):
            raw_score += WEIGHTS["has_non_standard_port"]

        raw_score += lexical.get("keyword_count", 0) * WEIGHTS["keyword_count"]
        raw_score += min(5, lexical.get("num_subdomains", 0)) * WEIGHTS["num_subdomains"]
        raw_score += min(5, lexical.get("num_dots", 0) - 1) * WEIGHTS["num_dots"]
        raw_score += min(4, lexical.get("num_hyphens", 0)) * WEIGHTS["num_hyphens"]
        raw_score += lexical.get("digit_ratio", 0) * WEIGHTS["digit_ratio"]

        # If it's a verified legitimate brand domain, strongly decrease risk
        if brand.get("spoof_type") == "legitimate_match":
            raw_score -= 5.0

        # Sigmoid activation centered at 2.0
        prob = 1.0 / (1.0 + math.exp(-(raw_score - 2.0)))
        return prob
