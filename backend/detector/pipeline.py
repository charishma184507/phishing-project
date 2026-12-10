"""
PhishGuard AI - Unified Multi-Layer Detection Pipeline
Coordinates Lexical, Brand, Network, and Content inspection into a unified threat verdict.
"""

import time
from typing import Dict, Any, Optional
from .lexical import extract_lexical_features
from .brand_matcher import detect_brand_impersonation
from .network_inspector import inspect_dns, inspect_ssl
from .content_analyzer import analyze_webpage_content
from .ml_model import PhishingClassifier


class PhishGuardPipeline:
    """Master orchestrator for multi-layer phishing analysis."""

    def __init__(self):
        self.classifier = PhishingClassifier()

    def scan_url(self, url: str, deep_scan: bool = True) -> Dict[str, Any]:
        """
        Executes a comprehensive multi-layer inspection on the given target URL.
        
        Args:
            url: The target URL to scan.
            deep_scan: If True, performs live DNS, SSL, and DOM inspection.
        """
        start_time = time.time()
        audit_log = []

        # 1. Lexical Analysis
        audit_log.append({"step": "Lexical Analysis", "status": "Executing", "detail": "Parsing structural characteristics and obfuscation cues."})
        lexical = extract_lexical_features(url)
        audit_log[-1]["status"] = "Completed"

        # 2. Brand Impersonation & Typosquatting
        audit_log.append({"step": "Brand Intelligence", "status": "Executing", "detail": "Matching host against catalog and computing Levenshtein edit distance."})
        brand = detect_brand_impersonation(lexical["hostname"])
        audit_log[-1]["status"] = "Completed"

        # 3. Base ML Prediction
        audit_log.append({"step": "ML Classification", "status": "Executing", "detail": "Vectorizing features through ensemble model."})
        ml_result = self.classifier.predict(url, lexical, brand)
        audit_log[-1]["status"] = "Completed"

        # 4. Network & Content Inspection (Optional / Deep Scan)
        network_data = None
        content_data = None
        dom_risk_added = 0.0

        if deep_scan and lexical["hostname"]:
            audit_log.append({"step": "Network & SSL Probe", "status": "Executing", "detail": "Inspecting DNS A-records and SSL/TLS certificate validity."})
            dns_res = inspect_dns(lexical["hostname"])
            ssl_res = inspect_ssl(lexical["hostname"])
            network_data = {"dns": dns_res, "ssl": ssl_res}
            audit_log[-1]["status"] = "Completed"

            # Check if domain fails DNS entirely
            if not dns_res["resolves"] and not lexical["is_ip_address"]:
                ml_result["risk_factors"].append({
                    "category": "DNS Infrastructure",
                    "severity": "HIGH",
                    "title": "Unresolvable Host / Dead Infrastructure",
                    "description": "Host domain fails DNS resolution, common in ephemeral or taken-down phishing domains."
                })

            # Check for SSL red flags
            if ssl_res.get("has_ssl"):
                if ssl_res.get("is_self_signed"):
                    ml_result["risk_factors"].append({
                        "category": "SSL Security",
                        "severity": "HIGH",
                        "title": "Self-Signed SSL Certificate",
                        "description": "Certificate was not issued by a trusted Certificate Authority (CA)."
                    })
                    dom_risk_added += 0.15
                elif ssl_res.get("verification_error"):
                    ml_result["risk_factors"].append({
                        "category": "SSL Security",
                        "severity": "HIGH",
                        "title": "Invalid SSL Certificate",
                        "description": f"Certificate verification failed: {ssl_res.get('verification_error')}."
                    })
                    dom_risk_added += 0.15

            # Attempt live DOM inspection if domain resolves or is IP
            if dns_res.get("resolves") or lexical["is_ip_address"]:
                audit_log.append({"step": "DOM Content Inspection", "status": "Executing", "detail": "Analyzing HTML structure, password fields, and form targets."})
                content_data = analyze_webpage_content(url, timeout=3.5)
                audit_log[-1]["status"] = "Completed"

                # Check HTML red flags
                if content_data.get("fetched"):
                    if content_data.get("has_insecure_form_action"):
                        ml_result["risk_factors"].append({
                            "category": "Credential Theft",
                            "severity": "CRITICAL",
                            "title": "Insecure Password Submission (HTTP)",
                            "description": "Form asks for password but posts credentials over unencrypted HTTP."
                        })
                        dom_risk_added += 0.35

                    if content_data.get("has_external_form_action"):
                        ml_result["risk_factors"].append({
                            "category": "Credential Theft",
                            "severity": "CRITICAL",
                            "title": "Cross-Domain Password Harvesting",
                            "description": "Form submits password credentials to a completely external third-party server."
                        })
                        dom_risk_added += 0.35

                    if content_data.get("external_asset_ratio", 0) > 0.75 and content_data.get("has_password_input"):
                        ml_result["risk_factors"].append({
                            "category": "Template Cloning",
                            "severity": "HIGH",
                            "title": "Heavy External Asset Hotlinking",
                            "description": "Over 75% of images and scripts are hotlinked from external servers, typical of cloned phishing kits."
                        })
                        dom_risk_added += 0.20

                    if content_data.get("disabled_right_click"):
                        ml_result["risk_factors"].append({
                            "category": "Anti-Analysis Evasion",
                            "severity": "MEDIUM",
                            "title": "Right-Click / Context Menu Blocked",
                            "description": "Page uses JavaScript to prevent users from viewing source code."
                        })
                        dom_risk_added += 0.10

                    if content_data.get("has_hidden_iframe"):
                        ml_result["risk_factors"].append({
                            "category": "Obfuscation",
                            "severity": "MEDIUM",
                            "title": "Hidden Zero-Size IFrame",
                            "description": "Invisible iframe detected in DOM, often used for drive-by drops or stealth redirects."
                        })
                        dom_risk_added += 0.15

        # 5. Multidimensional Risk Calculation
        base_prob = ml_result["phishing_probability"]
        adjusted_prob = min(1.0, max(0.0, base_prob + dom_risk_added))
        final_percentage = round(adjusted_prob * 100, 1)

        if final_percentage >= 70.0:
            final_verdict = "PHISHING"
            risk_level = "CRITICAL"
        elif final_percentage >= 35.0:
            final_verdict = "SUSPICIOUS"
            risk_level = "MEDIUM"
        else:
            final_verdict = "SAFE"
            risk_level = "LOW"

        elapsed_ms = round((time.time() - start_time) * 1000, 1)

        # Categorized sub-scores for radar chart & breakdown visual
        lexical_score = min(100.0, round(
            (lexical["keyword_count"] * 18) +
            (25 if lexical["is_ip_address"] else 0) +
            (20 if lexical["is_suspicious_tld"] else 0) +
            (15 if lexical["has_https_in_domain"] else 0) +
            (min(5, lexical["num_subdomains"]) * 10) +
            (min(50, lexical["url_length"] // 2)),
            1
        ))
        brand_score = min(100.0, round(brand.get("similarity_score", 0.0) * 100 if brand.get("is_spoofing") else 0.0, 1))

        network_score = 0.0
        if network_data and network_data.get("ssl"):
            ssl_info = network_data["ssl"]
            if ssl_info.get("has_ssl") and ssl_info.get("ssl_valid") and not ssl_info.get("is_self_signed"):
                network_score = 90.0
            elif ssl_info.get("has_ssl"):
                network_score = 40.0
            else:
                network_score = 15.0
        else:
            network_score = 50.0

        content_score = min(100.0, round(dom_risk_added * 150, 1))

        return {
            "url": url,
            "verdict": final_verdict,
            "risk_level": risk_level,
            "risk_score": final_percentage,
            "confidence": round(abs(final_percentage - 50.0) * 2, 1),
            "execution_time_ms": elapsed_ms,
            "breakdown": {
                "lexical_risk": lexical_score,
                "brand_risk": brand_score,
                "network_security": network_score,
                "content_risk": content_score,
            },
            "lexical_features": lexical,
            "brand_intelligence": brand,
            "network_intelligence": network_data,
            "content_intelligence": content_data,
            "risk_factors": ml_result["risk_factors"],
            "audit_log": audit_log,
            "engine_mode": ml_result["engine_mode"]
        }
