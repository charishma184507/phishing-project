"""
PhishGuard AI - Automated Test Suite
Validates feature extractors, typosquatting logic, and end-to-end pipeline.
"""

import unittest
import sys
import os

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.detector.lexical import extract_lexical_features, calculate_entropy
from backend.detector.brand_matcher import detect_brand_impersonation, levenshtein_distance
from backend.detector.pipeline import PhishGuardPipeline


class TestLexicalFeatures(unittest.TestCase):

    def test_ip_address_detection(self):
        f1 = extract_lexical_features("http://192.168.1.1/login.php")
        self.assertTrue(f1["is_ip_address"])

        f2 = extract_lexical_features("https://www.google.com")
        self.assertFalse(f2["is_ip_address"])

    def test_suspicious_tld(self):
        f1 = extract_lexical_features("http://secure-login.xyz/auth")
        self.assertTrue(f1["is_suspicious_tld"])

        f2 = extract_lexical_features("https://www.microsoft.com")
        self.assertFalse(f2["is_suspicious_tld"])

    def test_https_token_spoofing(self):
        f = extract_lexical_features("http://https-paypal-verify.com/login")
        self.assertTrue(f["has_https_in_domain"])

    def test_keyword_matching(self):
        f = extract_lexical_features("http://example.com/account/login/verify-password")
        self.assertGreaterEqual(f["keyword_count"], 3)

    def test_entropy_computation(self):
        e_low = calculate_entropy("aaaaaaa")
        e_high = calculate_entropy("x8q9w2z0p")
        self.assertEqual(e_low, 0.0)
        self.assertGreater(e_high, 2.5)


class TestBrandMatcher(unittest.TestCase):

    def test_levenshtein_distance(self):
        self.assertEqual(levenshtein_distance("paypal", "paypa1"), 1)
        self.assertEqual(levenshtein_distance("amazon", "amzon"), 1)
        self.assertEqual(levenshtein_distance("google", "google"), 0)

    def test_homoglyph_brand_detection(self):
        res = detect_brand_impersonation("arnazon.com")
        self.assertTrue(res["is_spoofing"])
        self.assertEqual(res["target_brand"], "amazon")

    def test_legitimate_brand_matching(self):
        res = detect_brand_impersonation("www.paypal.com")
        self.assertFalse(res["is_spoofing"])
        self.assertEqual(res["spoof_type"], "legitimate_match")

    def test_subdomain_spoofing(self):
        res = detect_brand_impersonation("paypal.com.account-security.xyz")
        self.assertTrue(res["is_spoofing"])
        self.assertEqual(res["target_brand"], "paypal")

    def test_typosquatting_detection(self):
        res = detect_brand_impersonation("paypa1.com")
        self.assertTrue(res["is_spoofing"])
        self.assertEqual(res["target_brand"], "paypal")


class TestPipeline(unittest.TestCase):

    def setUp(self):
        self.pipeline = PhishGuardPipeline()

    def test_legitimate_url_verdict(self):
        res = self.pipeline.scan_url("https://www.google.com", deep_scan=False)
        self.assertEqual(res["verdict"], "SAFE")
        self.assertLess(res["risk_score"], 35.0)

    def test_phishing_url_verdict(self):
        res = self.pipeline.scan_url("http://paypal.com.account-update.xyz/webscr/login.php", deep_scan=False)
        self.assertEqual(res["verdict"], "PHISHING")
        self.assertGreaterEqual(res["risk_score"], 70.0)
        self.assertGreater(len(res["risk_factors"]), 0)


if __name__ == "__main__":
    unittest.main()
