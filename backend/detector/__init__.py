"""
PhishGuard AI - Multi-Layer Phishing URL & Website Detection Package
"""

from .pipeline import PhishGuardPipeline
from .lexical import extract_lexical_features
from .brand_matcher import detect_brand_impersonation
from .network_inspector import inspect_dns, inspect_ssl
from .content_analyzer import analyze_webpage_content
from .ml_model import PhishingClassifier

__all__ = [
    "PhishGuardPipeline",
    "extract_lexical_features",
    "detect_brand_impersonation",
    "inspect_dns",
    "inspect_ssl",
    "analyze_webpage_content",
    "PhishingClassifier"
]
