"""
PhishGuard AI - Webpage DOM & Content Analyzer
Performs safe live HTTP retrieval and analyzes HTML structure for phishing cues:
- Insecure password forms and external action targets
- Excessive external resource hotlinking (asset cloning)
- Hidden iframes and anti-inspection scripts
- Misleading page titles and metadata
"""

import re
import urllib.request
import urllib.parse
from html.parser import HTMLParser
from typing import Dict, Any, List, Optional


class DOMFeatureExtractor(HTMLParser):
    """Parses HTML and extracts security-relevant DOM attributes."""

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.parsed_base = urllib.parse.urlparse(base_url)
        self.base_host = (self.parsed_base.hostname or "").lower()

        self.forms: List[Dict[str, Any]] = []
        self.current_form: Optional[Dict[str, Any]] = None

        self.title = ""
        self.in_title = False

        self.total_links = 0
        self.external_links = 0

        self.total_scripts = 0
        self.external_scripts = 0

        self.total_images = 0
        self.external_images = 0

        self.has_hidden_iframe = False
        self.has_password_input = False
        self.has_insecure_form_action = False
        self.has_external_form_action = False
        self.disabled_right_click = False

        self.inline_scripts: List[str] = []
        self.in_script = False

    def handle_starttag(self, tag: str, attrs: list):
        attr_dict = {k.lower(): (v or "") for k, v in attrs}

        # Check title tag
        if tag == "title":
            self.in_title = True

        # Check script tag
        if tag == "script":
            self.in_script = True
            self.total_scripts += 1
            src = attr_dict.get("src", "")
            if src and self._is_external(src):
                self.external_scripts += 1

        # Check forms
        if tag == "form":
            action = attr_dict.get("action", "")
            method = attr_dict.get("method", "get").lower()
            self.current_form = {
                "action": action,
                "method": method,
                "has_password": False,
                "is_external": self._is_external(action) if action else False,
                "is_http": action.lower().startswith("http://")
            }

        # Check input inside form
        if tag == "input":
            input_type = attr_dict.get("type", "text").lower()
            if input_type == "password":
                self.has_password_input = True
                if self.current_form is not None:
                    self.current_form["has_password"] = True

        # Check links
        if tag == "a":
            href = attr_dict.get("href", "")
            if href and not href.startswith(("#", "javascript:", "mailto:")):
                self.total_links += 1
                if self._is_external(href):
                    self.external_links += 1

        # Check images
        if tag == "img":
            src = attr_dict.get("src", "")
            if src:
                self.total_images += 1
                if self._is_external(src):
                    self.external_images += 1

        # Check iframes
        if tag == "iframe":
            style = attr_dict.get("style", "").lower()
            width = attr_dict.get("width", "")
            height = attr_dict.get("height", "")
            hidden = "hidden" in attr_dict
            if hidden or "display:none" in style or "visibility:hidden" in style or width in ("0", "1") or height in ("0", "1"):
                self.has_hidden_iframe = True

        # Check right-click prevention
        for k, v in attr_dict.items():
            if "oncontextmenu" in k or "return false" in v.lower() and "contextmenu" in v.lower():
                self.disabled_right_click = True

    def handle_endtag(self, tag: str):
        if tag == "title":
            self.in_title = False
        elif tag == "script":
            self.in_script = False
        elif tag == "form" and self.current_form is not None:
            if self.current_form["has_password"]:
                if self.current_form["is_external"]:
                    self.has_external_form_action = True
                if self.current_form["is_http"]:
                    self.has_insecure_form_action = True
            self.forms.append(self.current_form)
            self.current_form = None

    def handle_data(self, data: str):
        if self.in_title:
            self.title += data.strip()
        elif self.in_script:
            self.inline_scripts.append(data)
            # Check script contents for right click disable or anti-debugger tricks
            lowered = data.lower()
            if "contextmenu" in lowered and ("preventdefault" in lowered or "return false" in lowered):
                self.disabled_right_click = True

    def _is_external(self, url: str) -> bool:
        """Determines if a target URL points to an external host."""
        if not url:
            return False
        if url.startswith(("//", "http://", "https://")):
            parsed = urllib.parse.urlparse(urllib.parse.urljoin(self.base_url, url))
            target_host = (parsed.hostname or "").lower()
            return bool(target_host and target_host != self.base_host and not target_host.endswith("." + self.base_host))
        return False


def analyze_webpage_content(url: str, timeout: float = 4.0) -> Dict[str, Any]:
    """
    Safely fetches HTML content and performs DOM inspection.
    """
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 PhishGuard-Scanner/2.0"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5"
    }

    req = urllib.request.Request(url, headers=headers)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            content_type = resp.headers.get("Content-Type", "")
            if "text/html" not in content_type and "application/xhtml" not in content_type:
                return {
                    "fetched": True,
                    "status_code": resp.status,
                    "content_type": content_type,
                    "note": "Target is not an HTML document"
                }

            # Read up to 500 KB to avoid memory bombs
            raw_bytes = resp.read(500 * 1024)
            encoding = resp.headers.get_content_charset() or "utf-8"
            html_text = raw_bytes.decode(encoding, errors="replace")

            extractor = DOMFeatureExtractor(url)
            extractor.feed(html_text)

            # Calculate asset ratios
            total_assets = extractor.total_scripts + extractor.total_images + max(1, extractor.total_links)
            external_assets = extractor.external_scripts + extractor.external_images + extractor.external_links
            external_ratio = round(external_assets / max(1, total_assets), 4)

            # Check for suspicious script functions
            script_text = " ".join(extractor.inline_scripts)
            has_eval_or_unescape = bool(re.search(r"\b(eval|unescape|document\.write\(unescape)\b", script_text))

            return {
                "fetched": True,
                "status_code": resp.status,
                "page_title": extractor.title,
                "has_password_input": extractor.has_password_input,
                "has_insecure_form_action": extractor.has_insecure_form_action,
                "has_external_form_action": extractor.has_external_form_action,
                "has_hidden_iframe": extractor.has_hidden_iframe,
                "disabled_right_click": extractor.disabled_right_click,
                "has_obfuscated_script": has_eval_or_unescape,
                "external_asset_ratio": external_ratio,
                "total_forms": len(extractor.forms),
                "total_links": extractor.total_links,
                "error": None
            }

    except urllib.error.HTTPError as e:
        return {
            "fetched": False,
            "status_code": e.code,
            "error": f"HTTP {e.code}: {e.reason}"
        }
    except (urllib.error.URLError, TimeoutError) as e:
        return {
            "fetched": False,
            "status_code": None,
            "error": f"Connection failed or timed out ({str(e.reason if hasattr(e, 'reason') else e)})"
        }
    except Exception as e:
        return {
            "fetched": False,
            "status_code": None,
            "error": f"Inspection error: {str(e)}"
        }
