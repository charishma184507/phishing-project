"""
PhishGuard AI - Web Server & REST API
Provides REST endpoints for single/batch scans and serves the cybersecurity dashboard.
Includes zero-dependency HTTP server with automatic fallback.
"""

import os
import sys
import json
import mimetypes
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

# Ensure project root is in Python path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.detector.pipeline import PhishGuardPipeline

FRONTEND_DIR = os.path.join(PROJECT_ROOT, "frontend")
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
SAMPLES_FILE = os.path.join(DATA_DIR, "sample_urls.json")

pipeline = PhishGuardPipeline()


class PhishGuardAPIHandler(SimpleHTTPRequestHandler):
    """Custom HTTP handler serving API endpoints and frontend static assets."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=FRONTEND_DIR, **kwargs)

    def do_OPTIONS(self):
        """Handle CORS pre-flight requests."""
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def _send_json(self, data: dict, status: int = 200):
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json({"status": "healthy", "service": "PhishGuard AI Detection Engine"})
            return

        elif path == "/api/samples":
            if os.path.exists(SAMPLES_FILE):
                try:
                    with open(SAMPLES_FILE, "r", encoding="utf-8") as f:
                        samples = json.load(f)
                    self._send_json({"samples": samples})
                    return
                except Exception as e:
                    self._send_json({"error": f"Failed reading sample dataset: {e}"}, status=500)
                    return
            self._send_json({"samples": []})
            return

        # Default static file routing
        if path in ("", "/"):
            self.path = "/index.html"

        return super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        content_len = int(self.headers.get("Content-Length", 0))
        post_data = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"

        try:
            payload = json.loads(post_data) if post_data else {}
        except json.JSONDecodeError:
            self._send_json({"error": "Invalid JSON payload"}, status=400)
            return

        if path == "/api/scan":
            url = payload.get("url", "").strip()
            if not url:
                self._send_json({"error": "Target URL is required"}, status=400)
                return

            deep_scan = payload.get("deep_scan", True)
            try:
                result = pipeline.scan_url(url, deep_scan=deep_scan)
                self._send_json(result)
            except Exception as e:
                self._send_json({"error": f"Scanning failure: {str(e)}"}, status=500)
            return

        elif path == "/api/batch-scan":
            urls = payload.get("urls", [])
            if not isinstance(urls, list) or not urls:
                self._send_json({"error": "A non-empty list of URLs is required"}, status=400)
                return

            results = []
            for u in urls[:50]:  # Limit to 50 in a batch for responsive UI
                u_clean = u.strip()
                if not u_clean:
                    continue
                try:
                    res = pipeline.scan_url(u_clean, deep_scan=False)
                    results.append(res)
                except Exception as e:
                    results.append({"url": u_clean, "verdict": "ERROR", "risk_score": 0.0, "error": str(e)})

            self._send_json({"total": len(results), "results": results})
            return

        self._send_json({"error": f"Endpoint not found: {path}"}, status=404)


def start_server(host: str = "127.0.0.1", port: int = 8000):
    server_address = (host, port)
    httpd = ThreadingHTTPServer(server_address, PhishGuardAPIHandler)
    print(f"\n========================================================")
    print(f"       PHISHGUARD AI DEFENSE SYSTEM ONLINE              ")
    print(f"========================================================")
    print(f" [!] Web UI & API active at: http://{host}:{port}")
    print(f" [!] Serving interactive Cyber Dashboard from frontend/")
    print(f" [!] Press Ctrl+C to stop.")
    print(f"========================================================\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping PhishGuard server...")
        httpd.server_close()


if __name__ == "__main__":
    start_server()
