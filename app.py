"""
PhishGuard AI - Root Application Runner
Execute with: py app.py
"""

from backend.app import start_server

if __name__ == "__main__":
    start_server(host="127.0.0.1", port=8000)
