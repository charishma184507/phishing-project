"""
PhishGuard AI - Command Line Interface (CLI)
Allows security analysts and engineers to scan URLs and batch lists directly from terminal.
"""

import sys
import json
import argparse
from backend.detector.pipeline import PhishGuardPipeline


def format_colored(text: str, color_code: str) -> str:
    """Helper to colorize terminal output using ANSI codes."""
    return f"\033[{color_code}m{text}\033[0m"


def print_banner():
    banner = """
    ========================================================
             PHISHGUARD AI - CYBER DEFENSE SCANNER          
         Advanced Phishing URL & Website Detection System   
    ========================================================
    """
    print(format_colored(banner, "1;36"))


def display_scan_result(res: dict):
    verdict = res["verdict"]
    score = res["risk_score"]

    if verdict == "PHISHING":
        verdict_colored = format_colored(f"  [!] {verdict} ({score}%)", "1;31")
    elif verdict == "SUSPICIOUS":
        verdict_colored = format_colored(f"  [?] {verdict} ({score}%)", "1;33")
    else:
        verdict_colored = format_colored(f"  [+] {verdict} ({score}%)", "1;32")

    print("\n" + "=" * 60)
    print(f" TARGET URL : {res['url']}")
    print(f" VERDICT    : {verdict_colored}")
    print(f" RISK LEVEL : {res['risk_level']}")
    print(f" SCAN TIME  : {res['execution_time_ms']} ms")
    print(f" ENGINE     : {res['engine_mode']}")
    print("=" * 60)

    # Sub-scores
    b = res["breakdown"]
    print("\n--- MULTIDIMENSIONAL RISK METRICS ---")
    print(f"  * Lexical & Structure Risk : {b['lexical_risk']}/100")
    print(f"  * Brand Impersonation Risk : {b['brand_risk']}/100")
    print(f"  * Network / SSL Security   : {b['network_security']}/100")
    print(f"  * DOM / Content Risk       : {b['content_risk']}/100")

    # Risk Factors
    factors = res.get("risk_factors", [])
    print(f"\n--- DETECTED RISK TRIGGERS ({len(factors)}) ---")
    if not factors:
        print("  None detected (Clean structural profile)")
    else:
        for f in factors:
            sev = f["severity"]
            sev_color = "1;31" if sev == "CRITICAL" else ("1;33" if sev == "HIGH" else "1;34")
            print(f"  [{format_colored(sev, sev_color)}] {f['title']}")
            print(f"       -> {f['description']}")

    # Brand Details
    brand = res.get("brand_intelligence", {})
    if brand.get("is_spoofing"):
        print("\n--- BRAND TARGETING INTELLIGENCE ---")
        print(f"  Target Brand : {brand.get('target_brand', '').upper()}")
        print(f"  Spoof Type   : {brand.get('spoof_type')}")
        print(f"  Confidence   : {int(brand.get('confidence', 0) * 100)}%")

    print("=" * 60 + "\n")


def scan_single(url: str, deep: bool = True, json_out: bool = False):
    pipeline = PhishGuardPipeline()
    res = pipeline.scan_url(url, deep_scan=deep)
    if json_out:
        print(json.dumps(res, indent=2))
    else:
        display_scan_result(res)


def scan_batch(file_path: str):
    pipeline = PhishGuardPipeline()
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except Exception as e:
        print(f"Error reading file: {e}")
        return

    print(f"Loaded {len(lines)} URLs to scan...\n")
    print(f"{'STATUS':<12} | {'SCORE':<6} | {'URL'}")
    print("-" * 75)

    for u in lines:
        try:
            res = pipeline.scan_url(u, deep_scan=False)
            v = res["verdict"]
            s = f"{res['risk_score']}%"
            if v == "PHISHING":
                status_str = format_colored(f"{v:<12}", "1;31")
            elif v == "SUSPICIOUS":
                status_str = format_colored(f"{v:<12}", "1;33")
            else:
                status_str = format_colored(f"{v:<12}", "1;32")
            print(f"{status_str} | {s:<6} | {u}")
        except Exception as err:
            print(f"ERROR        | N/A    | {u} ({err})")


def run_benchmark():
    from backend.detector.dataset import get_training_corpus
    urls, labels = get_training_corpus()
    pipeline = PhishGuardPipeline()

    print("\nRunning benchmark on training corpus...")
    correct = 0
    total = len(urls)

    for u, label in zip(urls, labels):
        res = pipeline.scan_url(u, deep_scan=False)
        pred = 1 if res["risk_score"] >= 45.0 else 0
        if pred == label:
            correct += 1

    acc = round((correct / total) * 100, 2)
    print(f"\n[+] Evaluated {total} URLs across diverse threat families.")
    print(f"[+] Detection Accuracy: {acc}%\n")


def main():
    parser = argparse.ArgumentParser(description="PhishGuard AI CLI Scanner")
    subparsers = parser.add_subparsers(dest="command", help="Available sub-commands")

    # Scan command
    scan_p = subparsers.add_parser("scan", help="Scan a single URL")
    scan_p.add_argument("url", help="Target URL to inspect")
    scan_p.add_argument("--no-deep", action="store_true", help="Skip live DNS and DOM queries")
    scan_p.add_argument("--json", action="store_true", help="Output raw JSON")

    # Batch command
    batch_p = subparsers.add_parser("batch", help="Scan a file containing URLs")
    batch_p.add_argument("file", help="Path to text or JSON file with URLs")

    # Benchmark command
    subparsers.add_parser("benchmark", help="Run benchmark against curated dataset")

    args = parser.parse_args()

    if not args.command:
        print_banner()
        parser.print_help()
        sys.exit(0)

    if args.command == "scan":
        scan_single(args.url, deep=not args.no_deep, json_out=args.json)
    elif args.command == "batch":
        scan_batch(args.file)
    elif args.command == "benchmark":
        print_banner()
        run_benchmark()


if __name__ == "__main__":
    main()
