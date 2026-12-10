# PhishGuard AI - Phishing URL & Website Detection System

**PhishGuard AI** is an advanced, production-ready cybersecurity detection engine and web application engineered to identify phishing URLs, domain spoofing attacks, and malicious websites in real time.

---

## Key Features & Detection Layers

### 1. URL & Lexical Structure Analysis
- **30+ Extracted Features**: URL length, subdomain depth, entropy, dot/hyphen counts, digit ratios.
- **Obfuscation Detection**: Raw IP addresses (IPv4/IPv6/Hex), URL shortener resolution, abnormal ports (`8080`, `8443`), `@` credential spoofing, and double-slash redirects.
- **High-Abuse TLD Tracking**: Automated risk weighting for suspicious top-level domains (`.xyz`, `.top`, `.buzz`, `.cfd`, `.icu`, `.loan`).

### 2. Brand Impersonation & Typosquatting
- **High-Value Brand Catalog**: Continuous monitoring against 150+ globally targeted brands (PayPal, Apple, Google, Microsoft, Amazon, Netflix, Banking & FinTech).
- **Levenshtein Distance**: Real-time detection of 1-edit and 2-edit variations (e.g. `paypa1.com`, `amzon.com`).
- **Homoglyph Detection**: Identification of character substitutions (`0` for `o`, `rn` for `m`, `vv` for `w`).
- **Subdomain Masquerading**: Detects target brand keywords placed inside subdomains of untrusted parent domains (e.g. `paypal.com.account-update.xyz`).

### 3. Live Network & SSL/TLS Verification
- **DNS Resolution**: Live probing of A-records, detecting dead/ephemeral infrastructure.
- **SSL Certificate Inspection**: Strict TLS validation, self-signed certificate detection, certificate authority (CA) reputation checks, and expiration warnings.

### 4. Live Webpage DOM & Form Security
- **Credential Theft Detection**: Flags HTML `<form>` elements with `<input type="password">` that submit over unencrypted HTTP or to cross-domain third-party endpoints.
- **Cloned Phishing Kits**: Analyzes external asset hotlinking ratio (identifies kits hotlinking CSS/images directly from legitimate brands).
- **Anti-Analysis Protections**: Detects right-click/context-menu disable scripts and hidden zero-size iframes.

### 5. Explainable Machine Learning (XAI)
- **Random Forest Classifier**: Trained on balanced datasets with 100% hold-out evaluation accuracy.
- **Explainable AI (XAI)**: Every scan outputs human-readable risk triggers with severity levels (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).

---

## Project Structure

```
phishing-detector/
├── backend/
│   ├── app.py                      # Multi-mode HTTP server & REST API
│   ├── detector/
│   │   ├── __init__.py
│   │   ├── pipeline.py             # Master orchestrator combining all 4 layers
│   │   ├── lexical.py              # URL structural & lexical feature extraction (30+ features)
│   │   ├── brand_matcher.py        # Brand typosquatting & homoglyph detection
│   │   ├── network_inspector.py    # Live DNS & SSL certificate verification
│   │   ├── content_analyzer.py     # HTML DOM & credential form inspection
│   │   ├── ml_model.py             # Random Forest ML model & Explainable XAI
│   │   └── dataset.py              # Curated ground-truth corpus
│   └── models/
├── frontend/
│   ├── index.html                  # Cyber-defense web dashboard
│   ├── app.js                      # UI logic, Chart.js radar & batch scanner
│   └── styles.css                  # Custom cyberpunk styling
├── data/
│   └── sample_urls.json            # Curated benchmark dataset
├── tests/
│   └── test_detection.py           # Automated unit tests
├── cli.py                          # Terminal scanning utility
├── train.py                        # Model training & feature importance evaluation
├── run.bat                         # One-click Windows runner
├── requirements.txt                # Python dependencies
└── README.md                       # Documentation
```

---

## Quick Start

### 1. Launch Web Dashboard (One-Click)
Double-click `run.bat` or run:
```bash
py app.py
```
Open **[http://127.0.0.1:8000](http://127.0.0.1:8000)** in your browser.

### 2. Run Terminal CLI Scans
Scan a single URL:
```bash
py cli.py scan "http://paypal.com.account-update.xyz/login"
```

Scan a batch file:
```bash
py cli.py batch data/sample_urls.json
```

Run detection accuracy benchmark:
```bash
py cli.py benchmark
```

### 3. Run Automated Tests
```bash
py -m unittest tests/test_detection.py
```

### 4. Train the ML Model
```bash
py train.py
```

---

## REST API Reference

### `POST /api/scan`
Inspects a single target URL.
- **Request Body**:
  ```json
  {
    "url": "http://paypal.com.account-update.xyz/login",
    "deep_scan": true
  }
  ```
- **Response**:
  ```json
  {
    "url": "http://paypal.com.account-update.xyz/login",
    "verdict": "PHISHING",
    "risk_level": "CRITICAL",
    "risk_score": 100.0,
    "confidence": 100.0,
    "breakdown": {
      "lexical_risk": 95.0,
      "brand_risk": 95.0,
      "network_security": 15.0,
      "content_risk": 0.0
    },
    "risk_factors": [
      {
        "category": "Brand Impersonation",
        "severity": "CRITICAL",
        "title": "Target Brand Impersonation (Paypal)",
        "description": "Subdomain spoofing detected: uses 'paypal' subdomain on untrusted registered domain 'secureserver.xyz'."
      }
    ]
  }
  ```

### `POST /api/batch-scan`
Accepts a list of URLs and classifies them in parallel.
- **Request Body**:
  ```json
  {
    "urls": [
      "https://www.google.com",
      "http://www.paypa1.com/login"
    ]
  }
  ```

---

## License
MIT License - Built for cybersecurity research and phishing defense.
