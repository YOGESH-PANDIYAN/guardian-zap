# 🛡️ Guardian ZAP — Automated Web Vulnerability Scanner

A web-based vulnerability scanning tool that automates **OWASP ZAP** active scans and turns raw findings into structured, developer-readable security reports — with OWASP Top 10 mapping, CVE references, and severity scoring.

## 🚀 Features

- One-click active scanning powered by the OWASP ZAP API (`python-owasp-zap-v2.4`)
- Automatic mapping of findings to the **OWASP Top 10 (2021)** categories
- CVE examples attached to each vulnerability class (SQLi, XSS, CSRF, IDOR, Path Traversal, Outdated Components, and more)
- Severity weighting per finding (HIGH / MEDIUM / LOW risk classification)
- Real-time scan status tracking via a dedicated status endpoint
- Downloadable PDF security reports generated with ReportLab
- Simple HTML/CSS/JS frontend — no build step required

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python, Flask, Flask-CORS |
| Scanning Engine | OWASP ZAP (daemon mode, via `zapv2`) |
| Reporting | ReportLab (PDF generation) |
| Frontend | HTML5, CSS3, JavaScript |

## ⚙️ How to Run

**1. Start ZAP in daemon mode** (required — this tool talks to ZAP's local API)

```bash
# Windows
"C:\Program Files\OWASP\Zed Attack Proxy\zap.bat" -daemon -port 8080 -config api.key=mysecretkey

# macOS
/Applications/OWASP\ ZAP.app/Contents/Java/zap.sh -daemon -port 8080 -config api.key=mysecretkey

# Linux
./zap.sh -daemon -port 8080 -config api.key=mysecretkey
```

**2. Install Python dependencies**

```bash
pip install flask flask-cors python-owasp-zap-v2.4 reportlab requests
```

**3. Run the backend**

```bash
python app.py
```

**4. Open the frontend**

Open `index.html` in your browser.

> ZAP's API runs on `http://localhost:8080` by default. The API key is set in `app.py` (`ZAP_API_KEY`) — change it there if you started ZAP with a different key.

## 📸 Screenshots

*(Add screenshots of the scan page, in-progress scan, and generated report here — see `CyberScan-Elite` for the format.)*

## ⚠️ Disclaimer

For authorized use only. Active scanning sends real attack payloads — only scan systems you own or have explicit written permission to test. Never run against production systems without authorization.
