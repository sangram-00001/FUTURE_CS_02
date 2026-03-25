# 🛡️ PhishGuard — Phishing Email Detection & Awareness System
### Project ID: FUTURE_CS_02

A full-stack cybersecurity application that analyzes email content and automatically classifies it as **Safe**, **Suspicious**, or **Phishing** using rule-based detection, machine learning, and URL reputation analysis.

---

## 📁 Project Structure

```
FUTURE_CS_02/
├── app.py               # Flask web server + scoring engine
├── ml_model.py          # TF-IDF + Logistic Regression classifier
├── email_parser.py      # Email parsing (text / .eml files)
├── url_checker.py       # URL reputation & typosquatting detection
├── requirements.txt     # Python dependencies
├── templates/
│   └── index.html       # Main UI (single-page app)
├── static/
│   ├── style.css        # Dark cybersecurity UI theme
│   └── main.js          # Frontend logic
├── samples/
│   ├── phishing1.txt    # Sample phishing email
│   └── safe1.txt        # Sample safe email
├── models/
│   └── phishing_model.pkl  # Trained ML model (auto-generated)
├── logs/
│   └── analysis.db      # SQLite analysis history
└── README.md
```

---

## 🚀 Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. (Optional) Set VirusTotal API key
```bash
export VIRUSTOTAL_API_KEY="your_key_here"
```
Get a free key at https://www.virustotal.com/

### 3. Train the ML model
```bash
python ml_model.py
# Or with your own dataset:
python ml_model.py path/to/dataset.csv
```
The dataset CSV must have columns: `text` (email body) and `label` (0=safe, 1=phishing).

### 4. Run the application
```bash
python app.py
```

### 5. Open in browser
```
http://localhost:5000
```

---

## 🔍 Detection Pipeline

```
Email Input
    │
    ▼
┌─────────────────────┐
│   Email Parser      │  → Extracts sender, domain, subject,
│   (email_parser.py) │    body, URLs, attachments
└─────────┬───────────┘
          │
    ┌─────┴──────┬──────────────────┐
    ▼            ▼                  ▼
┌────────┐  ┌─────────┐  ┌──────────────────┐
│ Rule   │  │   ML    │  │  URL Reputation  │
│ Engine │  │ Classifier│ │  (url_checker.py)│
└────┬───┘  └────┬────┘  └────────┬─────────┘
     │            │                │
     └────────────┴────────────────┘
                  │
                  ▼
          ┌───────────────┐
          │ Risk Scoring  │
          │    Engine     │
          └───────┬───────┘
                  │
          ┌───────▼───────┐
          │  SAFE /       │
          │  SUSPICIOUS / │
          │  PHISHING     │
          └───────────────┘
```

---

## ⚙️ Risk Scoring Logic

| Indicator                        | Score |
|----------------------------------|-------|
| Unknown/untrusted sender domain  | +2    |
| Suspicious URL (typosquat/TLD)   | +2    |
| Malicious URL (VirusTotal)       | +3    |
| Phishing keywords (per count)    | +1–5  |
| ML model predicts PHISHING       | +2–3  |
| Suspicious attachment extension  | +2    |

**Classification thresholds:**
- Score ≥ 7 → 🚨 **PHISHING**
- Score 4–6 → ⚠️ **SUSPICIOUS**
- Score < 4 → ✅ **SAFE**

---

## 🔬 Detection Modules

### 1. Email Parser (`email_parser.py`)
- Parses raw pasted text with header detection
- Parses `.eml` files using Python's `email` library
- Extracts: sender email, domain, subject, body, URLs, attachments

### 2. URL Checker (`url_checker.py`)
- Checks URLs against a list of 30+ trusted domains
- Detects **typosquatting** using:
  - Substring matching (e.g., `amazon` in `amaz0n-login.tk`)
  - Homoglyph substitution (`0→o`, `1→i`, `3→e`)
  - Levenshtein edit distance (≤2 for brands ≥5 chars)
- Flags suspicious TLDs: `.tk`, `.ml`, `.ga`, `.xyz`, `.top`, etc.
- Detects suspicious path keywords: `login`, `verify`, `password`, etc.
- Optional VirusTotal API v3 integration

### 3. ML Classifier (`ml_model.py`)
- TF-IDF vectorizer (bigrams, 8000 features, sublinear TF)
- Logistic Regression with balanced class weights
- Built-in seed dataset of 48 labeled emails (works out of the box)
- Supports training on custom CSV datasets
- Model persisted to `models/phishing_model.pkl`

### 4. Scoring Engine (`app.py`)
- Combines all signals into a weighted risk score
- Returns structured JSON report with all indicators
- Logs results to SQLite database

---

## 🌐 API Endpoints

### `POST /api/analyze`
Analyze an email. Accepts:
- **JSON**: `{ "text": "full email content" }`
- **Form data**: file upload (`.eml` or `.txt`)

**Response:**
```json
{
  "timestamp": "2024-01-15T09:00:00Z",
  "sender": "support@amaz0n-security.com",
  "sender_domain": "amaz0n-security.com",
  "subject": "URGENT: Verify Your Account",
  "urls": [
    {
      "url": "http://amaz0n-login.tk/verify",
      "domain": "amaz0n-login.tk",
      "trusted": false,
      "typosquatting": true,
      "suspicious_tld": true,
      "flags": ["Possible typosquat of 'amazon'", "Suspicious TLD: .tk"],
      "risk_score": 5
    }
  ],
  "phishing_keywords": ["verify", "urgent", "suspended"],
  "ml_prediction": {
    "label": "PHISHING",
    "probability": 0.91,
    "confidence_pct": 91.0
  },
  "risk_score": 8,
  "verdict": "PHISHING",
  "reasons": [
    "Sender domain 'amaz0n-security.com' is not in trusted list (+2)",
    "1 suspicious/untrusted URL(s) detected (+2)",
    "Phishing keywords detected: verify, urgent, suspended (+3)",
    "ML classifier predicts PHISHING (confidence 91.0%) (+3)"
  ]
}
```

### `GET /api/history`
Returns the last 50 analysis records from SQLite.

### `POST /api/train`
Retrain the ML model with a new CSV file (form field: `csv`).

---

## 🔒 Security Notes

- This tool is for **educational and awareness purposes**
- VirusTotal API key is loaded from environment variable (never hardcoded)
- No email content is sent to external services unless VirusTotal is configured
- SQLite database stores metadata only (not full email body)

---

## 🧪 Testing with Samples

```bash
# Test with included phishing sample
curl -X POST http://localhost:5000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"text": "'"$(cat samples/phishing1.txt)"'"}'

# Test with safe sample
curl -X POST http://localhost:5000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"text": "'"$(cat samples/safe1.txt)"'"}'
```

---

## 📊 Sample Output

```
══════════════════════════════════════════
PHISHGUARD ANALYSIS REPORT
══════════════════════════════════════════
Timestamp:    2024-01-15T09:00:00Z
Sender:       security-team@amaz0n-verify.tk
Domain:       amaz0n-verify.tk
Subject:      URGENT: Your Amazon Account Has Been Suspended

Detected URLs (4):
  [MALICIOUS] http://amaz0n-account-security-verify.tk/login
              → Typosquat of 'amazon', Suspicious TLD: .tk
  [SUSPICIOUS] http://paypal-billing-update.ml/update-payment
               → Typosquat of 'paypal', Suspicious TLD: .ml

Phishing Keywords: urgent, verify, suspended, immediately,
                   update your information, login now

ML Prediction:    PHISHING (confidence: 91.0%)
Risk Score:       10 / 12
Final Verdict:    🚨 PHISHING
══════════════════════════════════════════
```

---

## 🔮 Future Enhancements

- DKIM/SPF/DMARC header verification
- WHOIS domain age lookup (new domains = higher risk)
- Real-time PhishTank integration
- Browser extension for Gmail/Outlook
- Active learning from user feedback
- Ensemble model (Random Forest + LSTM)
- Email header analysis (relay hops, X-Originating-IP)

---

## 👨‍💻 Tech Stack

| Layer     | Technology                          |
|-----------|-------------------------------------|
| Frontend  | HTML5, CSS3, Vanilla JavaScript     |
| Backend   | Python 3.11+, Flask 3.0             |
| ML        | scikit-learn (TF-IDF + LogReg)      |
| NLP       | Built-in regex + keyword matching   |
| Database  | SQLite (via Python `sqlite3`)       |
| Deploy    | Localhost (Flask dev server)        |

---

*FUTURE_CS_02 — Phishing Email Detection & Awareness System*
