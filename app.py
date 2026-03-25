"""
app.py - Phishing Email Detection & Awareness System
Main Flask application server.
"""

import os
import re
import json
import logging
import sqlite3
from datetime import datetime
from flask import Flask, request, jsonify, render_template, send_from_directory, send_file

from email_parser import parse_raw_text, parse_eml_bytes
from url_checker import analyze_urls
from ml_model import predict, train_model
from report_generator import generate_report

# ─── App init ───────────────────────────────────────────────────────────────────
app = Flask(__name__, template_folder="templates", static_folder="static")
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s  %(levelname)s  %(message)s")
logger = logging.getLogger(__name__)

DB_PATH = os.path.join(os.path.dirname(__file__), "logs", "analysis.db")

# ─── Phishing keywords ──────────────────────────────────────────────────────────
PHISHING_KEYWORDS = [
    "urgent", "immediately", "verify", "account suspended", "account limited",
    "click here", "update your information", "confirm your details",
    "login now", "reset password", "unusual activity", "unauthorized access",
    "security alert", "your account will be", "prize", "winner", "congratulations",
    "claim your", "gift card", "free iphone", "credit card", "social security",
    "irs", "tax refund", "invoice attached", "act now", "expires",
    "24 hours", "48 hours", "permanent suspension", "verify your identity",
    "billing information", "payment declined", "update payment",
]

# ─── Trusted sender domains ──────────────────────────────────────────────────────
TRUSTED_SENDER_DOMAINS = {
    "google.com", "gmail.com", "amazon.com", "paypal.com",
    "microsoft.com", "apple.com", "facebook.com", "twitter.com",
    "linkedin.com", "github.com", "dropbox.com", "netflix.com",
    "ebay.com", "outlook.com", "hotmail.com", "yahoo.com",
    "icloud.com", "zoom.us", "slack.com",
}

# ─── DB setup ────────────────────────────────────────────────────────────────────

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT,
            sender      TEXT,
            subject     TEXT,
            risk_score  INTEGER,
            verdict     TEXT,
            report_json TEXT
        )
    """)
    conn.commit()
    conn.close()


def save_analysis(sender, subject, risk_score, verdict, report):
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.execute(
            "INSERT INTO analyses (timestamp, sender, subject, risk_score, verdict, report_json) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (datetime.utcnow().isoformat(), sender, subject, risk_score, verdict, json.dumps(report))
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.error("DB save failed: %s", e)


# ─── Scoring engine ──────────────────────────────────────────────────────────────

def score_email(parsed: dict, url_results: list, ml_result: dict) -> dict:
    score = 0
    reasons = []

    # 1. Sender domain trust
    sender_domain = parsed.get("sender_domain", "")
    if not sender_domain:
        score += 1
        reasons.append("Sender domain missing or undetectable (+1)")
    elif sender_domain not in TRUSTED_SENDER_DOMAINS:
        score += 2
        reasons.append(f"Sender domain '{sender_domain}' is not in trusted list (+2)")

    # 2. URL analysis
    malicious_url_count = 0
    suspicious_url_count = 0
    for ur in url_results:
        if ur.get("vt_malicious"):
            malicious_url_count += 1
        elif ur.get("typosquatting") or ur.get("suspicious_tld"):
            suspicious_url_count += 1
        elif not ur.get("trusted") and ur.get("risk_score", 0) >= 2:
            suspicious_url_count += 1

    if malicious_url_count:
        bump = malicious_url_count * 3
        score += bump
        reasons.append(f"{malicious_url_count} malicious URL(s) found via reputation check (+{bump})")
    if suspicious_url_count:
        bump = suspicious_url_count * 2
        score += bump
        reasons.append(f"{suspicious_url_count} suspicious/untrusted URL(s) detected (+{bump})")

    # 3. Keyword detection
    body_lower = (parsed.get("body", "") + " " + parsed.get("subject", "")).lower()
    matched_keywords = [kw for kw in PHISHING_KEYWORDS if kw in body_lower]
    if matched_keywords:
        kw_score = min(len(matched_keywords), 5)  # cap at +5
        score += kw_score
        reasons.append(f"Phishing keywords detected: {', '.join(matched_keywords[:6])} (+{kw_score})")

    # 4. ML prediction
    if ml_result["label"] == "PHISHING":
        bump = 3 if ml_result["probability"] >= 0.75 else 2
        score += bump
        reasons.append(
            f"ML classifier predicts PHISHING "
            f"(confidence {ml_result['confidence_pct']}%) (+{bump})"
        )

    # 5. Attachments
    attachments = parsed.get("attachments", [])
    suspicious_exts = {".exe", ".bat", ".vbs", ".js", ".zip", ".rar", ".docm", ".xlsm"}
    for att in attachments:
        ext = os.path.splitext(att)[1].lower()
        if ext in suspicious_exts:
            score += 2
            reasons.append(f"Suspicious attachment: {att} (+2)")

    # Classification
    if score >= 7:
        verdict = "PHISHING"
    elif score >= 4:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    return {
        "score": score,
        "verdict": verdict,
        "reasons": reasons,
        "matched_keywords": matched_keywords,
    }


# ─── Routes ──────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    try:
        # ── 1. Parse input ───────────────────────────────────────────────────────
        if "file" in request.files:
            f = request.files["file"]
            fname = f.filename or ""
            raw_bytes = f.read()
            if fname.endswith(".eml"):
                parsed = parse_eml_bytes(raw_bytes)
            else:
                parsed = parse_raw_text(raw_bytes.decode("utf-8", errors="replace"))
        else:
            data = request.get_json(force=True)
            raw_text = data.get("text", "")
            if not raw_text.strip():
                return jsonify({"error": "No email text provided"}), 400
            parsed = parse_raw_text(raw_text)

        # ── 2. URL analysis ──────────────────────────────────────────────────────
        url_results = analyze_urls(parsed["urls"])

        # ── 3. ML prediction ─────────────────────────────────────────────────────
        ml_result = predict(parsed["body"] or parsed["raw"])

        # ── 4. Risk scoring ──────────────────────────────────────────────────────
        score_result = score_email(parsed, url_results, ml_result)

        # ── 5. Build report ──────────────────────────────────────────────────────
        report = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "sender": parsed["sender"],
            "sender_domain": parsed["sender_domain"],
            "subject": parsed["subject"],
            "attachments": parsed["attachments"],
            "urls": [
                {
                    "url": ur["url"],
                    "domain": ur["domain"],
                    "trusted": ur["trusted"],
                    "typosquatting": ur["typosquatting"],
                    "suspicious_tld": ur["suspicious_tld"],
                    "vt_malicious": ur["vt_malicious"],
                    "flags": ur["flags"],
                    "risk_score": ur["risk_score"],
                }
                for ur in url_results
            ],
            "phishing_keywords": score_result["matched_keywords"],
            "ml_prediction": {
                "label": ml_result["label"],
                "probability": ml_result["probability"],
                "confidence_pct": ml_result["confidence_pct"],
            },
            "risk_score": score_result["score"],
            "verdict": score_result["verdict"],
            "reasons": score_result["reasons"],
        }

        # ── 6. Persist ───────────────────────────────────────────────────────────
        save_analysis(
            parsed["sender"],
            parsed["subject"],
            score_result["score"],
            score_result["verdict"],
            report,
        )

        return jsonify(report)

    except Exception as e:
        logger.exception("Analysis failed")
        return jsonify({"error": str(e)}), 500


@app.route("/api/history")
def history():
    try:
        conn = sqlite3.connect(DB_PATH)
        rows = conn.execute(
            "SELECT timestamp, sender, subject, risk_score, verdict FROM analyses "
            "ORDER BY id DESC LIMIT 50"
        ).fetchall()
        conn.close()
        return jsonify([
            {"timestamp": r[0], "sender": r[1], "subject": r[2],
             "risk_score": r[3], "verdict": r[4]}
            for r in rows
        ])
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/report", methods=["POST"])
def download_report():
    """Generate and return a PDF report for a given analysis JSON."""
    try:
        data = request.get_json(force=True)
        if not data:
            return jsonify({"error": "No report data provided"}), 400
        os.makedirs(os.path.join(os.path.dirname(__file__), "report"), exist_ok=True)
        out = os.path.join(os.path.dirname(__file__), "report", "phishing_detection_report.pdf")
        generate_report(data, out)
        return send_file(out, mimetype="application/pdf",
                         as_attachment=True,
                         download_name="phishing_detection_report.pdf")
    except Exception as e:
        logger.exception("PDF generation failed")
        return jsonify({"error": str(e)}), 500


@app.route("/api/train", methods=["POST"])
def train_endpoint():
    """Optional: retrain the model with a new CSV (multipart upload)."""
    try:
        csv_path = None
        if "csv" in request.files:
            f = request.files["csv"]
            csv_path = os.path.join("/tmp", f.filename)
            f.save(csv_path)
        train_model(csv_path)
        return jsonify({"status": "ok", "message": "Model retrained successfully."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ─── Startup ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    # Pre-load / train model at startup
    try:
        from ml_model import load_model
        load_model()
        logger.info("ML model ready.")
    except Exception as e:
        logger.warning("ML model warm-up failed: %s", e)

    app.run(debug=True, host="0.0.0.0", port=5000)
