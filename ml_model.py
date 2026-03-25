"""
ml_model.py - Machine Learning Phishing Classifier
Trains a TF-IDF + Logistic Regression classifier and exposes a predict() function.
If no dataset CSV is found, a built-in seed dataset is used so the app works out of the box.
"""

import os
import pickle
import logging
import numpy as np

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
from sklearn.pipeline import Pipeline

logger = logging.getLogger(__name__)

MODEL_PATH = os.path.join(os.path.dirname(__file__), "models", "phishing_model.pkl")

# ─── Seed training data ─────────────────────────────────────────────────────────
# Enough samples for a functional demo model.  Replace with a real CSV for production.
SEED_DATA = [
    # (text, label)  label: 1 = phishing, 0 = safe
    ("Your account has been suspended. Verify immediately to avoid permanent suspension. Click here now.", 1),
    ("Urgent: Your PayPal account is limited. Update your information within 24 hours or it will be closed.", 1),
    ("Dear customer, we detected unusual login activity. Confirm your identity by clicking the secure link below.", 1),
    ("WINNER! You have been selected for a $1000 Amazon gift card. Claim your prize now!", 1),
    ("Your password will expire in 24 hours. Login now to reset your password and secure your account.", 1),
    ("Action required: Verify your bank account to restore full access. Failure to act will result in suspension.", 1),
    ("Security alert: Someone attempted to access your account. Click here to verify it was you.", 1),
    ("Congratulations! Your invoice is ready. Please login to your account to view and pay your bill.", 1),
    ("Your Apple ID has been disabled. Verify your information to reactivate your account immediately.", 1),
    ("We noticed unauthorized access to your account. Please verify your credentials to protect your account.", 1),
    ("Your Microsoft account needs attention. Confirm your details now to avoid service interruption.", 1),
    ("IMPORTANT: Your Netflix subscription has been declined. Update payment info to avoid losing access.", 1),
    ("Final warning: Your email account storage is full. Click here to upgrade and avoid losing emails.", 1),
    ("Dear valued customer, your account will be permanently deleted unless you verify within 48 hours.", 1),
    ("You have won a free iPhone 15. Click the link to claim your prize before it expires.", 1),
    ("IRS Notice: You owe back taxes. Pay immediately to avoid legal action and account seizure.", 1),
    ("Your DHL package could not be delivered. Click to reschedule and confirm your address.", 1),
    ("Bank alert: Unusual transaction detected on your account. Verify now to prevent fraud.", 1),
    ("Your social security number has been suspended due to suspicious activity. Call immediately.", 1),
    ("Exclusive offer: Claim your $500 gift voucher. Limited time only. Act fast!", 1),
    # Safe emails
    ("Hi team, please find attached the Q3 financial report for your review.", 0),
    ("Meeting reminder: Standup at 10am tomorrow. Agenda attached.", 0),
    ("Your order #12345 has been shipped. Expected delivery: Thursday.", 0),
    ("Thank you for your purchase. Your receipt is attached for your records.", 0),
    ("Newsletter: Check out this month's product updates and new features.", 0),
    ("Your subscription renews on March 1st. No action needed.", 0),
    ("Hi Sarah, great meeting you at the conference. Let's catch up next week.", 0),
    ("Your GitHub pull request has been approved and merged into main.", 0),
    ("Weekly digest: Top stories from your followed topics this week.", 0),
    ("Your Zoom meeting link for tomorrow's interview: zoom.us/j/123456.", 0),
    ("Invoice #INV-2024-001 from Acme Corp for services rendered in January.", 0),
    ("Happy birthday! Wishing you a wonderful day from all of us at the office.", 0),
    ("Your flight booking confirmation for March 15th is attached.", 0),
    ("Reminder: Submit your timesheet by end of day Friday.", 0),
    ("New comment on your document: 'Looks good, approved for publishing'.", 0),
    ("Your password was changed successfully as requested.", 0),
    ("Project update: Phase 2 is on track. Milestone review on Friday.", 0),
    ("Your Amazon package has been delivered. Check your front door.", 0),
    ("Quarterly performance review scheduled for next week. Please prepare.", 0),
    ("This is your monthly bank statement. No action required.", 0),
    # More subtle phishing
    ("Please review the attached document and sign it by end of day.", 1),
    ("Your account requires verification. Click the link to complete the process.", 1),
    ("We are updating our privacy policy. Confirm your account details to continue.", 1),
    ("You have a pending refund of $284.50. Claim it by updating your billing info.", 1),
    # More subtle safe
    ("Attached are the slides from today's presentation for your reference.", 0),
    ("Just checking in on the project status. Can we sync this week?", 0),
    ("Your support ticket #4821 has been resolved. Please let us know if you need more help.", 0),
    ("The annual team outing is scheduled for April 5th. RSVP by March 20th.", 0),
]


# ─── Training ────────────────────────────────────────────────────────────────────

def train_model(csv_path: str | None = None) -> Pipeline:
    """
    Train the phishing classifier.
    Uses CSV if provided (columns: 'text', 'label') otherwise uses built-in seed data.
    Saves the model to MODEL_PATH.
    """
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)

    texts, labels = [], []

    if csv_path and os.path.exists(csv_path):
        import csv
        with open(csv_path, encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                text_col = row.get("text") or row.get("body") or row.get("email") or ""
                label_col = row.get("label") or row.get("class") or "0"
                if text_col:
                    texts.append(text_col)
                    labels.append(int(label_col))
        logger.info("Loaded %d samples from CSV: %s", len(texts), csv_path)
    else:
        logger.info("No CSV provided – using built-in seed dataset (%d samples)", len(SEED_DATA))
        texts, labels = zip(*SEED_DATA)
        texts, labels = list(texts), list(labels)

    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2),
            max_features=8000,
            sublinear_tf=True,
            stop_words="english",
        )),
        ("clf", LogisticRegression(
            C=1.0,
            max_iter=500,
            solver="lbfgs",
            class_weight="balanced",
        )),
    ])

    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )
    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    report = classification_report(y_test, y_pred, target_names=["Safe", "Phishing"], zero_division=0)
    logger.info("Model evaluation:\n%s", report)

    with open(MODEL_PATH, "wb") as f:
        pickle.dump(pipeline, f)

    logger.info("Model saved to %s", MODEL_PATH)
    return pipeline


def load_model() -> Pipeline:
    """Load model from disk; train if not yet created."""
    if os.path.exists(MODEL_PATH):
        with open(MODEL_PATH, "rb") as f:
            return pickle.load(f)
    logger.info("Model not found – training now...")
    return train_model()


# ─── Prediction ─────────────────────────────────────────────────────────────────

def predict(text: str) -> dict:
    """
    Predict phishing probability for a given email text.
    Returns: { label: 'PHISHING'|'SAFE', probability: float (0-1) }
    """
    model = load_model()
    prob = model.predict_proba([text])[0]
    # prob[0] = P(safe), prob[1] = P(phishing)
    phishing_prob = float(prob[1]) if len(prob) > 1 else float(prob[0])
    label = "PHISHING" if phishing_prob >= 0.5 else "SAFE"
    return {
        "label": label,
        "probability": round(phishing_prob, 4),
        "confidence_pct": round(phishing_prob * 100, 1),
    }


# ─── CLI entrypoint ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO)
    csv = sys.argv[1] if len(sys.argv) > 1 else None
    train_model(csv)
    print("Model trained and saved.")
